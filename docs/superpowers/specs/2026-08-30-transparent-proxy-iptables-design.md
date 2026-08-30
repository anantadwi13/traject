# traject — Transparent (iptables-Redirected) Proxying

Date: 2026-08-30
Status: Approved for implementation planning
Validation: the core question — can `iptables` force all container egress on
ports 80/443 through a local port with no client-side proxy config, and what
happens when that traffic hits today's `traject` — was exercised end-to-end
in `poc/iptables-transparent-proxy/` in this worktree before this spec was
written. It confirmed the redirect itself works, and pinpointed the two
concrete gaps this spec closes: `handlePlainHTTP` fails origin-form requests
(`internal/proxyhandler/http.go:49-55`, `unsupported protocol scheme ""`),
and there is no code path that can terminate TLS without a preceding
`CONNECT`.

## 1. Goal

Today, `traject` only serves clients that already know to speak to it as a
proxy (`CONNECT` for HTTPS, absolute-URI request lines for HTTP). This adds
support for a second kind of client: a workload whose egress on ports 80/443
is transparently redirected to `traject` at the network layer (via
`iptables` `DNAT`/`REDIRECT`, set up outside `traject` — see the POC), with
no proxy configuration on the workload's side at all. Both kinds of client
must be served on the same listener/port at the same time.

**Non-goals**: recovering the true original destination via
`SO_ORIGINAL_DST` (out of scope — see §6); anything on ports other than
80/443; the `iptables` rules themselves (deployment's responsibility, not
`traject`'s); loop prevention when the proxy and the intercepted workload
share a network namespace (deployment must keep them separate, as the POC
does — `traject` cannot detect this from inside the process).

## 2. High-Level Architecture

A single listener continues to serve everything, split by a new demux layer
in front of `http.Server`:

```
Accept() (background loop, decoupled from classification — see §3)
  -> peek first byte of each new connection (bounded deadline, ctx-cancelable)
       0x16 (TLS handshake)  -> transparent-TLS path (this proxy owns the
                                 connection end-to-end; never reaches
                                 http.Server)
       anything else          -> handed to http.Server unchanged
                                   - CONNECT            -> handleConnect (unchanged)
                                   - absolute-URI       -> handlePlainHTTP (unchanged)
                                   - origin-form        -> handlePlainHTTP (fixed, §5)
```

**Transparent-TLS path**: `tls.Server` with `GetConfigForClient` — the
stdlib parses the ClientHello for us and hands back `ClientHelloInfo.ServerName`
(SNI), which becomes `hostname`; we fetch/issue the matching leaf cert from
the existing `ca.LeafManager` exactly as `handleConnect` does, and the
returned `*tls.Config` also pins `NextProtos: []string{"http/1.1"}`, exactly
as `handleConnect`'s does — necessary here in particular, since a real
transparently-redirected client is far more likely to offer ALPN `h2` than
an explicit `CONNECT` client (confirmed in the POC's own curl output:
`ALPN: curl offers h2,http/1.1`), and the tunnel loop only ever speaks
HTTP/1.1 framing. No SNI ⇒
`GetConfigForClient` returns an error ⇒ handshake fails ⇒ connection closed
(same `client_tls_handshake` error/log path `handleConnect` already has).
Once the handshake succeeds, the decrypted `*tls.Conn` is registered in the
existing `TunnelRegistry` and driven by the exact same per-request loop
`handleConnect` uses (extracted into a shared helper — see §4) — so rule
matching on **path and method**, header injection, and rejection semantics
for HTTPS are identical whether the client arrived via `CONNECT` or via
transparent interception, because both are full MITM: SNI only selects which
leaf cert to present, it never substitutes for reading the real decrypted
request.

**Plain-HTTP origin-form path**: `handlePlainHTTP` already runs a rule
lookup that works correctly for origin-form requests today (it keys off
`r.Host`, not the request-line's scheme). It only fails at the forwarding
step, because it forwards the client's own (empty, for origin-form) `r.URL`.
The fix fills in `outReq.URL.Scheme`/`Host` from `r.Host` when missing.

## 3. Listener demux — concurrency

The peek cannot happen synchronously inside the wrapper's own `Accept()`:
`http.Server.Serve` is `conn, err := l.Accept(); go serve(conn); loop`, so a
slow/silent client would stall every other connection from even being
accepted until its own peek resolved.

Instead:
- A background goroutine loops on the *real* listener's `Accept()` as fast
  as connections arrive — no peeking in this loop.
- Each accepted connection gets its own goroutine that does the 1-byte peek
  under its own short, dedicated deadline (a couple of seconds — a
  legitimate client sends its first byte essentially immediately after
  connecting, so this must be much shorter than, and not double-count
  against, `ReadHeaderTimeout`, which only starts once the connection
  actually reaches `http.Server`).
- Classified non-TLS connections are pushed onto a channel that the
  wrapper's exported `Accept()` reads from, so `http.Server` sees them
  unmodified (peeked byte replayed via a small buffering `net.Conn`
  wrapper). The send races against `ctx.Done()`: if nothing is calling our
  `Accept()` anymore (e.g. mid/post-shutdown), the connection is closed
  instead of leaking the goroutine and the connection forever on a blocked
  channel send.
- Classified TLS connections are handled to completion in that same
  goroutine and never reach the channel.
- `Close()` closes the real listener, unblocking the background loop with an
  error that's forwarded through the channel, so `http.Server.Serve`'s loop
  sees it and returns `http.ErrServerClosed` exactly as today.

**Context threading**: the wrapper is constructed with the same `serverCtx`
`run.go` already uses as the server's `BaseContext` (the one canceled only
*after* the graceful drain, per §9 of the original design). Two places need
it, because `Close()` alone only unblocks the listener's `Accept()`, not a
connection already accepted and sitting in a per-connection goroutine:
1. Every per-connection peek goroutine gets a watchdog
   (`select { case <-ctx.Done(): conn.Close(); case <-done: } `) so shutdown
   promptly closes a connection still waiting on its first byte, instead of
   waiting out its individual peek deadline, and the same `ctx` guards the
   classify→channel handoff described above.
2. The transparent-TLS tunnel loop passes `ctx` into each request the same
   way `handleConnect` does (`req.WithContext(ctx)` before `RoundTrip`), so
   in-flight upstream calls are only canceled after the graceful drain, not
   immediately on signal — preserving the existing shutdown-ordering
   guarantee.

## 4. Components touched

- **New `internal/proxyhandler/transparent.go`**: `detectingListener` (the
  wrapper above) plus the per-connection classify/handle logic.
  `NewTransparentListener(inner net.Listener, h *Handler, ctx context.Context) net.Listener`.
- **`internal/proxyhandler/connect.go`**: extract the tail of
  `handleConnect` — `bufio.NewReader(tlsConn)` and the
  `for { ReadRequest; serveTunnelRequest }` loop, including its idle-deadline
  handling — into a shared `h.serveTunnel(ctx, tlsConn, hostname, upstreamAddr)`,
  called by both `handleConnect` (after its CONNECT-target-based handshake,
  passing `upstreamAddr := ensurePort(r.Host, "443")` exactly as today, so a
  CONNECT to a non-default port keeps working) and the new transparent path
  (after its SNI-based handshake, passing `upstreamAddr := ensurePort(hostname, "443")`,
  since SNI carries no port — see §6). Everything from that point on was
  already identical logic; this avoids duplicating it.
- **`internal/proxyhandler/http.go`**: in `handlePlainHTTP`, when
  `r.URL.Scheme`/`Host` are empty and `h.TransparentEnabled`, fill
  `outReq.URL.Scheme = "http"`, `outReq.URL.Host = r.Host` before
  `RoundTrip`. Empty `r.Host` too ⇒ `400 Bad Request` (nothing to
  rule-match or dial). When `TransparentEnabled` is false, this branch is
  skipped — behavior is unchanged from today (`RoundTrip` fails on the
  empty scheme ⇒ `502`, exactly as observed in the POC before this spec).
- **`internal/proxyhandler/logging.go`**: add `Transparent bool` to
  `RequestLog`, set by both the new path and the origin-form fallback, so
  the audit log can distinguish the two trust paths after the fact.
- **`internal/proxyhandler/handler.go`**: add `TransparentEnabled bool`,
  checked by the two call sites above.
- **`cmd/traject/run.go` / `main.go`**: new flag `-disable-transparent-proxy`
  (default `false`, i.e. enabled by default) → `Options.DisableTransparentProxy`.
  When false, `run.go` sets `handler.TransparentEnabled = true` and wraps
  the listener with `proxyhandler.NewTransparentListener(listener, handler, serverCtx)`
  before `server.Serve(...)`.

## 5. Error handling

- No SNI on a transparent-TLS connection ⇒ handshake fails ⇒ closed, logged
  via the existing `client_tls_handshake` error path.
- Empty `Host` on an origin-form plain request ⇒ `400 Bad Request`, logged.
- Rule reject ⇒ unchanged (`403`, bounded body drain) for both new paths —
  both funnel into the same `Rules.Lookup` + existing reject handling
  (`serveTunnelRequest` for HTTPS, `handlePlainHTTP`'s existing reject branch
  for HTTP).
- Upstream dial failure ⇒ unchanged (`502`).
- Peek timeout (client connects, sends nothing) ⇒ connection closed once the
  bounded deadline elapses; not logged as an error (indistinguishable from a
  port scan / idle probe).
- `-disable-transparent-proxy=true` ⇒ both new code paths are fully inert:
  raw TLS connections behave exactly as observed in the POC before this
  spec (connection reset, no rule lookup attempted), and origin-form
  requests behave exactly as today (`502`).

## 6. Known limitations (accepted, not blocking)

- No `SO_ORIGINAL_DST`: rule matching and the upstream dial both key off the
  client-supplied SNI/`Host`, never the real destination IP. This is the
  same trust model `CONNECT` already has today (`traject` never trusts a
  client-supplied destination IP — it always resolves and dials whatever
  hostname it matched the rule against), just extended to a path that has
  no explicit `CONNECT`/absolute-URI "ask" step. Not a new bypass class.
- Non-standard ports on redirected traffic aren't recoverable (SNI carries
  no port; origin-form `Host` is honored as-is if present). Out of scope
  because the motivating use case only redirects the two standard ports.
- Loop safety (proxy and intercepted workload sharing a netns) is a
  deployment concern, not something `traject` can detect or prevent.

## 7. Testing

- **Unit** (`internal/proxyhandler`, run with `-race` per existing
  convention):
  - `http.go`: origin-form request forwarded correctly when
    `TransparentEnabled`; unchanged `502` when not; empty-`Host` origin-form
    ⇒ `400`.
  - `transparent.go`: plain HTTP bytes pass through unmodified; a real
    `tls.Dial` handshake with SNI is intercepted, gets the matching leaf
    cert with `NextProtos` negotiated down to `http/1.1` even when the
    client offers `h2`, and a request sent afterward reaches the upstream
    via the same rule/injection path as CONNECT; a handshake with no SNI is
    rejected and nothing is forwarded.
  - Concurrency: one connection with a delayed first byte must not stall a
    second, immediately-sending connection — proves the decoupled
    accept/classify design in §3 actually holds.
  - Shutdown: canceling `ctx` promptly closes a connection parked mid-peek;
    `Tunnels.CloseAll()` force-closes an established transparent tunnel the
    same way it already does CONNECT tunnels.
- **Manual end-to-end**: re-run `poc/iptables-transparent-proxy/` against
  the fixed binary and confirm both the HTTP and HTTPS `curl` cases that
  failed in the POC (`502`, `SSL routines::wrong version number`) now
  succeed. Folding this into the `docker-compose.e2e.yml`/`e2e/e2e_test.go`
  suite (which would need a `NET_ADMIN` e2e-runner) is left as future work,
  not part of this change.
