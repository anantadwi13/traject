# traject — Header-Injecting Forward Proxy

Date: 2026-08-29
Status: Approved for implementation planning
Validation: the CA generation, leaf signing (§4), CONNECT hijack/TLS
termination, header injection, and upstream forwarding (§6) were
exercised end-to-end in a standalone POC before implementation began.
The POC surfaced and this spec now reflects two corrections: leaf certs
need `IPAddresses` (not `DNSNames`) for IP-literal upstreams, and the
upstream dial must preserve the CONNECT target's actual port rather than
assuming 443.

## 1. Goal

`traject` is a Go forward proxy that runs on a host (or any server) and is
used by client VMs (via standard `HTTP_PROXY`/`HTTPS_PROXY` configuration).
Its sole purpose: inject or overwrite HTTP headers on outbound requests,
based on rules keyed by destination domain (exact, or single-level
wildcard). For HTTPS, the proxy performs TLS interception (MITM) using a
locally-managed CA, so header injection also works for encrypted traffic.
Clients must install `traject`'s CA certificate as a trusted root to accept
the proxy's generated leaf certificates.

## 2. High-Level Architecture

Five components, each independently testable:

- **Listener/Server** — a single listener accepting both plain HTTP proxy
  requests and `CONNECT` requests on one port.
- **CA Manager** — loads an existing CA (key+cert) if configured, else
  generates one on first run and persists it. Signs per-hostname leaf
  certificates on demand, cached in memory for the process lifetime.
- **Rule Engine** — holds the current compiled set of domain-match →
  header-map rules; given a hostname, returns the single most-specific
  matching rule's headers, or none.
- **Config Loader** — parses `config.yaml` once at startup; parses
  `rules.yaml` at startup and polls it on an interval for changes, atomically
  swapping the Rule Engine's active rule set.
- **Request Handler** — for plain HTTP: rewrite headers and forward via
  `http.Transport`. For HTTPS: hijack the CONNECT'd connection, TLS-terminate
  with a CA-signed leaf cert, then apply the same header-injection/forwarding
  logic to each decrypted request inside the tunnel.

Data flow: `Listener → Request Handler → Rule Engine (lookup by Host) →
inject headers → strip hop-by-hop headers → http.Transport.RoundTrip →
response back to client`. The HTTPS path adds a TLS-termination step (via
the CA Manager) before that same logic runs, once per CONNECT tunnel.

## 3. Naming & Data Directory

- App/binary name: `traject`.
- Env var prefix: `TRAJECT_`.
- Data directory: `TRAJECT_DATA_DIR`, default `~/.traject`.
- Layout:
  ```
  ~/.traject/
    config.yaml     # static settings, read once at startup
    rules.yaml      # domain -> header rules, polled for hot-reload
    ca.crt          # CA cert (generated if absent, or user-supplied)
    ca.key          # CA private key (chmod 0600)
  ```

## 4. CA Manager

**CA acquisition:**
- `config.yaml` may specify `ca_cert_file` / `ca_key_file` (default:
  `{data_dir}/ca.crt` / `{data_dir}/ca.key`).
- If both exist, load and PEM-decode them.
- Otherwise, generate a new CA: RSA 2048 keypair, self-signed X.509 cert
  with `IsCA: true`, `KeyUsage: CertSign|CRLSign`, ~10 year validity. Write
  both PEM files (key file `chmod 0600`). Log a one-time message pointing at
  the generated `ca.crt` for distribution to client VMs.
- RSA is used for the root specifically for maximum compatibility with
  older OS/VM trust stores.

**Leaf certificate signing (per intercepted host):**
- In-memory cache: `map[string]*tls.Certificate`, guarded by `RWMutex`.
- Cache miss: generate an ECDSA P-256 key, build a leaf cert with a
  random serial, `NotBefore: now-1h`, `NotAfter: min(now+1y, ca.NotAfter)`,
  signed by the CA key. Set `DNSNames: [hostname]` unless hostname parses
  as an IP literal, in which case set `IPAddresses: [ip]` instead — Go's
  TLS verification checks `IPAddresses`, not `DNSNames`, when the
  connection target is an IP (relevant for any upstream reached by IP
  rather than hostname, and confirmed necessary by a POC using an
  IP-literal test upstream). Insert into cache.
- Concurrent signing requests for the same new hostname are coalesced
  (singleflight or equivalent) so signing happens at most once per
  hostname per process lifetime.
- No persistence for leaf certs — process-lifetime cache only; a restart
  clears it.

**Upstream TLS verification:**
- `config.yaml` may specify `upstream_ca_dir`: a directory whose
  `*.crt`/`*.pem` files are PEM-decoded and added to the pool used to
  verify *upstream* (real destination) TLS connections, on top of system
  roots. Default: unset (system roots only). Useful for intercepting
  traffic to internal services with private/internal CAs, and required for
  the e2e test setup (§10).

## 5. Config Format & Rule Engine

**`config.yaml`** (loaded once at startup):
```yaml
listen_addr: ":8080"
ca_cert_file: ""              # optional override; default: {data_dir}/ca.crt
ca_key_file: ""                # optional override; default: {data_dir}/ca.key
upstream_ca_dir: ""            # optional; extra trusted CAs for upstream TLS
reload_interval_seconds: 5     # how often rules.yaml is polled for changes
```

**`rules.yaml`** (polled every `reload_interval_seconds`, hot-reloaded):
```yaml
rules:
  - match: "*.example.com"
    headers:
      X-Api-Key: "abc123"
  - match: "api.internal.com"
    headers:
      Authorization: "Bearer xyz"
      X-Env: "staging"
```
- `match` supports exact hostname or single-level wildcard (`*.example.com`
  matches `foo.example.com`, not `example.com` or `a.b.example.com`; the
  apex domain needs its own explicit rule if it should also match).
- Header conflict resolution: rule headers always overwrite
  (`http.Header.Set`) any client-supplied header of the same name.
- Precedence when multiple rules could match: most-specific match wins
  (exact > deeper wildcard > broader wildcard); no merging across rules.

**Rule Engine internals:**
- Compiled into an exact-match map plus a wildcard list sorted by
  specificity. `Lookup(hostname)` checks exact first, then the wildcard
  list; returns `nil` (pass through unmodified) if nothing matches.
- The compiled rule set lives behind `atomic.Pointer[RuleSet]` — reload
  swaps the pointer in one atomic write; the read path never locks.

**Reload mechanism:**
- A ticker fires every `reload_interval_seconds`. On each tick, `stat`
  `rules.yaml`; if `mtime` changed since the last successful load, re-parse
  it. On success, swap in the new compiled `RuleSet` and log the new rule
  count. On failure, keep serving the previous rule set and log the parse
  error. `config.yaml` is never re-read after startup.

## 6. Request Handler Flow

**Shared header-injection logic** (used by both paths):
```go
func injectHeaders(req *http.Request, ruleHeaders http.Header) {
    for k, v := range ruleHeaders {
        req.Header.Set(k, v[0])
    }
}
```
Both paths strip hop-by-hop headers (`Connection`, `Proxy-Connection`,
`Keep-Alive`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`,
`Proxy-Authenticate`/`Proxy-Authorization`) before forwarding.

**Plain HTTP path** (absolute-URI request line, method ≠ `CONNECT`):
1. Extract hostname from `req.Host` (strip port).
2. `RuleEngine.Lookup(hostname)` → headers or `nil`.
3. `injectHeaders` if matched; strip hop-by-hop headers.
4. Forward via a shared `http.Transport` (`RoundTrip` with `req.Context()`);
   copy response status/headers/body back to the client.
5. Log the request (see §7).

**HTTPS path** (`CONNECT host:443`):
1. Hijack the client connection, write `200 Connection Established`.
2. Extract `hostname` from the CONNECT target (strip the `:port` suffix)
   and separately keep the full CONNECT target as `upstreamAddr`
   (defaulting to port 443 only if the target somehow has no port — a
   CONNECT target should always include one). `hostname` is used for rule
   matching and the leaf cert's identity; `upstreamAddr` is used for the
   actual upstream dial in step 4, so a client CONNECTing to a
   non-standard HTTPS port is forwarded to that same port rather than
   always 443.
   `CAManager.GetLeafCert(hostname)`, then `tls.Server()` the hijacked
   conn with `NextProtos: []string{"http/1.1"}` — the proxy now
   impersonates `hostname` to the client. Restricting ALPN to HTTP/1.1 is
   required because the request loop below only implements HTTP/1.1
   framing; without it, a client offering `h2` would negotiate HTTP/2 and
   the proxy would fail trying to parse binary h2 frames as HTTP/1.1 text.
   Clients transparently fall back to HTTP/1.1 for the intercepted
   connection, which is standard behavior for MITM proxies.
3. Loop reading HTTP requests off that TLS connection (supports
   keep-alive/multiple requests per tunnel). Each request is matched
   against the Rule Engine using the **CONNECT target hostname** (a tunnel
   is bound to one TLS identity/leaf cert — that's the correct match key,
   not a per-request `Host` header), then header-injected and
   hop-by-hop-stripped identically to the HTTP path.
4. Forward upstream over a real TLS client connection to `upstreamAddr`
   (standard certificate verification, extended by `upstream_ca_dir` if
   configured), write the response back over the client-facing TLS
   connection.
5. Log each request the same way, with `scheme: https`.

**Byte counting (streamed, not buffered):** both request and response
bodies are wrapped in a byte-counting `io.Reader`/`io.Writer` as they are
streamed through (`RoundTrip` / `io.Copy`) — no buffering of body content
anywhere. Counts finalize when the copy completes and are logged as
`request_bytes` / `response_bytes`.
```go
type countingReader struct {
    io.Reader
    n int64
}
func (c *countingReader) Read(p []byte) (int, error) {
    n, err := c.Reader.Read(p)
    c.n += int64(n)
    return n, err
}
```

**Error handling:** because the proxy terminates TLS itself, it can always
return a real HTTP response to the client — a failed upstream dial/TLS
handshake or a CA signing failure produces a `502 Bad Gateway` (pre- or
post-hijack, whichever connection is live); malformed client input (bad
CONNECT target, missing `Host`) produces `400 Bad Request`. Read/write
deadlines are set on all connections; the outbound `http.Transport` has
dial and response-header timeouts configured.

## 7. Logging

Structured JSON via `log/slog` to stdout.
- **Startup:** listen address, data dir, CA source (loaded vs. generated +
  path), rule count loaded.
- **Per-request:** `time`, `method`, `scheme`, `host`, `matched_rule`
  (pattern or `-`), `status`, `latency_ms`, `remote_addr`,
  `request_bytes`, `response_bytes`.
- **Reload:** new rule count on success; parse error + "kept previous rule
  set" on failure.
- **Errors:** `host`, `stage` (`leaf_cert_sign` / `upstream_dial` /
  `upstream_tls` / etc.), underlying error message.

## 8. Error Handling Summary

1. **Startup-fatal** (bad data dir, bad `config.yaml`, CA load/generate
   failure, listener bind failure) — log and `os.Exit(1)`.
2. **Rule reload failure** — log, keep previous rule set, keep serving.
3. **Per-connection failure** (leaf cert signing, upstream dial/TLS,
   malformed input) — respond `502`/`400` on that connection, log, close
   only that connection.
4. **Panics** — every connection-handling goroutine recovers, logs with
   stack trace, closes that connection; the process keeps running.

## 9. Context & Graceful Shutdown

- Root context from `signal.NotifyContext` (SIGINT/SIGTERM) in `main`.
- `http.Server.BaseContext` derives from the root context; per-request
  contexts follow normal `net/http` semantics (canceled on client
  disconnect).
- Outbound calls use `req.Context()` (via `http.NewRequestWithContext`),
  so a client disconnect cancels the in-flight upstream call.
- The rules reload poller selects on `ctx.Done()` to exit cleanly.
- Hijacked CONNECT tunnels sit outside `http.Server.Shutdown`'s normal
  bookkeeping, so active tunnel connections are tracked in an explicit
  registry; on shutdown, `Shutdown(ctx)` is called first (stops new
  conns, drains in-flight non-hijacked requests), then the root context is
  canceled to stop the poller, then tracked tunnels are closed.

## 10. Testing Strategy

- **Rule Engine (unit):** exact/wildcard match, precedence, no-match
  passthrough, reload swap (call the reload function directly against a
  temp file).
- **CA Manager (unit):** generate-new-CA, load-existing-CA, leaf cert
  fields/validity, cache hit avoids re-signing, concurrent signing for a
  new hostname coalesces to one operation.
- **Config loader (unit):** valid parse, invalid YAML, defaults applied,
  CA path overrides.
- **Request handler (integration, in-process):** real proxy on
  `localhost:0` against a local `httptest.Server`. Plain HTTP: header
  injection/overwrite, passthrough for non-matching hosts. HTTPS/MITM: the
  proxy struct accepts an optional `TLSClientConfig` injection point
  (nil in production = system roots) so tests can trust a local test CA
  used to sign the `httptest.NewTLSServer`'s cert. Assert header
  injection through the tunnel, precedence, hop-by-hop stripping, and
  `request_bytes`/`response_bytes` against known payload sizes.
- Run the suite with `-race` (rule-set pointer swap and leaf-cert cache
  are the concurrency-sensitive points).
- **End-to-end (Docker Compose):**
  - `echoserver` (`cmd/echoserver`, part of this repo) — listens on HTTP
    and HTTPS, responds with JSON reflecting what it received (method,
    path, headers, body length); its HTTPS cert is signed by a throwaway
    test CA.
  - `traject` — configured with `upstream_ca_dir` pointing at that test
    CA's directory, and `rules.yaml` matching the `echoserver` hostname
    (real DNS resolution via the compose network).
  - `e2e-runner` — a Go test (`//go:build e2e`) on the same compose
    network, using `traject`'s generated `ca.crt` (shared via a mounted
    volume) to build its own client trust pool, sending HTTP and HTTPS
    requests through the proxy to `echoserver`, asserting the echoed
    headers show the injected/overwritten values.
  - Installing the CA into an actual VM's OS trust store is inherently
    manual/environment-specific and is documented as a manual
    verification step (README), not part of the automated suite.

## 11. Project Structure

```
traject/
  cmd/traject/main.go        # entrypoint: env parsing, wiring, startup, shutdown
  cmd/echoserver/main.go     # test-support echo server (HTTP+HTTPS) for e2e
  internal/config/           # config.yaml + rules.yaml types & loading, defaults
  internal/rules/            # RuleEngine: matcher, compiled ruleset, reload poller
  internal/ca/                # CA Manager: load/generate, leaf signing, cache
  internal/proxyhandler/      # HTTP handler, CONNECT/MITM handler, header injection,
                               # hop-by-hop stripping, byte-counting readers/writers
  e2e/                         # docker-compose e2e test (build tag: e2e)
  docker-compose.e2e.yml
  go.mod / go.sum
  README.md                   # setup, CA install instructions per OS/VM
```

Dependencies kept minimal: `gopkg.in/yaml.v3` for parsing, and either
`golang.org/x/sync/singleflight` or a small hand-rolled mutex-based
coalescer for the leaf-cert cache — everything else (TLS, HTTP, hijacking,
`slog`, context, signal handling) is standard library.
