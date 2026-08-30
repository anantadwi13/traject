# POC: iptables-enforced egress vs. unmodified traject

Question this answers: can we force *all* egress on ports 80/443 out of a
container through `traject` at the network layer (iptables), with no
client-side proxy configuration? And: does today's `traject` (which only
understands CONNECT tunnels and proxy-form HTTP requests) cope with traffic
that arrives that way?

## Topology

- `client` — the only container with `NET_ADMIN`. On startup it resolves
  `traject`'s container IP and adds `iptables nat OUTPUT` `DNAT` rules
  redirecting its own outbound port 80 and 443 traffic to `traject:8080`,
  then curls `echoserver` over both HTTP and HTTPS.
- `traject` — unmodified binary, listening on `:8080`, with an empty
  (allow-all) `rules.yaml`.
- `echoserver` — the repo's e2e test target. Its address is irrelevant to
  whether interception happens (the DNAT rule matches on destination
  *port*, not host), but curling a real service makes the failure mode
  easier to read than curling a black hole.

## Running

```bash
docker compose up --build
```

## Findings (observed, not predicted)

The `iptables` redirect itself works cleanly: `echoserver` never saw
either request; both landed on `traject:8080` instead, confirmed via
`iptables -t nat -L OUTPUT -n -v` in the `client` log.

- **Port 80 case**: `traject` parsed the request and ran a rule lookup
  fine (`host=echoserver`, allowed by the empty ruleset) — origin-form
  request lines parse the same as proxy-form ones as far as
  `net/http.Server` is concerned. It then failed at
  `internal/proxyhandler/http.go:49-55`: `outReq := r.Clone(r.Context())`
  carries over the incoming `r.URL`, which for an origin-form request
  (`GET / HTTP/1.1` + `Host:` header, no CONNECT, no absolute-URI) has
  empty `Scheme`/`Host`. `Transport.RoundTrip` rejects that with
  `unsupported protocol scheme ""`, logged as an `upstream_dial` error,
  and the client gets a `502 Bad Gateway`. Fix shape: when `r.URL.Scheme`
  is empty, fill in `outReq.URL.Scheme`/`Host` from `r.Host` (assuming
  `http`, since this arrived on the plain listener) before calling
  `RoundTrip`.
- **Port 443 case**: no `traject` log line at all — no rule lookup is
  ever attempted. The raw TLS ClientHello lands on the plain
  `http.Server` listener, which can't parse it as an HTTP request line,
  so the connection is just dropped; the client sees a non-TLS response
  and curl reports `SSL routines::wrong version number`. There is
  currently no code path that can terminate TLS without a preceding
  `CONNECT` — that needs peeking the first bytes of a new connection to
  detect a ClientHello vs. an HTTP request line, and reading the SNI,
  before running the same leaf-cert flow `connect.go` already has.

## Re-validated after the fix (2026-08-30)

Re-ran this POC against the `traject` built from
`docs/superpowers/plans/2026-08-30-transparent-proxy-iptables.md`. Both
cases that failed above now succeed: the HTTP request gets a `200` from
`echoserver` (origin-form requests now forward correctly), and the HTTPS
request completes a real TLS handshake and gets a `200` too (the SNI-based
transparent-TLS path now terminates it). The `iptables` rules and the rest
of the topology are unchanged from the original run.

To inspect further:

```bash
docker compose exec client sh
docker compose logs traject
```

## Cleanup

```bash
docker compose down -v
```

## Known-not-real-yet

This only demonstrates the network-layer redirect and its failure mode.
Making it actually work would need `traject` to:
1. Recover the true destination via `SO_ORIGINAL_DST` (available because
   the redirect is a NAT rewrite).
2. Parse the TLS ClientHello's SNI (or peek the `Host` header for plain
   HTTP) before it knows what hostname to rule-match/mint a leaf cert for.
3. Guard against loops if the proxy and the intercepted workload ever
   share a network namespace (not an issue in this topology since they're
   separate containers).
