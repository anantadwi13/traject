# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`traject` is a Go forward proxy that injects/overwrites HTTP headers on
outbound requests based on rules keyed by destination domain. HTTPS traffic
is intercepted (MITM) via a locally-managed CA so header injection also
works for encrypted requests. Full design: `docs/superpowers/specs/2026-08-29-traject-proxy-design.md`.

## Commands

```bash
make build      # builds ./traject, ./echoserver, ./gentestcert
make test       # go test ./... -race
make vet        # go vet ./...
make fmt        # gofmt -l .  (lists unformatted files; does not rewrite)
make e2e-up     # docker compose -f docker-compose.e2e.yml up --build --abort-on-container-exit --exit-code-from e2e-runner echoserver traject e2e-runner
make e2e-down   # docker compose -f docker-compose.e2e.yml down -v
make clean      # rm -f traject echoserver gentestcert
```

Single test: `go test ./internal/proxyhandler/... -run TestName -race`.

Run locally: `TRAJECT_DATA_DIR=~/.traject ./traject` (defaults to `~/.traject`
if unset; generates a CA there on first run).

## Architecture

Five independently-testable components, one package each:

- **`internal/config`** — parses `rules.yaml` (initial load; polling is
  done elsewhere). Pure types + loading, no runtime behavior. Proxy-level
  settings (listen address, CA paths, upstream trust, reload interval) are
  CLI flags parsed in `cmd/traject/main.go`, not config here.
- **`internal/rules`** — `RuleEngine` holds the compiled rule set behind
  `atomic.Pointer[RuleSet]`: an ordered slice of compiled rules, each
  matching on protocol/host/path/methods (any dimension may be omitted to
  match everything). `Lookup(proto, hostname, path, method)` scans in file
  order — the first full match wins — and never locks; a match yields an
  allow/reject `Decision` with optional request/response header injection.
  `reload.go` polls `rules.yaml`'s mtime on a ticker and atomically swaps
  in a newly compiled set on change; a bad reload logs and keeps the
  previous set.
- **`internal/ca`** — CA Manager. `ca.go`: load-or-generate the root CA
  (RSA 2048, self-signed, ~10y). `leaf.go`: per-hostname ECDSA P-256 leaf
  cert signing, cached in-memory (`map[string]*tls.Certificate` +
  `RWMutex`), concurrent signs for the same new hostname coalesce to one
  operation. `upstream.go`: builds the upstream-verification cert pool from
  `upstream_ca_dir` (system roots + optional extra PEMs).
- **`internal/proxyhandler`** — Request Handler. `handler.go` is the
  `http.Handler` entrypoint that dispatches `CONNECT` to `connect.go`
  (hijack, TLS-terminate with a leaf cert restricted to `NextProtos:
  ["http/1.1"]`, loop reading requests off the tunnel, forward upstream to
  the CONNECT target's actual host:port) and everything else to `http.go`
  (plain HTTP: rewrite headers, forward via a shared `http.Transport`).
  `headers.go` holds the shared inject/hop-by-hop-strip logic, applied to
  both request and response headers, used by both paths; a `reject`
  decision short-circuits before the upstream round trip. `counting.go` wraps request/response bodies in byte-counting
  `io.Reader`/`io.Writer` (streamed, never buffered). `tunnels.go` tracks
  hijacked CONNECT tunnels in a registry so shutdown can force-close them
  (they're invisible to `http.Server.Shutdown`). `logging.go` emits the
  structured per-request JSON log line. `transparent.go` adds
  `detectingListener`, wrapping the raw listener to peek each new
  connection's first byte and split off raw TLS with no preceding CONNECT
  (`peekConn` replays the peeked byte); those are TLS-terminated and
  served directly by `serveTransparentTLS` (leaf cert and rule/dial
  hostname come from the client's SNI, since there's no CONNECT target),
  while everything else passes through unchanged to `http.Server` as
  before.
- **`cmd/traject`** — `main.go` parses CLI flags (listen address, CA
  paths, upstream CA dir, reload interval) plus `TRAJECT_DATA_DIR`/signals,
  and calls `run.go`'s `Run(ctx, dataDir, logger, opts, ready)`, which
  wires all of the above together, starts the rules-reload goroutine, and
  owns the two-phase shutdown (see below). The `ready` param exists so
  `run_test.go` can start a real instance on an ephemeral port in-process.

**Data flow:** `Listener → Handler → RuleEngine.Lookup(proto, host, path,
method) → allow: inject request headers → strip hop-by-hop headers →
http.Transport.RoundTrip → inject response headers → strip hop-by-hop
headers → response copied back to client` (reject: respond `403` without
contacting upstream). The HTTPS/CONNECT path adds a TLS-termination step
via the CA Manager before that same per-request logic runs, once per tunnel,
looping to handle keep-alive.

**Shutdown order matters** (see `run.go`'s comments and spec §9): the HTTP
server's context is deliberately *not* derived from the signal context, so
`server.Shutdown()` can drain in-flight requests to real completion before
the server context is canceled (which stops the reload poller) and hijacked
tunnels are force-closed via the tunnel registry. Getting this order wrong
reintroduces `context.Canceled` errors on in-flight upstream calls during
shutdown.

**Concurrency-sensitive points** (why `-race` is in the standard test
command): the `RuleSet` atomic-pointer swap, and the leaf-cert cache's
coalesced concurrent signing.

## Testing conventions

- Unit tests sit next to their package (`internal/*/*_test.go`) and run with
  `go test ./... -race`.
- Integration-style handler tests spin up a real proxy handler against a
  local `httptest.Server`/`httptest.NewTLSServer`, using an injectable
  `TLSClientConfig` so a local test CA can be trusted instead of system
  roots.
- End-to-end tests (`e2e/e2e_test.go`) are gated by `//go:build e2e` and run
  only via `make e2e-up`, against real containers (`echoserver`, `traject`,
  and `e2e-runner`) wired together in `docker-compose.e2e.yml`. They exercise
  the full path with real DNS resolution on the compose network and a
  generated test CA (`e2e/cmd/gentestcert`) trusted via `upstream_ca_dir`.
  `e2e/cmd/echoserver` is the HTTP+HTTPS test target that reflects what it
  received (method, path, headers, body length) as JSON.
