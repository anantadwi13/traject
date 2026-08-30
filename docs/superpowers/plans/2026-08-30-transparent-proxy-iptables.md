# Transparent (iptables-Redirected) Proxying Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `traject` correctly serve traffic transparently redirected to it via `iptables` (no `CONNECT`, no client-side proxy config), on the same port/listener explicit proxy clients already use, without changing any existing explicit-proxy behavior.

**Architecture:** A new listener wrapper (`detectingListener`) peeks the first byte of every accepted connection off a background accept loop (never inside `Accept()` itself, so one slow client can't stall others) and either terminates TLS itself using the client's SNI (raw redirected HTTPS, reusing the CONNECT tunnel's per-request loop) or passes the connection through unchanged to `http.Server` (everything else, including a small fix so origin-form plain HTTP — redirected HTTP — forwards correctly instead of erroring).

**Tech Stack:** Go 1.26, standard library only (`net`, `net/http`, `crypto/tls`) — no new dependencies.

**Spec:** `docs/superpowers/specs/2026-08-30-transparent-proxy-iptables-design.md`

## Global Constraints

- Only ports 80/443 are in scope; no `SO_ORIGINAL_DST` support (spec §1, §6).
- No new dependencies — standard library only.
- All new goroutines/channels must pass `go test ./... -race` (project convention, `CLAUDE.md`).
- Follow existing package conventions: `hostOnly`/`ensurePort` (already in `connect.go`/`http.go`), `discardLogger`/`newTestEngine`/`requestInject`/`proxyClient`/`rawProxyRequest` test helpers (`internal/proxyhandler/handler_http_test.go`), `ca.Generate`/`ca.Load`/`ca.NewLeafManager` (already used by existing tests).
- Enabled by default; `-disable-transparent-proxy` reverts both new code paths to byte-for-byte today's behavior (spec §5).
- The audit log must record `transparent: true/false` on every request (spec §4).

---

## Task 1: Audit log gains a `Transparent` field

**Files:**
- Modify: `internal/proxyhandler/logging.go:5-17` (struct), `internal/proxyhandler/logging.go:20-37` (`LogRequest`)
- Test: `internal/proxyhandler/logging_test.go`

**Interfaces:**
- Produces: `RequestLog.Transparent bool` — every later task that builds a `RequestLog` sets this field explicitly.

- [ ] **Step 1: Write the failing test**

Add to `internal/proxyhandler/logging_test.go`:

```go
func TestLogRequest_EmitsTransparentField(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	LogRequest(logger, RequestLog{Method: "GET", Scheme: "https", Host: "api.example.com", Transparent: true})

	var entry map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if entry["transparent"] != true {
		t.Errorf("transparent = %v, want true", entry["transparent"])
	}
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `go test ./internal/proxyhandler/... -run TestLogRequest_EmitsTransparentField -v`
Expected: FAIL — `unknown field Transparent in struct literal`.

- [ ] **Step 3: Implement**

Replace the `RequestLog` struct in `internal/proxyhandler/logging.go`:

```go
// RequestLog captures the fields logged for every proxied request.
type RequestLog struct {
	Method        string
	Scheme        string
	Host          string
	Path          string
	MatchedRule   string
	Status        int
	LatencyMs     int64
	RemoteAddr    string
	RequestBytes  int64
	ResponseBytes int64
	// Transparent is true when the request arrived via a connection
	// transparently redirected to this listener (e.g. via iptables, no
	// CONNECT, no client-side proxy config) rather than an explicit
	// CONNECT/absolute-URI proxy request. Lets an audit-log reviewer tell
	// the two trust paths apart after the fact.
	Transparent bool
}
```

Replace `LogRequest`:

```go
// LogRequest emits a structured per-request log line.
func LogRequest(logger *slog.Logger, rl RequestLog) {
	matched := rl.MatchedRule
	if matched == "" {
		matched = "-"
	}
	logger.Info("request",
		"method", rl.Method,
		"scheme", rl.Scheme,
		"host", rl.Host,
		"path", rl.Path,
		"matched_rule", matched,
		"status", rl.Status,
		"latency_ms", rl.LatencyMs,
		"remote_addr", rl.RemoteAddr,
		"request_bytes", rl.RequestBytes,
		"response_bytes", rl.ResponseBytes,
		"transparent", rl.Transparent,
	)
}
```

- [ ] **Step 4: Run it to verify it passes**

Run: `go test ./internal/proxyhandler/... -run TestLogRequest -v`
Expected: PASS (both the new test and the two pre-existing `TestLogRequest_*` tests).

- [ ] **Step 5: Commit**

```bash
git add internal/proxyhandler/logging.go internal/proxyhandler/logging_test.go
git commit -m "feat(proxyhandler): add Transparent field to audit log"
```

---

## Task 2: `handlePlainHTTP` forwards origin-form (transparently redirected) requests

**Files:**
- Modify: `internal/proxyhandler/handler.go:14-31` (add field), `internal/proxyhandler/http.go:13-85` (`handlePlainHTTP`)
- Test: `internal/proxyhandler/handler_http_test.go`

**Interfaces:**
- Consumes: `RequestLog.Transparent` (Task 1).
- Produces: `Handler.TransparentEnabled bool` — Task 7 sets this from the new CLI flag.

- [ ] **Step 1: Write the failing tests**

Add to `internal/proxyhandler/handler_http_test.go`:

```go
func TestHandlePlainHTTP_OriginFormRequestForwardsWhenTransparentEnabled(t *testing.T) {
	var receivedHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost = r.Host
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)
	upstreamAddr := upstream.Listener.Addr().String()

	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger(), TransparentEnabled: true}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	// Origin-form request line ("GET /path HTTP/1.1" + Host header, no
	// CONNECT, no absolute-URI) is what a transparently redirected client
	// sends — it doesn't know it's talking to a proxy.
	resp := rawProxyRequest(t, proxySrv.Listener.Addr().String(), "/", upstreamAddr)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
	if receivedHost != upstreamAddr {
		t.Errorf("upstream received Host = %q, want %q", receivedHost, upstreamAddr)
	}
}

func TestHandlePlainHTTP_OriginFormRequestFailsWhenTransparentDisabled(t *testing.T) {
	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()} // TransparentEnabled defaults false
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	resp := rawProxyRequest(t, proxySrv.Listener.Addr().String(), "/", "example.com")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d (today's unchanged behavior)", resp.StatusCode, http.StatusBadGateway)
	}
}

func TestHandlePlainHTTP_OriginFormWithEmptyHostReturns400(t *testing.T) {
	h := &Handler{Rules: newTestEngine(t, &config.RawRules{}), Transport: &http.Transport{}, Logger: discardLogger(), TransparentEnabled: true}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = ""
	rec := httptest.NewRecorder()

	h.handlePlainHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/proxyhandler/... -run TestHandlePlainHTTP_OriginForm -v`
Expected: FAIL — `unknown field TransparentEnabled in struct literal Handler` (first two), and the third fails with status 502 instead of 400.

- [ ] **Step 3: Implement**

In `internal/proxyhandler/handler.go`, add a field to `Handler`:

```go
type Handler struct {
	Rules     *rules.Engine
	Transport *http.Transport
	Leafs     *ca.LeafManager
	Tunnels   *TunnelRegistry
	Logger    *slog.Logger

	// TransparentEnabled turns on support for traffic transparently
	// redirected to this listener (e.g. via iptables, no CONNECT, no
	// client-side proxy config): handlePlainHTTP falls back to r.Host for
	// origin-form requests, and (via the transparent listener wrapper —
	// see transparent.go) raw TLS connections with no CONNECT are
	// terminated using the client's SNI. False by default so existing
	// explicit-proxy-only deployments see no behavior change.
	TransparentEnabled bool

	rejectDrainLimit   int64
	rejectDrainTimeout time.Duration
}
```

In `internal/proxyhandler/http.go`, replace `handlePlainHTTP`:

```go
func (h *Handler) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	hostname := hostOnly(r.Host)

	// A forward proxy also receives absolute-form request URIs ("GET
	// https://host/path HTTP/1.1", with no CONNECT), and RoundTrip below
	// honors r.URL.Scheme — so such a request really is forwarded over
	// HTTPS and must be matched as https, or a client could bypass a
	// `proto: https` rule just by writing the scheme into the request
	// line. An empty scheme means a relative-form request line: either a
	// transparently redirected client (which never sends CONNECT or an
	// absolute-URI) or, when TransparentEnabled is false, the ordinary
	// plain-HTTP proxy case.
	proto := "http"
	if s := strings.ToLower(r.URL.Scheme); s != "" {
		proto = s
	}

	// transparent is true only for an origin-form request while
	// TransparentEnabled is set — never for CONNECT (handled elsewhere)
	// or an absolute-URI request (r.URL.Scheme is non-empty above).
	transparent := false
	if h.TransparentEnabled && r.URL.Scheme == "" {
		if hostname == "" {
			// No Host header at all: nothing to rule-match or dial.
			LogRequest(h.Logger, RequestLog{
				Method:      r.Method,
				Scheme:      proto,
				Path:        r.URL.Path,
				Status:      http.StatusBadRequest,
				LatencyMs:   time.Since(start).Milliseconds(),
				RemoteAddr:  r.RemoteAddr,
				Transparent: true,
			})
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		transparent = true
	}

	decision := h.Rules.Lookup(proto, hostname, r.URL.Path, r.Method)

	if decision.Action == rules.ActionReject {
		LogRequest(h.Logger, RequestLog{
			Method:      r.Method,
			Scheme:      proto,
			Host:        hostname,
			Path:        r.URL.Path,
			MatchedRule: decision.Pattern,
			Status:      http.StatusForbidden,
			LatencyMs:   time.Since(start).Milliseconds(),
			RemoteAddr:  r.RemoteAddr,
			Transparent: transparent,
		})
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	InjectHeaders(r.Header, decision.RequestHeaders)
	StripHopByHopHeaders(r.Header)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if transparent {
		// Origin-form request: r.URL carries no scheme/host of its own
		// (that's exactly what makes it origin-form), so RoundTrip below
		// would otherwise reject it with "unsupported protocol scheme
		// \"\"". This listener only ever receives plaintext HTTP on this
		// code path — the TLS case is handled entirely by the
		// transparent listener wrapper before http.Server ever sees it
		// (see transparent.go) — so http is always the correct scheme
		// here.
		outReq.URL.Scheme = "http"
		outReq.URL.Host = r.Host
	}

	reqCounter := &CountingReader{Reader: r.Body}
	outReq.Body = io.NopCloser(reqCounter)

	resp, err := h.Transport.RoundTrip(outReq)
	if err != nil {
		LogError(h.Logger, hostname, "upstream_dial", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	InjectHeaders(resp.Header, decision.ResponseHeaders)
	StripHopByHopHeaders(resp.Header)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)

	respCounter := &CountingWriter{Writer: w}
	io.Copy(respCounter, resp.Body)

	LogRequest(h.Logger, RequestLog{
		Method:        r.Method,
		Scheme:        proto,
		Host:          hostname,
		Path:          r.URL.Path,
		MatchedRule:   decision.Pattern,
		Status:        resp.StatusCode,
		LatencyMs:     time.Since(start).Milliseconds(),
		RemoteAddr:    r.RemoteAddr,
		RequestBytes:  reqCounter.N,
		ResponseBytes: respCounter.N,
		Transparent:   transparent,
	})
}
```

(`hostOnly` below it is unchanged.)

- [ ] **Step 4: Run to verify tests pass**

Run: `go test ./internal/proxyhandler/... -run TestHandlePlainHTTP -v`
Expected: PASS — including all pre-existing `TestHandlePlainHTTP_*` tests (no regression).

- [ ] **Step 5: Run the full package test suite**

Run: `go test ./internal/proxyhandler/... -race`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/proxyhandler/handler.go internal/proxyhandler/http.go internal/proxyhandler/handler_http_test.go
git commit -m "feat(proxyhandler): forward origin-form requests when transparent mode is enabled"
```

---

## Task 3: Extract a shared tunnel loop, threading `transparent` into it

**Files:**
- Modify: `internal/proxyhandler/connect.go` (add `"context"` import; `handleConnect`; extract `serveTunnel`; `serveTunnelRequest` signature)
- Test: `internal/proxyhandler/connect_test.go`

**Interfaces:**
- Consumes: `RequestLog.Transparent` (Task 1).
- Produces: `h.serveTunnel(ctx context.Context, tlsConn net.Conn, hostname, upstreamAddr string, transparent bool)` — Task 6 calls this after its own SNI-based handshake.
- Produces (signature change): `h.serveTunnelRequest(clientConn net.Conn, req *http.Request, hostname, upstreamAddr string, transparent bool) bool` (previously without the trailing `transparent` parameter).

- [ ] **Step 1: Write the failing test**

Add to `internal/proxyhandler/connect_test.go` (it already imports everything this needs):

```go
func TestServeTunnelRequest_LogsTransparentFlag(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	upstreamAddr := upstream.Listener.Addr().String()
	hostname := hostOnly(upstreamAddr)

	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	h := &Handler{
		Rules:     newTestEngine(t, &config.RawRules{}),
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Logger:    logger,
	}

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { clientConn.Close() })

	req := httptest.NewRequest(http.MethodGet, "/", nil)

	done := make(chan struct{})
	go func() {
		h.serveTunnelRequest(serverConn, req, hostname, upstreamAddr, true)
		close(done)
	}()

	resp, err := http.ReadResponse(bufio.NewReader(clientConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	<-done

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var entry map[string]interface{}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if entry["transparent"] != true {
		t.Errorf("transparent = %v, want true", entry["transparent"])
	}
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `go test ./internal/proxyhandler/... -run TestServeTunnelRequest_LogsTransparentFlag -v`
Expected: FAIL — `not enough arguments in call to h.serveTunnelRequest`.

- [ ] **Step 3: Implement**

Add `"context"` to `connect.go`'s import block.

Replace `handleConnect` (drop its tail — the `reader := bufio.NewReader...` loop — replacing it with a call to the new `serveTunnel`):

```go
func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request) {
	// Tied to http.Server.BaseContext, which is canceled once the graceful
	// drain has finished (hijacked tunnels are outside that drain and are
	// additionally force-closed via the tunnel registry).
	ctx := r.Context()
	hostname := hostOnly(r.Host)
	// upstreamAddr keeps the CONNECT target's port (defaulting to 443 if
	// somehow absent) — hostname alone would make RoundTrip default to
	// 443 even when the client CONNECTed to a non-standard HTTPS port.
	upstreamAddr := ensurePort(r.Host, "443")

	leaf, err := h.Leafs.GetCertificate(hostname)
	if err != nil {
		LogError(h.Logger, hostname, "leaf_cert_sign", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		LogError(h.Logger, hostname, "hijack", err)
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
	})
	defer tlsConn.Close()

	h.Tunnels.Add(tlsConn)
	defer h.Tunnels.Remove(tlsConn)

	if err := tlsConn.Handshake(); err != nil {
		LogError(h.Logger, hostname, "client_tls_handshake", err)
		return
	}

	h.serveTunnel(ctx, tlsConn, hostname, upstreamAddr, false)
}

// serveTunnel drives one already TLS-terminated tunnel connection: it
// reads HTTP requests off it one at a time and serves each through
// serveTunnelRequest, until the client stops sending requests, an error
// occurs, or the tunnel is closed. hostname/upstreamAddr/transparent are
// forwarded unchanged to serveTunnelRequest for rule matching, dialing,
// and audit logging. Used by both handleConnect (CONNECT-target-based
// handshake, transparent=false) and the transparent-TLS path in
// transparent.go (SNI-based handshake, transparent=true) — from here on
// the two are identical.
func (h *Handler) serveTunnel(ctx context.Context, tlsConn net.Conn, hostname, upstreamAddr string, transparent bool) {
	reader := bufio.NewReader(tlsConn)
	for {
		// Bound how long the tunnel may sit waiting for the next request:
		// a client that connects and then goes silent would otherwise
		// park this goroutine, its file descriptor and its tunnel-registry
		// entry forever.
		tlsConn.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))

		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				LogError(h.Logger, hostname, "read_tunnel_request", err)
			}
			return
		}
		// The request line and headers are in; clear the deadline so
		// streaming a large or slow request body isn't cut short by the
		// idle timeout.
		tlsConn.SetReadDeadline(time.Time{})

		req.RemoteAddr = tlsConn.RemoteAddr().String()
		req = req.WithContext(ctx) // so RoundTrip below honors server shutdown

		if h.serveTunnelRequest(tlsConn, req, hostname, upstreamAddr, transparent) {
			return
		}
	}
}
```

Update `serveTunnelRequest`'s signature and both `LogRequest` calls inside it:

```go
func (h *Handler) serveTunnelRequest(clientConn net.Conn, req *http.Request, hostname, upstreamAddr string, transparent bool) bool {
	start := time.Now()

	decision := h.Rules.Lookup("https", hostname, req.URL.Path, req.Method)

	if decision.Action == rules.ActionReject {
		limit, timeout := h.rejectDrainBounds()
		clientConn.SetReadDeadline(time.Now().Add(timeout))
		n, drainErr := io.CopyN(io.Discard, req.Body, limit+1)
		req.Body.Close()
		clientConn.SetReadDeadline(time.Time{})
		drained := drainErr == io.EOF && n <= limit

		LogRequest(h.Logger, RequestLog{
			Method:      req.Method,
			Scheme:      "https",
			Host:        hostname,
			Path:        req.URL.Path,
			MatchedRule: decision.Pattern,
			Status:      http.StatusForbidden,
			LatencyMs:   time.Since(start).Milliseconds(),
			RemoteAddr:  req.RemoteAddr,
			Transparent: transparent,
		})
		writeErrorResponse(clientConn, http.StatusForbidden)
		return !drained
	}

	InjectHeaders(req.Header, decision.RequestHeaders)
	StripHopByHopHeaders(req.Header)

	req.URL.Scheme = "https"
	req.URL.Host = upstreamAddr
	req.RequestURI = ""

	reqCounter := &CountingReader{Reader: req.Body}
	req.Body = io.NopCloser(reqCounter)

	resp, err := h.Transport.RoundTrip(req)
	if err != nil {
		LogError(h.Logger, hostname, "upstream_tls", err)
		writeErrorResponse(clientConn, http.StatusBadGateway)
		return true
	}
	defer resp.Body.Close()

	InjectHeaders(resp.Header, decision.ResponseHeaders)
	StripHopByHopHeaders(resp.Header)

	respCounter := &CountingReader{Reader: resp.Body}
	resp.Body = io.NopCloser(respCounter)

	if err := resp.Write(clientConn); err != nil {
		return true
	}

	LogRequest(h.Logger, RequestLog{
		Method:        req.Method,
		Scheme:        "https",
		Host:          hostname,
		Path:          req.URL.Path,
		MatchedRule:   decision.Pattern,
		Status:        resp.StatusCode,
		LatencyMs:     time.Since(start).Milliseconds(),
		RemoteAddr:    req.RemoteAddr,
		RequestBytes:  reqCounter.N,
		ResponseBytes: respCounter.N,
		Transparent:   transparent,
	})

	return false
}
```

Everything else in `connect.go` (`ensurePort`, `rejectDrainBounds`, `writeErrorResponse`, the constants) is unchanged.

- [ ] **Step 4: Run to verify it passes**

Run: `go test ./internal/proxyhandler/... -run 'TestHandleConnect|TestServeTunnelRequest' -race -v`
Expected: PASS — every pre-existing `TestHandleConnect_*` test (proving the extraction changed no behavior) plus the new test.

- [ ] **Step 5: Run the full package test suite**

Run: `go test ./internal/proxyhandler/... -race`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/proxyhandler/connect.go internal/proxyhandler/connect_test.go
git commit -m "refactor(proxyhandler): extract serveTunnel, thread transparent flag into audit log"
```

---

## Task 4: `peekConn` — a `net.Conn` that replays already-read bytes

**Files:**
- Create: `internal/proxyhandler/transparent.go`
- Test: `internal/proxyhandler/transparent_test.go`

**Interfaces:**
- Produces: `peekConn{Conn net.Conn, peeked *bytes.Reader}` (embeds `net.Conn`, overrides `Read`) — Task 5 constructs this after peeking a connection's first byte.

- [ ] **Step 1: Write the failing tests**

Create `internal/proxyhandler/transparent_test.go`:

```go
package proxyhandler

import (
	"bytes"
	"io"
	"net"
	"testing"
)

func TestPeekConn_ReplaysPeekedBytesBeforeUnderlyingReads(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	t.Cleanup(func() { server.Close() })

	go func() {
		client.Write([]byte("hello world"))
	}()

	// Simulate having already peeked 2 bytes directly off server, the way
	// classify (Task 5) will.
	peeked := make([]byte, 2)
	if _, err := io.ReadFull(server, peeked); err != nil {
		t.Fatalf("peek read: %v", err)
	}

	pc := &peekConn{Conn: server, peeked: bytes.NewReader(peeked)}

	got := make([]byte, len("hello world"))
	if _, err := io.ReadFull(pc, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != "hello world" {
		t.Errorf("got %q, want %q", got, "hello world")
	}
}

func TestPeekConn_CloseClosesUnderlyingConn(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })

	pc := &peekConn{Conn: server, peeked: bytes.NewReader(nil)}
	if err := pc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := client.Write([]byte("x")); err == nil {
		t.Error("write on peer succeeded after peekConn.Close, want error")
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/proxyhandler/... -run TestPeekConn -v`
Expected: FAIL — `undefined: peekConn` (compile error).

- [ ] **Step 3: Implement**

Create `internal/proxyhandler/transparent.go`:

```go
package proxyhandler

import (
	"bytes"
	"net"
)

// peekConn is a net.Conn that has already had a few bytes read off the
// underlying connection (to classify it — see detectingListener below)
// and replays them before resuming normal reads. Every other method
// forwards to the underlying conn unchanged (via embedding), so it's a
// transparent stand-in wherever a net.Conn is expected — including
// handing it to http.Server or to tls.Server.
type peekConn struct {
	net.Conn
	peeked *bytes.Reader
}

func (c *peekConn) Read(p []byte) (int, error) {
	if c.peeked.Len() > 0 {
		return c.peeked.Read(p)
	}
	return c.Conn.Read(p)
}
```

- [ ] **Step 4: Run to verify it passes**

Run: `go test ./internal/proxyhandler/... -run TestPeekConn -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/proxyhandler/transparent.go internal/proxyhandler/transparent_test.go
git commit -m "feat(proxyhandler): add peekConn, a net.Conn that replays peeked bytes"
```

---

## Task 5: `detectingListener` — non-blocking accept/classify, passthrough branch

**Files:**
- Modify: `internal/proxyhandler/transparent.go`
- Test: `internal/proxyhandler/transparent_test.go`

**Interfaces:**
- Consumes: `peekConn` (Task 4).
- Produces: `NewTransparentListener(inner net.Listener, h *Handler, ctx context.Context) net.Listener` — Task 7 calls this from `run.go`.

- [ ] **Step 1: Write the failing tests**

Add to `internal/proxyhandler/transparent_test.go`:

```go
func TestDetectingListener_PassesNonTLSConnectionsThroughUnmodified(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { inner.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	l := NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	client, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	want := []byte("GET / HTTP/1.1\r\n\r\n")
	if _, err := client.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("Accept: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return the passthrough connection in time")
	}
	t.Cleanup(func() { serverConn.Close() })

	got := make([]byte, len(want))
	if _, err := io.ReadFull(serverConn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestDetectingListener_SlowConnectionDoesNotBlockAnother(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { inner.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	l := NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	slow, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial slow: %v", err)
	}
	t.Cleanup(func() { slow.Close() })
	// Deliberately send nothing on slow — it will sit in its peek read
	// until peekDeadline elapses.

	fast, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial fast: %v", err)
	}
	t.Cleanup(func() { fast.Close() })
	if _, err := fast.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := l.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	select {
	case conn := <-accepted:
		got := make([]byte, len("ping"))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if string(got) != "ping" {
			t.Errorf("got %q, want %q", got, "ping")
		}
		conn.Close()
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Accept did not return the fast connection promptly — a slow connection is blocking classification")
	}
}

func TestDetectingListener_ContextCancelClosesConnectionParkedInPeek(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { inner.Close() })

	ctx, cancel := context.WithCancel(context.Background())

	_ = NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	conn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	// Send nothing — the connection is now parked in classify's peek read.

	time.Sleep(100 * time.Millisecond)
	cancel()

	conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("read succeeded, want the peer to have closed the connection on ctx cancel")
	}
}

func TestDetectingListener_CloseUnblocksAccept(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	l := NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	acceptErr := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		acceptErr <- err
	}()

	time.Sleep(50 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case err := <-acceptErr:
		if err == nil {
			t.Error("Accept returned nil error after Close, want a non-nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
}
```

Add the new imports these tests need (`context`, `io`, `net`, `testing`, `time`) to `transparent_test.go`'s import block.

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/proxyhandler/... -run TestDetectingListener -v`
Expected: FAIL — `undefined: NewTransparentListener` (compile error).

- [ ] **Step 3: Implement**

Append to `internal/proxyhandler/transparent.go` (and update its import block to add `context`, `io`, `time`):

```go
package proxyhandler

import (
	"bytes"
	"context"
	"io"
	"net"
	"time"
)

// peekDeadline bounds how long a newly accepted connection has to send its
// first byte before it's classified. Deliberately short and independent of
// http.Server's ReadHeaderTimeout: a legitimate client sends its first byte
// immediately after connecting, and this deadline elapses before
// ReadHeaderTimeout even starts counting (that only begins once http.Server
// itself starts reading a passed-through connection) — reusing the same
// budget would double the slowloris window this proxy is otherwise
// protected against.
const peekDeadline = 2 * time.Second

// tlsHandshakeRecordType is the first byte of every TLS record, including a
// ClientHello. No standard HTTP method (all uppercase ASCII letters) can
// collide with it, so a single-byte peek reliably tells a raw TLS
// connection (no preceding CONNECT) apart from anything http.Server can
// parse as a request line.
const tlsHandshakeRecordType = 0x16

// ... (peekConn from Task 4 stays above this) ...

// detectingListener wraps a net.Listener, splitting incoming connections
// into two kinds without a separate port: raw TLS connections with no
// preceding CONNECT (transparently redirected HTTPS) are handled to
// completion right here; everything else is handed to Accept's caller
// unchanged. See docs/superpowers/specs/2026-08-30-transparent-proxy-iptables-design.md §3.
type detectingListener struct {
	inner net.Listener
	h     *Handler
	ctx   context.Context

	// out is deliberately never closed: a classify goroutine might still
	// be trying to send on it around the same time the accept loop below
	// sends its own terminal error (e.g. during shutdown, before ctx is
	// canceled — see run.go's shutdown-ordering comment), and closing a
	// channel two goroutines can send on risks a "send on closed channel"
	// panic. Each classify goroutine already races its send against
	// ctx.Done() instead, which is what actually bounds how long a
	// connection can wait once nothing is reading from out anymore.
	out chan acceptResult
}

type acceptResult struct {
	conn net.Conn
	err  error
}

// NewTransparentListener wraps inner so that raw TLS connections
// transparently redirected to this listener (via iptables, with no
// CONNECT) are TLS-terminated and served directly, while every other
// connection (CONNECT, absolute-URI, and origin-form requests) passes
// through unchanged for http.Server to handle as it already does today.
// ctx should be the same context passed as the http.Server's BaseContext,
// so shutdown ordering matches the existing CONNECT-tunnel behavior.
func NewTransparentListener(inner net.Listener, h *Handler, ctx context.Context) net.Listener {
	l := &detectingListener{
		inner: inner,
		h:     h,
		ctx:   ctx,
		out:   make(chan acceptResult),
	}
	go l.acceptLoop()
	return l
}

// acceptLoop calls the real listener's Accept as fast as connections
// arrive; classifying each one (which may block on a client's first byte)
// happens in its own goroutine so one slow connection can never stall
// accepting the next one.
func (l *detectingListener) acceptLoop() {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			l.out <- acceptResult{err: err}
			return
		}
		go l.classify(conn)
	}
}

// classify peeks the first byte of conn and either hands it off unchanged
// (non-TLS) or takes over serving it entirely (TLS). It never blocks the
// accept loop above.
func (l *detectingListener) classify(conn net.Conn) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-l.ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	conn.SetReadDeadline(time.Now().Add(peekDeadline))
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})

	pc := &peekConn{Conn: conn, peeked: bytes.NewReader(b[:])}

	if b[0] == tlsHandshakeRecordType {
		// Not yet TLS-terminated — the next task replaces this branch
		// with SNI-based interception. For now, a raw TLS connection is
		// simply closed (the same outcome as before this feature
		// existed: no code path could make sense of it).
		pc.Close()
		return
	}

	select {
	case l.out <- acceptResult{conn: pc}:
	case <-l.ctx.Done():
		pc.Close()
	}
}

func (l *detectingListener) Accept() (net.Conn, error) {
	r := <-l.out
	return r.conn, r.err
}

func (l *detectingListener) Close() error   { return l.inner.Close() }
func (l *detectingListener) Addr() net.Addr { return l.inner.Addr() }
```

- [ ] **Step 4: Run to verify it passes**

Run: `go test ./internal/proxyhandler/... -run TestDetectingListener -race -v`
Expected: PASS.

- [ ] **Step 5: Run the full package test suite**

Run: `go test ./internal/proxyhandler/... -race`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/proxyhandler/transparent.go internal/proxyhandler/transparent_test.go
git commit -m "feat(proxyhandler): add detectingListener with non-blocking accept/classify"
```

---

## Task 6: Terminate transparent TLS connections using the client's SNI

**Files:**
- Modify: `internal/proxyhandler/transparent.go` (`classify`'s TLS branch; new `serveTransparentTLS`)
- Test: `internal/proxyhandler/transparent_test.go`

**Interfaces:**
- Consumes: `h.serveTunnel` (Task 3), `h.Leafs.GetCertificate` (existing `ca.LeafManager`), `h.Tunnels.Add`/`Remove` (existing `TunnelRegistry`), `hostOnly`/`ensurePort` (existing).
- Produces: `h.serveTransparentTLS(ctx context.Context, conn net.Conn)`.

- [ ] **Step 1: Write the failing tests**

Add to `internal/proxyhandler/transparent_test.go` (needs `bufio`, `crypto/tls`, `crypto/x509`, `net/http`, `github.com/anantadwi13/traject/internal/ca`, `github.com/anantadwi13/traject/internal/config` added to its imports):

```go
func TestTransparentTLS_InterceptsAndForwardsWithRuleInjection(t *testing.T) {
	var received http.Header
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}

	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}})

	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := NewTransparentListener(inner, h, ctx)
	t.Cleanup(func() { l.Close() })

	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)

	// A real transparently-redirected client: dials the proxy directly (no
	// CONNECT) and TLS-handshakes with the real destination's hostname as
	// SNI, offering ALPN h2 like most modern HTTPS clients do.
	rawConn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		RootCAs:    clientPool,
		ServerName: upstreamHost,
		NextProtos: []string{"h2", "http/1.1"},
	})
	t.Cleanup(func() { tlsConn.Close() })
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Errorf("negotiated protocol = %q, want %q", got, "http/1.1")
	}

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Api-Key", "client-value")
	req.Host = upstreamHost
	if err := req.Write(tlsConn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

func TestTransparentTLS_NoSNIIsRejected(t *testing.T) {
	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	h := &Handler{
		Rules:   newTestEngine(t, &config.RawRules{}),
		Leafs:   ca.NewLeafManager(testCA),
		Tunnels: NewTunnelRegistry(),
		Logger:  discardLogger(),
	}

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := NewTransparentListener(inner, h, ctx)
	t.Cleanup(func() { l.Close() })

	rawConn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { rawConn.Close() })

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	tlsConn := tls.Client(rawConn, &tls.Config{RootCAs: clientPool}) // no ServerName set
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("handshake succeeded, want it rejected for missing SNI")
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/proxyhandler/... -run TestTransparentTLS -v`
Expected: FAIL — `TestTransparentTLS_InterceptsAndForwardsWithRuleInjection` times out/fails reading the response (the connection is just closed by `classify`'s current stub); `TestTransparentTLS_NoSNIIsRejected` actually already passes by coincidence (any TLS handshake against today's stub fails, since the stub closes the raw connection immediately without completing a handshake at all) — note that in the plan but proceed, since the *first* test proves the stub needs replacing.

- [ ] **Step 3: Implement**

In `internal/proxyhandler/transparent.go`, replace the TLS branch inside `classify`:

```go
	if b[0] == tlsHandshakeRecordType {
		l.h.serveTransparentTLS(l.ctx, pc)
		return
	}
```

Add `"crypto/tls"` and `"errors"` to the import block, and append `serveTransparentTLS`:

```go
// serveTransparentTLS terminates TLS on a connection that arrived with no
// preceding CONNECT (transparently redirected via iptables, not an
// explicit proxy client). The client's SNI is the only signal available
// for which hostname to present a leaf certificate for and, later, which
// hostname to rule-match and dial upstream — there is no CONNECT target to
// fall back on, and no SO_ORIGINAL_DST support (see the spec's §6). A
// ClientHello with no SNI is rejected outright: there is nothing to match
// or dial.
func (h *Handler) serveTransparentTLS(ctx context.Context, conn net.Conn) {
	var hostname string
	tlsConn := tls.Server(conn, &tls.Config{
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			if hi.ServerName == "" {
				return nil, errors.New("no SNI presented")
			}
			hostname = hostOnly(hi.ServerName)
			leaf, err := h.Leafs.GetCertificate(hostname)
			if err != nil {
				return nil, err
			}
			// Pinned to http/1.1 for the same reason handleConnect pins
			// it: the tunnel loop below only ever speaks HTTP/1.1 framing
			// (serveTunnelRequest writes upstream responses back with
			// resp.Write), and a real transparently-redirected client is
			// far more likely to offer ALPN h2 than an explicit CONNECT
			// client is.
			return &tls.Config{
				Certificates: []tls.Certificate{*leaf},
				NextProtos:   []string{"http/1.1"},
			}, nil
		},
	})
	defer tlsConn.Close()

	if err := tlsConn.Handshake(); err != nil {
		LogError(h.Logger, hostname, "client_tls_handshake", err)
		return
	}

	h.Tunnels.Add(tlsConn)
	defer h.Tunnels.Remove(tlsConn)

	h.serveTunnel(ctx, tlsConn, hostname, ensurePort(hostname, "443"), true)
}
```

- [ ] **Step 4: Run to verify it passes**

Run: `go test ./internal/proxyhandler/... -run TestTransparentTLS -race -v`
Expected: PASS.

- [ ] **Step 5: Run the full package test suite**

Run: `go test ./internal/proxyhandler/... -race`
Expected: PASS — every test in the package, including all pre-existing `TestHandleConnect_*`/`TestHandlePlainHTTP_*` tests.

- [ ] **Step 6: Commit**

```bash
git add internal/proxyhandler/transparent.go internal/proxyhandler/transparent_test.go
git commit -m "feat(proxyhandler): terminate transparently redirected TLS using client SNI"
```

---

## Task 7: Wire into `run.go`/`main.go` behind `-disable-transparent-proxy`

**Files:**
- Modify: `cmd/traject/run.go` (`Options` struct; listener wiring), `cmd/traject/main.go` (new flag)
- Test: `cmd/traject/run_test.go`

**Interfaces:**
- Consumes: `Handler.TransparentEnabled` (Task 2), `proxyhandler.NewTransparentListener` (Task 5/6).
- Produces: `Options.DisableTransparentProxy bool`.

- [ ] **Step 1: Write the failing tests**

Add to `cmd/traject/run_test.go` (needs `"bufio"` added to its import block):

```go
func TestRun_TransparentTLSInterceptedByDefault(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)

	upstreamHost, _, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	dataDir := t.TempDir()
	upstreamCADir := filepath.Join(dataDir, "upstream-cas")
	if err := os.MkdirAll(upstreamCADir, 0o755); err != nil {
		t.Fatalf("mkdir upstream CA dir: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(upstreamCADir, "upstream.crt"), certPEM, 0o644); err != nil {
		t.Fatalf("write upstream CA: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ready := make(chan string, 1)
	opts := Options{ListenAddr: "127.0.0.1:0", UpstreamCADir: upstreamCADir}
	go func() { _ = Run(ctx, dataDir, logger, opts, ready) }()

	var addr string
	select {
	case addr = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready in time")
	}

	rootCA, err := ca.Load(filepath.Join(dataDir, "ca.crt"), filepath.Join(dataDir, "ca.key"))
	if err != nil {
		t.Fatalf("load generated CA: %v", err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AddCert(rootCA.Cert)

	rawConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { rawConn.Close() })

	tlsConn := tls.Client(rawConn, &tls.Config{RootCAs: clientPool, ServerName: upstreamHost})
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Host = upstreamHost
	if err := req.Write(tlsConn); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
}

func TestRun_TransparentOriginFormHTTPSucceedsByDefault(t *testing.T) {
	var receivedHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost = r.Host
		w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)
	upstreamAddr := upstream.Listener.Addr().String()

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ready := make(chan string, 1)
	go func() { _ = Run(ctx, dataDir, logger, Options{ListenAddr: "127.0.0.1:0"}, ready) }()

	var addr string
	select {
	case addr = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready in time")
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + upstreamAddr + "\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Errorf("response = %d %q, want 200 %q", resp.StatusCode, body, "ok")
	}
	if receivedHost != upstreamAddr {
		t.Errorf("upstream received Host = %q, want %q", receivedHost, upstreamAddr)
	}
}

func TestRun_DisableTransparentProxyOptionRejectsRedirectedTraffic(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)
	upstreamHost, _, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ready := make(chan string, 1)
	opts := Options{ListenAddr: "127.0.0.1:0", DisableTransparentProxy: true}
	go func() { _ = Run(ctx, dataDir, logger, opts, ready) }()

	var addr string
	select {
	case addr = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready in time")
	}

	rootCA, err := ca.Load(filepath.Join(dataDir, "ca.crt"), filepath.Join(dataDir, "ca.key"))
	if err != nil {
		t.Fatalf("load generated CA: %v", err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AddCert(rootCA.Cert)

	rawConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { rawConn.Close() })
	tlsConn := tls.Client(rawConn, &tls.Config{RootCAs: clientPool, ServerName: upstreamHost})
	if err := tlsConn.Handshake(); err == nil {
		t.Error("handshake succeeded with -disable-transparent-proxy set, want it rejected (no code path terminates raw TLS without CONNECT)")
	}

	// Origin-form plain HTTP must also be unaffected by this option: still
	// fails exactly as it did before this feature existed.
	plainConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { plainConn.Close() })
	if _, err := plainConn.Write([]byte("GET / HTTP/1.1\r\nHost: " + upstreamHost + "\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(plainConn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./cmd/traject/... -run 'TestRun_Transparent|TestRun_DisableTransparentProxy' -v`
Expected: FAIL — `unknown field DisableTransparentProxy in struct literal Options`, and (once that's stubbed to compile) the default-enabled tests time out/fail since nothing wraps the listener yet.

- [ ] **Step 3: Implement**

In `cmd/traject/run.go`, add a field to `Options` (after `AuditLogFile`):

```go
	// DisableTransparentProxy turns off support for traffic transparently
	// redirected to this listener (e.g. via iptables, with no CONNECT and
	// no client-side proxy configuration). Enabled by default; set this to
	// revert to only serving explicit proxy clients (CONNECT and
	// absolute-URI requests), exactly as traject behaved before this
	// option existed.
	DisableTransparentProxy bool
```

Move the `serverCtx` block up so it's available before wrapping the listener, and wrap it:

```go
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	if ready != nil {
		ready <- listener.Addr().String()
	}

	// The server gets its own context, deliberately NOT derived from the
	// signal context: per spec §9, Shutdown runs first and must be able to
	// drain in-flight requests to real completion before the server context
	// is canceled (which stops the reload poller) and hijacked tunnels are
	// force-closed via the tunnel registry. Getting this order wrong
	// reintroduces context.Canceled errors on in-flight upstream calls
	// during shutdown. The transparent listener wrapper below needs the
	// same context for the same reason (see its own shutdown-ordering
	// comment in transparent.go).
	serverCtx, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()

	if !opts.DisableTransparentProxy {
		handler.TransparentEnabled = true
		listener = proxyhandler.NewTransparentListener(listener, handler, serverCtx)
	}

	server := &http.Server{
		Handler:     handler,
		BaseContext: func(net.Listener) context.Context { return serverCtx },
		// Mitigate slowloris-style attacks on the proxy's listening port:
		// a client has a bounded time to send its request headers, and an
		// idle keep-alive connection is eventually reclaimed. No
		// ReadTimeout/WriteTimeout, since those would cap the duration of
		// legitimate long-lived request/response bodies and tunnels.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
```

(Delete the old, now-duplicate `serverCtx, cancelServer := ...` block and its comment that used to sit just above `server := &http.Server{...}` — it has moved up, unchanged in content plus the one added sentence about `transparent.go`.)

In `cmd/traject/main.go`, add a flag and thread it into `Options`:

```go
	disableTransparentProxy := flag.Bool("disable-transparent-proxy", false, "disable support for traffic transparently redirected to this listener (e.g. via iptables); enabled by default")
	flag.Parse()
```

(placed alongside the other flags, before `flag.Parse()`), and add to the `Options{...}` literal:

```go
	opts := Options{
		ListenAddr:              *listenAddr,
		CACertFile:              *caCertFile,
		CAKeyFile:               *caKeyFile,
		UpstreamCADir:           *upstreamCADir,
		ReloadIntervalSeconds:   *reloadIntervalSeconds,
		AuditLogFile:            *auditLog,
		DisableTransparentProxy: *disableTransparentProxy,
	}
```

- [ ] **Step 4: Run to verify it passes**

Run: `go test ./cmd/traject/... -run 'TestRun_Transparent|TestRun_DisableTransparentProxy' -race -v`
Expected: PASS.

- [ ] **Step 5: Run the full test suite**

Run: `go build ./... && go vet ./... && go test ./... -race`
Expected: everything builds, vets clean, and passes — including every pre-existing test in `cmd/traject` (proving the `serverCtx` reordering changed no shutdown behavior).

- [ ] **Step 6: Commit**

```bash
git add cmd/traject/run.go cmd/traject/main.go cmd/traject/run_test.go
git commit -m "feat(cmd/traject): enable transparent proxying by default, add -disable-transparent-proxy"
```

---

## Task 8: Re-validate the original POC against the fixed binary

**Files:**
- Modify: `poc/iptables-transparent-proxy/README.md`

This closes the loop back to the POC that motivated this whole feature: it previously demonstrated the `502`/`SSL routines::wrong version number` failures this plan just fixed. No code changes — this is the spec's §7 "Manual end-to-end" validation step.

- [ ] **Step 1: Rebuild and rerun the POC against the new code**

```bash
cd poc/iptables-transparent-proxy
docker compose down -v
docker compose up --build -d
sleep 3
docker compose logs client
docker compose logs traject
```

Expected: unlike the original POC run, the `client` log's `curl http://echoserver/` now returns `200` (not `502`), and `curl https://echoserver/` now succeeds (not `SSL routines::wrong version number`) — both transparently redirected through the now-fixed `traject`.

- [ ] **Step 2: Update the POC README with the re-validated result**

Add a new section to `poc/iptables-transparent-proxy/README.md`, right after "## Findings (observed, not predicted)":

```markdown
## Re-validated after the fix (2026-08-30)

Re-ran this POC against the `traject` built from
`docs/superpowers/plans/2026-08-30-transparent-proxy-iptables.md`. Both
cases that failed above now succeed: the HTTP request gets a `200` from
`echoserver` (origin-form requests now forward correctly), and the HTTPS
request completes a real TLS handshake and gets a `200` too (the SNI-based
transparent-TLS path now terminates it). The `iptables` rules and the rest
of the topology are unchanged from the original run.
```

- [ ] **Step 3: Tear down and commit**

```bash
docker compose down -v
cd -
git add poc/iptables-transparent-proxy/README.md
git commit -m "docs(poc): re-validate iptables transparent-proxy POC against the fix"
```

---

## Self-Review Notes

- **Spec coverage**: §2 (architecture) → Tasks 4–6; §3 (concurrency/context) → Task 5 (peek/accept decoupling, ctx-cancel watchdog, shutdown-safe channel send) and Task 6/3 (ctx threaded into `serveTunnel`); §4 (components) → one task per bullet (Tasks 1–7); §5 (error handling) → no-SNI (Task 6), empty-Host 400 (Task 2), reject/dial-failure unchanged (Tasks 2–3 preserve existing branches), disable-flag inertness (Task 7's `TestRun_DisableTransparentProxyOptionRejectsRedirectedTraffic`); §6 (known limitations) is documentation, not a feature — no task needed; §7 (testing) → unit tests throughout, manual e2e → Task 8.
- **Placeholder scan**: no `TBD`/`TODO` literals; the one intentionally-interim line in Task 5 (`pc.Close()` for the TLS branch) is real, correct, working code for that checkpoint, fully replaced by real code in Task 6's own step — not a stand-in for missing logic.
- **Type consistency checked**: `RequestLog.Transparent` (Task 1) is used with that exact name in Tasks 2 and 3. `Handler.TransparentEnabled` (Task 2) is read only in `http.go` and set only in `run.go` (Task 7) — `transparent.go` never reads it, since it's only ever wrapped in when already enabled. `serveTunnelRequest`'s and `serveTunnel`'s new trailing `transparent bool` parameter is threaded consistently from both call sites (`handleConnect` → `false`, `serveTransparentTLS` → `true`). `peekConn{Conn, peeked}` (Task 4) fields match its one construction site in `classify` (Task 5) — importantly, **both** branches of `classify` (passthrough and TLS) operate on the wrapped `pc`, not the raw `conn`, since the TLS branch's `tls.Server` needs the already-peeked first byte replayed just as much as `http.Server` does on the passthrough branch (an early draft of this plan got this wrong — passing raw `conn` into the TLS branch would have silently corrupted every ClientHello by dropping its first byte).

## Execution Handoff

Plan complete and saved to `docs/superpowers/plans/2026-08-30-transparent-proxy-iptables.md`. Two execution options:

1. **Subagent-Driven (recommended)** — I dispatch a fresh subagent per task, review between tasks, fast iteration.
2. **Inline Execution** — Execute tasks in this session using executing-plans, batch execution with checkpoints.

Which approach?
