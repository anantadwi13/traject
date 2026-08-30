package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
)

// transparentTestHost is a synthetic hostname used (instead of an upstream
// httptest server's real IP-literal address) for the client's TLS
// ServerName in transparent-proxy tests below. Go's crypto/tls client never
// sends the SNI extension when ServerName is an IP literal (RFC 6066 §3),
// which httptest.NewTLSServer's loopback address always is — so a
// hostname-based ServerName is required for the transparent-TLS path (which
// depends entirely on SNI, having no CONNECT target to fall back on) to see
// SNI at all. transparent.example is IANA-reserved (RFC 2606) and
// guaranteed not to resolve, which TestRun_TransparentTLSInterceptedByDefault
// relies on to get a fast, deterministic 502 from the proxy's upstream dial.
const transparentTestHost = "transparent.example"

// syncBuffer is a concurrency-safe bytes.Buffer, needed because the general
// logger passed into Run may still be written to by the rules-reload
// goroutine for a brief moment after Run returns.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRun_GeneratesCAAndShutsDownGracefully(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())

	ready := make(chan string, 1)
	runDone := make(chan error, 1)
	go func() {
		runDone <- Run(ctx, dataDir, logger, Options{ListenAddr: "127.0.0.1:0"}, ready)
	}()

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready in time")
	}

	if _, err := ca.Load(filepath.Join(dataDir, "ca.crt"), filepath.Join(dataDir, "ca.key")); err != nil {
		t.Errorf("expected CA to be generated on disk: %v", err)
	}

	cancel()

	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned error after shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}
}

// TestRun_CONNECTTunnelSurvivesServerTimeouts exercises the MITM path
// through the real server wiring, which (unlike the handler-level tests)
// now carries ReadHeaderTimeout/IdleTimeout and a cloned outbound
// transport. Those must not disturb an established, hijacked tunnel.
func TestRun_CONNECTTunnelSurvivesServerTimeouts(t *testing.T) {
	var received http.Header
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.Write([]byte("tunneled"))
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
	rulesYAML := "rules:\n  - match:\n      host: \"" + upstreamHost + "\"\n    inject:\n      request:\n        headers:\n          X-Api-Key: \"rule-value\"\n"
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte(rulesYAML), 0o644); err != nil {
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

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Get through tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "tunneled" {
		t.Errorf("tunneled response = %d %q, want 200 %q", resp.StatusCode, body, "tunneled")
	}
	if resp.Proto != "HTTP/1.1" {
		t.Errorf("tunneled response proto = %q, want HTTP/1.1", resp.Proto)
	}
	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

// TestRun_ShutdownDrainsInFlightRequest proves the graceful shutdown
// actually drains: a request already being served when SIGINT-equivalent
// cancellation arrives must complete and reach the client, rather than
// failing with context.Canceled because the request context was wired to
// the signal context.
func TestRun_ShutdownDrainsInFlightRequest(t *testing.T) {
	inHandler := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(inHandler)
		// Long enough that the shutdown below is guaranteed to start
		// while this response is still in flight.
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("drained"))
	}))
	t.Cleanup(upstream.Close)

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ready := make(chan string, 1)
	runDone := make(chan error, 1)
	go func() { runDone <- Run(ctx, dataDir, logger, Options{ListenAddr: "127.0.0.1:0"}, ready) }()

	var addr string
	select {
	case addr = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready in time")
	}

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	type result struct {
		status int
		body   string
		err    error
	}
	resultCh := make(chan result, 1)
	go func() {
		resp, err := client.Get(upstream.URL)
		if err != nil {
			resultCh <- result{err: err}
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		resultCh <- result{status: resp.StatusCode, body: string(body), err: err}
	}()

	select {
	case <-inHandler:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream handler was never reached")
	}

	cancel() // shutdown while the request above is still in flight

	select {
	case got := <-resultCh:
		if got.err != nil {
			t.Fatalf("in-flight request failed during shutdown: %v", got.err)
		}
		if got.status != http.StatusOK || got.body != "drained" {
			t.Errorf("in-flight request = %d %q, want 200 %q", got.status, got.body, "drained")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("in-flight request never completed")
	}

	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned error after shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}
}

func TestRun_DefaultAuditLogGoesToGeneralLogger(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	var logBuf syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	ctx, cancel := context.WithCancel(context.Background())

	ready := make(chan string, 1)
	runDone := make(chan error, 1)
	go func() {
		runDone <- Run(ctx, dataDir, logger, Options{ListenAddr: "127.0.0.1:0"}, ready)
	}()

	var addr string
	select {
	case addr = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready in time")
	}

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	resp.Body.Close()

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned error after shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}

	if !strings.Contains(logBuf.String(), `"msg":"request"`) {
		t.Errorf("expected request log line on general logger when AuditLogFile unset, got: %s", logBuf.String())
	}
}

func TestRun_AuditLogFileCapturesRequestLine(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}
	auditLogPath := filepath.Join(dataDir, "audit.log")

	var logBuf syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	ctx, cancel := context.WithCancel(context.Background())

	ready := make(chan string, 1)
	runDone := make(chan error, 1)
	go func() {
		runDone <- Run(ctx, dataDir, logger, Options{ListenAddr: "127.0.0.1:0", AuditLogFile: auditLogPath}, ready)
	}()

	var addr string
	select {
	case addr = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready in time")
	}

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	resp.Body.Close()

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned error after shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}

	auditContent, err := os.ReadFile(auditLogPath)
	if err != nil {
		t.Fatalf("read audit log file: %v", err)
	}
	if !strings.Contains(string(auditContent), `"msg":"request"`) {
		t.Errorf("expected request log line in audit log file, got: %s", auditContent)
	}
	if strings.Contains(logBuf.String(), `"msg":"request"`) {
		t.Errorf("expected no request log line on general logger when AuditLogFile set, got: %s", logBuf.String())
	}
}

func TestRun_AuditLogFileOpenFailureReturnsError(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	badPath := filepath.Join(dataDir, "no-such-dir", "audit.log")

	err := Run(context.Background(), dataDir, logger, Options{ListenAddr: "127.0.0.1:0", AuditLogFile: badPath}, nil)
	if err == nil {
		t.Fatal("expected Run to return an error for an unopenable audit log path")
	}
}

// TestRun_TransparentTLSInterceptedByDefault proves this task's own
// responsibility: with DisableTransparentProxy left false (the default),
// Run wraps the listener with proxyhandler.NewTransparentListener, so a
// raw TLS connection with no preceding CONNECT is intercepted rather than
// handed to http.Server (which would fail the handshake differently — a
// plain TCP RST/EOF instead of a completed TLS handshake).
//
// This is adapted from the plan's original version, which derived the
// client's ServerName from a real httptest.NewTLSServer's address — an IP
// literal, which crypto/tls never sends as SNI, so the transparent-TLS
// path (SNI-only, no CONNECT target) could never see it. See
// transparentTestHost's doc comment above for why a synthetic hostname is
// used instead, and the comment below for why the upstream round-trip is
// asserted to fail with 502 rather than succeed: this test proves
// interception, leaf-cert issuance, and ALPN negotiation, which is
// everything Task 7 (wiring, not upstream reachability) is responsible
// for.
func TestRun_TransparentTLSInterceptedByDefault(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte("rules: []"), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ready := make(chan string, 1)
	opts := Options{ListenAddr: "127.0.0.1:0"}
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

	// NextProtos mimics a real transparently-redirected client, which is
	// far more likely to offer ALPN h2 than an explicit CONNECT client is
	// (see serveTransparentTLS's own comment on this). The proxy pins to
	// http/1.1 regardless, which the assertion below confirms.
	tlsConn := tls.Client(rawConn, &tls.Config{RootCAs: clientPool, ServerName: transparentTestHost, NextProtos: []string{"h2", "http/1.1"}})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Errorf("negotiated protocol = %q, want %q", got, "http/1.1")
	}

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Host = transparentTestHost
	if err := req.Write(tlsConn); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	resp.Body.Close()

	// transparent.example resolves nowhere, so the proxy's upstream dial
	// at "transparent.example:443" fails and the tunnel responds 502 —
	// this is expected and does not weaken the test: what it proves is
	// that a full HTTP request/response cycle completed over the
	// TLS-terminated tunnel at all, which requires the transparent
	// listener to have intercepted the connection, issued a leaf cert,
	// and negotiated ALPN, in addition to the handshake assertion above.
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d (upstream unreachable by design, see comment above)", resp.StatusCode, http.StatusBadGateway)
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

func TestRun_InjectsHeadersEndToEnd(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost, _, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	dataDir := t.TempDir()
	rulesYAML := "rules:\n  - match:\n      host: \"" + upstreamHost + "\"\n    inject:\n      request:\n        headers:\n          X-Api-Key: \"rule-value\"\n"
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte(rulesYAML), 0o644); err != nil {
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

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	resp.Body.Close()

	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}
