package proxyhandler

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/config"
)

// threadSafeBuffer wraps bytes.Buffer with mutex protection and a wait mechanism for concurrent access
type threadSafeBuffer struct {
	mu          sync.Mutex
	buf         bytes.Buffer
	lastLogTime int64 // Use int64 to track when last write occurred
}

func (b *threadSafeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *threadSafeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHandleConnect_InjectsHeadersThroughTunnel(t *testing.T) {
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
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("X-Api-Key", "client-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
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

func TestHandleConnect_StripsHopByHopHeaders(t *testing.T) {
	var received http.Header
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("Proxy-Authorization", "Basic client-secret")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()
	io.ReadAll(resp.Body)

	if received.Get("Proxy-Authorization") != "" {
		t.Errorf("upstream received Proxy-Authorization = %q, want stripped", received.Get("Proxy-Authorization"))
	}
}

// newTunnelTestProxy starts a proxy Handler that trusts upstreamCert (if
// non-nil) and returns an http.Client configured to use that proxy and to
// trust its MITM CA, a counter of the CONNECT requests the proxy received,
// and an accessor for the CONNECT targets it saw.
func newTunnelTestProxy(t *testing.T, raw *config.RawRules, upstreamCert *x509.Certificate) (*http.Client, *atomic.Int64, func() []string) {
	t.Helper()

	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}

	upstreamPool := x509.NewCertPool()
	if upstreamCert != nil {
		upstreamPool.AddCert(upstreamCert)
	}

	h := &Handler{
		Rules:     newTestEngine(t, raw),
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}

	var connectCount atomic.Int64
	var mu sync.Mutex
	var connectTargets []string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectCount.Add(1)
			mu.Lock()
			connectTargets = append(connectTargets, r.Host)
			mu.Unlock()
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	targets := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), connectTargets...)
	}
	return client, &connectCount, targets
}

func TestHandleConnect_KeepAliveServesSequentialRequestsOnOneTunnel(t *testing.T) {
	var mu sync.Mutex
	var receivedKeys []string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		receivedKeys = append(receivedKeys, r.Header.Get("X-Api-Key"))
		mu.Unlock()
		w.Write([]byte(r.URL.Path))
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	client, connectCount, _ := newTunnelTestProxy(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}}, upstream.Certificate())

	for _, path := range []string{"/one", "/two", "/three"} {
		resp, err := client.Get(upstream.URL + path)
		if err != nil {
			t.Fatalf("client.Get(%s): %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read body for %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status for %s = %d, want 200", path, resp.StatusCode)
		}
		if string(body) != path {
			t.Errorf("body for %s = %q, want %q", path, body, path)
		}
	}

	if got := connectCount.Load(); got != 1 {
		t.Fatalf("CONNECT count = %d, want 1: the three requests should share one tunnel", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(receivedKeys) != 3 {
		t.Fatalf("upstream saw %d requests, want 3", len(receivedKeys))
	}
	for i, key := range receivedKeys {
		if key != "rule-value" {
			t.Errorf("request %d: upstream received X-Api-Key = %q, want %q (headers must be injected on every keep-alive request)", i, key, "rule-value")
		}
	}
}

func TestEnsurePort(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.com:8443", "example.com:8443"},
		{"example.com", "example.com:443"},
		{"127.0.0.1:8443", "127.0.0.1:8443"},
		{"127.0.0.1", "127.0.0.1:443"},
	}
	for _, c := range cases {
		if got := ensurePort(c.in, "443"); got != c.want {
			t.Errorf("ensurePort(%q, \"443\") = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestHandleConnect_DialsUpstreamOnCONNECTTargetPort proves the upstream
// dial uses the port from the CONNECT target rather than a hardcoded 443:
// the upstream listens on an ephemeral port and nothing in the test
// environment listens on 443, so a successful round trip can only mean
// the real port was used.
func TestHandleConnect_DialsUpstreamOnCONNECTTargetPort(t *testing.T) {
	var gotRequest bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequest = true
		w.Write([]byte("reached-upstream"))
	}))
	t.Cleanup(upstream.Close)

	_, upstreamPort, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}
	if upstreamPort == "443" {
		t.Skipf("upstream landed on port 443, test cannot distinguish")
	}

	client, _, targets := newTunnelTestProxy(t, &config.RawRules{}, upstream.Certificate())

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != "reached-upstream" {
		t.Errorf("body = %q, want %q", body, "reached-upstream")
	}
	if !gotRequest {
		t.Error("upstream never received the request")
	}
	recorded := targets()
	if len(recorded) != 1 {
		t.Fatalf("recorded CONNECT targets = %v, want exactly one", recorded)
	}
	if _, port, err := net.SplitHostPort(recorded[0]); err != nil || port != upstreamPort {
		t.Errorf("CONNECT target = %q, want port %s", recorded[0], upstreamPort)
	}
}

// TestHandleConnect_UpstreamFailureReturnsParseable502 covers the failure
// path inside an already-established tunnel: the proxy cannot use
// http.ResponseWriter there, so it writes a raw response. The client must
// get a well-formed 502 rather than a corrupt or hung connection.
func TestHandleConnect_UpstreamFailureReturnsParseable502(t *testing.T) {
	// A listener that is bound and then closed gives an address that
	// reliably refuses connections.
	deadListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := deadListener.Addr().String()
	deadListener.Close()

	client, _, _ := newTunnelTestProxy(t, &config.RawRules{}, nil)

	resp, err := client.Get("https://" + deadAddr + "/anything")
	if err != nil {
		t.Fatalf("client.Get: %v (want a parseable 502 response, not a transport error)", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("body = %q, want empty", body)
	}
}

func TestHandleConnect_LogsRequestAndResponseByteCounts(t *testing.T) {
	requestBody := "hello-from-client"
	responseBody := "hello-from-upstream"

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		w.Write([]byte(responseBody))
	}))
	t.Cleanup(upstream.Close)

	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	logBuf := &threadSafeBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, nil))

	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    logger,
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	req, _ := http.NewRequest(http.MethodPost, upstream.URL, strings.NewReader(requestBody))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()

	// Small sleep to allow logging to complete (especially important with race detector)
	time.Sleep(100 * time.Millisecond)

	// Thread-safe buffer ensures logging has completed
	logContent := strings.TrimSpace(logBuf.String())
	if logContent == "" {
		t.Fatalf("log buffer is empty")
	}

	lines := strings.Split(logContent, "\n")
	var entry map[string]interface{}
	found := false

	for _, line := range lines {
		if line == "" {
			continue
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if msg, ok := entry["msg"]; ok && msg == "request" {
			found = true
			break
		}
	}

	if !found {
		t.Fatalf("no request log line found. Buffer content: %s", logContent)
	}

	if got, ok := entry["request_bytes"].(float64); ok && got == float64(len(requestBody)) {
		// pass
	} else {
		t.Errorf("request_bytes = %v, want %d", got, len(requestBody))
	}

	if got, ok := entry["response_bytes"].(float64); ok && got == float64(len(responseBody)) {
		// pass
	} else {
		t.Errorf("response_bytes = %v, want %d", got, len(responseBody))
	}
}

func TestHandleConnect_RejectRuleReturns403AndKeepsTunnelOpenForNextRequest(t *testing.T) {
	var upstreamHits int
	var mu sync.Mutex
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHits++
		mu.Unlock()
		w.Write([]byte(r.URL.Path))
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	client, connectCount, _ := newTunnelTestProxy(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost, Path: "/admin"}, Action: "reject"},
	}}, upstream.Certificate())

	// The rejected request carries a body, so this also exercises draining
	// it before the next keep-alive request is read off the same tunnel.
	resp, err := client.Post(upstream.URL+"/admin", "text/plain", strings.NewReader("rejected-body"))
	if err != nil {
		t.Fatalf("client.Post(/admin): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status for /admin = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}

	resp, err = client.Get(upstream.URL + "/public")
	if err != nil {
		t.Fatalf("client.Get(/public): %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status for /public = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if string(body) != "/public" {
		t.Errorf("body for /public = %q, want %q", body, "/public")
	}

	if got := connectCount.Load(); got != 1 {
		t.Errorf("CONNECT count = %d, want 1: a rejected request must not close the tunnel", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if upstreamHits != 1 {
		t.Errorf("upstream was hit %d times, want 1 (only the allowed /public request)", upstreamHits)
	}
}

// newRawTunnelProxy starts a proxy Handler (with tune applied to it
// before serving, for knobs a test needs to shrink) and returns the
// proxy's listen address plus a TLS config trusting its MITM CA — enough
// to drive a tunnel by hand when net/http's client would get in the way.
func newRawTunnelProxy(t *testing.T, raw *config.RawRules, tune func(*Handler)) (string, *tls.Config) {
	t.Helper()

	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}

	h := &Handler{
		Rules:     newTestEngine(t, raw),
		Transport: &http.Transport{},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}
	if tune != nil {
		tune(h)
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	return proxySrv.Listener.Addr().String(), &tls.Config{RootCAs: clientPool}
}

// openTunnel performs a CONNECT to target through the proxy at proxyAddr
// and returns the TLS connection the proxy terminates, plus a reader over
// it.
func openTunnel(t *testing.T, proxyAddr, target string, clientTLS *tls.Config) (*tls.Conn, *bufio.Reader) {
	t.Helper()

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	host, _, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("split target: %v", err)
	}
	cfg := clientTLS.Clone()
	cfg.ServerName = host
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("client TLS handshake: %v", err)
	}
	t.Cleanup(func() { tlsConn.Close() })

	return tlsConn, bufio.NewReader(tlsConn)
}

// TestHandleConnect_OversizedRejectedBodyClosesTunnel covers the bounded
// drain: the read deadline is cleared once a request's headers are in, so
// an unbounded drain of an already-rejected body would let a client park
// the tunnel goroutine (and its registry entry) on a body it announced
// but never finishes sending. Once the drain gives up, the stream is
// mid-body and the tunnel must be closed rather than reused.
func TestHandleConnect_OversizedRejectedBodyClosesTunnel(t *testing.T) {
	const target = "blocked.example.test:443"
	proxyAddr, clientTLS := newRawTunnelProxy(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "blocked.example.test", Path: "/admin"}, Action: "reject"},
	}}, func(h *Handler) {
		h.rejectDrainLimit = 1024
		h.rejectDrainTimeout = 2 * time.Second
	})

	tlsConn, br := openTunnel(t, proxyAddr, target, clientTLS)

	body := strings.Repeat("x", 8192) // well over the 1 KiB drain limit
	if _, err := fmt.Fprintf(tlsConn, "POST /admin HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s",
		target, len(body), body); err != nil {
		t.Fatalf("write request: %v", err)
	}

	tlsConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}

	// The tunnel must be gone: a live one would instead sit idle here
	// until this deadline expires.
	tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Error("tunnel stayed open after an oversized rejected body; want it closed")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Errorf("tunnel neither closed nor served: read timed out (%v)", err)
	}
}

// TestHandleConnect_ResponseInjectionCannotSmuggleHopByHopHeaders is the
// tunnel-side counterpart of the plain-HTTP test by the same name: the
// response is written straight to the client's connection here, so the
// inject-then-strip ordering is the only thing keeping a misconfigured
// rule from putting a hop-by-hop header on the wire.
func TestHandleConnect_ResponseInjectionCannotSmuggleHopByHopHeaders(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	client, _, _ := newTunnelTestProxy(t, &config.RawRules{Rules: []config.RawRule{
		{
			Match: config.Matcher{Host: upstreamHost},
			Inject: &config.InjectRule{
				Response: &config.InjectSpec{Headers: map[string]string{
					"Keep-Alive":         "timeout=5",
					"Proxy-Authenticate": "Basic realm=\"smuggled\"",
					"X-Served-By":        "traject",
				}},
			},
		},
	}}, upstream.Certificate())

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	defer resp.Body.Close()

	for _, name := range []string{"Keep-Alive", "Proxy-Authenticate"} {
		if got := resp.Header.Get(name); got != "" {
			t.Errorf("client received hop-by-hop header %s = %q, want it stripped after injection", name, got)
		}
	}
	if got := resp.Header.Get("X-Served-By"); got != "traject" {
		t.Errorf("X-Served-By = %q, want %q: stripping must not drop ordinary injected headers", got, "traject")
	}
}

func TestHandleConnect_InjectsResponseHeaders(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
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
		{
			Match: config.Matcher{Host: upstreamHost},
			Inject: &config.InjectRule{
				Response: &config.InjectSpec{Headers: map[string]string{"X-Served-By": "traject"}},
			},
		},
	}})

	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-Served-By"); got != "traject" {
		t.Errorf("X-Served-By = %q, want %q", got, "traject")
	}
}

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
