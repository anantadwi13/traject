package proxyhandler

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/anantadwi13/traject/internal/config"
	"github.com/anantadwi13/traject/internal/rules"
)

// rawProxyRequest sends one hand-written request line to the proxy over a
// raw connection. Going under net/http's client is what makes the
// request-target reach the handler byte-for-byte — absolute-form URIs and
// traversal segments included — instead of whatever the client library
// would have normalized it into.
func rawProxyRequest(t *testing.T, proxyAddr, requestTarget, host string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", requestTarget, host); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func newTestEngine(t *testing.T, raw *config.RawRules) *rules.Engine {
	t.Helper()
	rs, err := rules.Compile(raw)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return rules.NewEngine(rs)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func proxyClient(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	pURL, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}
}

// requestInject builds an InjectRule that only sets request-side headers,
// the shape most tests in this package need.
func requestInject(headers map[string]string) *config.InjectRule {
	return &config.InjectRule{Request: &config.InjectSpec{Headers: headers}}
}

func TestHandlePlainHTTP_InjectsAndOverwritesHeaders(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("X-Api-Key", "client-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

// TestHandlePlainHTTP_MatchesMixedCaseHostAgainstLowercaseRule guards
// against a silent fail-open: hostnames are case-insensitive, so a
// request for "EXAMPLE.COM" must still match a rule configured as
// "example.com". A miss here would forward the request without its rule
// headers and log exactly like a legitimately-unmatched host.
func TestHandlePlainHTTP_MatchesMixedCaseHostAgainstLowercaseRule(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "example.com"}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}})

	// Route the named host to the local upstream without touching DNS.
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}
	h := &Handler{Rules: engine, Transport: transport, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, "http://EXAMPLE.COM/", nil)
	if req.Host != "" && !strings.EqualFold(req.Host, "EXAMPLE.COM") {
		t.Fatalf("test setup: req.Host = %q", req.Host)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

func TestHandlePlainHTTP_NonMatchingHostPassesThrough(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	engine := newTestEngine(t, &config.RawRules{})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("X-Custom", "client-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if received.Get("X-Custom") != "client-value" {
		t.Errorf("upstream received X-Custom = %q, want unchanged %q", received.Get("X-Custom"), "client-value")
	}
}

func TestHandlePlainHTTP_UpstreamFailureReturns502(t *testing.T) {
	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil) // nothing listens on port 1
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
}

func TestHandlePlainHTTP_RejectRuleReturns403WithoutContactingUpstream(t *testing.T) {
	var upstreamHit bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost, Path: "/admin"}, Action: "reject"},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/admin", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if upstreamHit {
		t.Error("upstream was contacted for a rejected request")
	}
}

// TestHandlePlainHTTP_AbsoluteFormHTTPSRequestMatchesHTTPSRules covers a
// rule bypass: a forward proxy legitimately receives absolute-form
// request URIs with no CONNECT, and RoundTrip forwards them over the
// scheme in the request line. Matching such a request as "http" would let
// a client evade any `proto: https` rule by writing "https://" into the
// request line.
func TestHandlePlainHTTP_AbsoluteFormHTTPSRequestMatchesHTTPSRules(t *testing.T) {
	var upstreamHit bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	upstreamAddr := upstream.Listener.Addr().String()
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Proto: "https", Host: upstreamHost}, Action: "reject"},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	resp := rawProxyRequest(t, proxySrv.Listener.Addr().String(), "https://"+upstreamAddr+"/secret", upstreamAddr)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want %d: an absolute-form https:// request must match a proto: https rule", resp.StatusCode, http.StatusForbidden)
	}
	if upstreamHit {
		t.Error("upstream was contacted for a request a proto: https reject rule covers")
	}
}

// TestHandlePlainHTTP_RejectRuleSurvivesPathTraversalForms proves the
// rule matcher sees a normalized path: net/http does not clean paths for
// a raw Handler, so each of these forms would otherwise reach an upstream
// that does normalize (nginx, Apache, most frameworks) as /admin/secret.
func TestHandlePlainHTTP_RejectRuleSurvivesPathTraversalForms(t *testing.T) {
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	upstreamAddr := upstream.Listener.Addr().String()
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost, Path: "/admin"}, Action: "reject"},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	proxyAddr := proxySrv.Listener.Addr().String()

	for _, target := range []string{
		"/admin/secret",
		"/public/../admin/secret",
		"//admin/secret",
		"/./admin/secret",
		"/%2e%2e/admin/secret",
	} {
		resp := rawProxyRequest(t, proxyAddr, "http://"+upstreamAddr+target, upstreamAddr)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("target %q: status = %d, want %d", target, resp.StatusCode, http.StatusForbidden)
		}
	}
	if got := upstreamHits.Load(); got != 0 {
		t.Errorf("upstream was contacted %d times for rejected paths, want 0", got)
	}

	// A path that only looks like a traversal of /admin must still pass.
	resp := rawProxyRequest(t, proxyAddr, "http://"+upstreamAddr+"/admin/../public", upstreamAddr)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status for /admin/../public = %d, want %d: normalization must not over-reject", resp.StatusCode, http.StatusOK)
	}
}

// TestHandlePlainHTTP_RejectedRequestLogsAsRequestNotError pins the
// reject path to the structured per-request log: a policy denial is
// normal operation, not a connection error, and dashboards keyed on the
// "request" line would miss every rejection otherwise.
func TestHandlePlainHTTP_RejectedRequestLogsAsRequestNotError(t *testing.T) {
	logBuf := &threadSafeBuffer{}
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "blocked.example.com"}, Action: "reject"},
	}})

	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{},
		Logger:    slog.New(slog.NewJSONHandler(logBuf, nil)),
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, "http://blocked.example.com/anything", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}

	var found bool
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		switch entry["msg"] {
		case "request":
			found = true
			if entry["status"] != float64(http.StatusForbidden) {
				t.Errorf("request log status = %v, want %d", entry["status"], http.StatusForbidden)
			}
			if entry["level"] != "INFO" {
				t.Errorf("request log level = %v, want INFO", entry["level"])
			}
		case "connection error":
			t.Errorf("rejected request logged via LogError: %q", line)
		}
	}
	if !found {
		t.Errorf("no \"request\" log line for the rejected request; got: %q", logBuf.String())
	}
}

// TestHandlePlainHTTP_ResponseInjectionCannotSmuggleHopByHopHeaders
// pins the inject-then-strip ordering: a rule that (mis)configures a
// hop-by-hop header on the response side must not be able to put it on
// the wire, so StripHopByHopHeaders has to run after InjectHeaders.
func TestHandlePlainHTTP_ResponseInjectionCannotSmuggleHopByHopHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	upstreamAddr := upstream.Listener.Addr().String()
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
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
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	resp := rawProxyRequest(t, proxySrv.Listener.Addr().String(), "http://"+upstreamAddr+"/", upstreamAddr)

	for _, name := range []string{"Keep-Alive", "Proxy-Authenticate"} {
		if got := resp.Header.Get(name); got != "" {
			t.Errorf("client received hop-by-hop header %s = %q, want it stripped after injection", name, got)
		}
	}
	if got := resp.Header.Get("X-Served-By"); got != "traject" {
		t.Errorf("X-Served-By = %q, want %q: stripping must not drop ordinary injected headers", got, "traject")
	}
}

func TestHandlePlainHTTP_InjectsResponseHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{
			Match: config.Matcher{Host: upstreamHost},
			Inject: &config.InjectRule{
				Response: &config.InjectSpec{Headers: map[string]string{"X-Served-By": "traject"}},
			},
		},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-Served-By"); got != "traject" {
		t.Errorf("X-Served-By = %q, want %q", got, "traject")
	}
}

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
