package proxyhandler

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anantadwi13/traject/internal/config"
	"github.com/anantadwi13/traject/internal/rules"
)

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
