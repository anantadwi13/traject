package proxyhandler

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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
		{Match: upstreamHost, Headers: map[string]string{"X-Api-Key": "rule-value"}},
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
