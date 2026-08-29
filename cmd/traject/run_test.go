package main

import (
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
	"testing"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
)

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
		runDone <- Run(ctx, dataDir, logger, "127.0.0.1:0", ready)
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
	if err := os.WriteFile(filepath.Join(dataDir, "config.yaml"),
		[]byte("upstream_ca_dir: \""+upstreamCADir+"\"\n"), 0o644); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	rulesYAML := "rules:\n  - match:\n      host: \"" + upstreamHost + "\"\n    inject:\n      request:\n        headers:\n          X-Api-Key: \"rule-value\"\n"
	if err := os.WriteFile(filepath.Join(dataDir, "rules.yaml"), []byte(rulesYAML), 0o644); err != nil {
		t.Fatalf("write rules.yaml: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ready := make(chan string, 1)
	go func() { _ = Run(ctx, dataDir, logger, "127.0.0.1:0", ready) }()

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
	go func() { runDone <- Run(ctx, dataDir, logger, "127.0.0.1:0", ready) }()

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
	go func() { _ = Run(ctx, dataDir, logger, "127.0.0.1:0", ready) }()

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
