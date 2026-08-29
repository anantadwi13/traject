package main

import (
	"context"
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
	rulesYAML := "rules:\n  - match: \"" + upstreamHost + "\"\n    headers:\n      X-Api-Key: \"rule-value\"\n"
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
