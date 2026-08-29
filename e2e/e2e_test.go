//go:build e2e

package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
)

type echoResponse struct {
	Method     string              `json:"method"`
	Path       string              `json:"path"`
	Headers    map[string][]string `json:"headers"`
	BodyLength int                 `json:"body_length"`
}

func proxyClient(t *testing.T, caPath string) *http.Client {
	t.Helper()

	proxyAddr := os.Getenv("TRAJECT_PROXY_ADDR")
	if proxyAddr == "" {
		t.Fatal("TRAJECT_PROXY_ADDR must be set")
	}
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatalf("parse proxy addr: %v", err)
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read traject CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse traject CA cert")
	}

	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
}

func fetchEcho(t *testing.T, client *http.Client, url string) echoResponse {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	var echoed echoResponse
	if err := json.Unmarshal(body, &echoed); err != nil {
		t.Fatalf("unmarshal echo response from %q: %v", body, err)
	}
	return echoed
}

func TestE2E_HTTPRequestGetsHeaderInjected(t *testing.T) {
	echoHost := os.Getenv("ECHOSERVER_HOST")
	if echoHost == "" {
		t.Fatal("ECHOSERVER_HOST must be set")
	}
	client := proxyClient(t, os.Getenv("TRAJECT_CA_PATH"))

	echoed := fetchEcho(t, client, "http://"+echoHost+":8080/http-check")

	if got := echoed.Headers["X-Traject-Test"]; len(got) != 1 || got[0] != "injected" {
		t.Errorf("Headers[X-Traject-Test] = %v, want [injected]", got)
	}
}

func TestE2E_HTTPSRequestGetsHeaderInjectedThroughMITM(t *testing.T) {
	echoHost := os.Getenv("ECHOSERVER_HOST")
	if echoHost == "" {
		t.Fatal("ECHOSERVER_HOST must be set")
	}
	client := proxyClient(t, os.Getenv("TRAJECT_CA_PATH"))

	echoed := fetchEcho(t, client, "https://"+echoHost+":8443/https-check")

	if got := echoed.Headers["X-Traject-Test"]; len(got) != 1 || got[0] != "injected" {
		t.Errorf("Headers[X-Traject-Test] = %v, want [injected]", got)
	}
}

func TestE2E_RejectRuleReturnsForbidden(t *testing.T) {
	echoHost := os.Getenv("ECHOSERVER_HOST")
	if echoHost == "" {
		t.Fatal("ECHOSERVER_HOST must be set")
	}
	client := proxyClient(t, os.Getenv("TRAJECT_CA_PATH"))

	resp, err := client.Get("http://" + echoHost + ":8080/reject-check")
	if err != nil {
		t.Fatalf("GET /reject-check: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
}

func TestE2E_ResponseHeaderInjected(t *testing.T) {
	echoHost := os.Getenv("ECHOSERVER_HOST")
	if echoHost == "" {
		t.Fatal("ECHOSERVER_HOST must be set")
	}
	client := proxyClient(t, os.Getenv("TRAJECT_CA_PATH"))

	resp, err := client.Get("http://" + echoHost + ":8080/http-check")
	if err != nil {
		t.Fatalf("GET /http-check: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if got := resp.Header.Get("X-Traject-Response-Test"); got != "injected-response" {
		t.Errorf("X-Traject-Response-Test = %q, want %q", got, "injected-response")
	}
}
