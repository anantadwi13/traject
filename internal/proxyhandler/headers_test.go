package proxyhandler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInjectHeaders_OverwritesExistingHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("X-Api-Key", "client-value")

	InjectHeaders(req, http.Header{"X-Api-Key": {"rule-value"}})

	if got := req.Header.Get("X-Api-Key"); got != "rule-value" {
		t.Errorf("X-Api-Key = %q, want %q", got, "rule-value")
	}
}

func TestInjectHeaders_AddsNewHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)

	InjectHeaders(req, http.Header{"X-Env": {"staging"}})

	if got := req.Header.Get("X-Env"); got != "staging" {
		t.Errorf("X-Env = %q, want %q", got, "staging")
	}
}

func TestStripHopByHopHeaders_RemovesHopByHopHeadersOnly(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "keep-alive")
	h.Set("Proxy-Authorization", "Basic xyz")
	h.Set("X-Api-Key", "keep-me")

	StripHopByHopHeaders(h)

	if h.Get("Connection") != "" {
		t.Error("Connection header was not stripped")
	}
	if h.Get("Proxy-Authorization") != "" {
		t.Error("Proxy-Authorization header was not stripped")
	}
	if h.Get("X-Api-Key") != "keep-me" {
		t.Error("X-Api-Key header should not have been stripped")
	}
}
