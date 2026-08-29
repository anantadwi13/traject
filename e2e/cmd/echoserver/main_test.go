package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEchoHandler_ReturnsMethodPathHeadersAndBodyLength(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/foo/bar", strings.NewReader("hello"))
	req.Header.Set("X-Api-Key", "abc123")
	rec := httptest.NewRecorder()

	echoHandler(rec, req)

	var resp echoResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}

	if resp.Method != http.MethodPost {
		t.Errorf("Method = %q, want %q", resp.Method, http.MethodPost)
	}
	if resp.Path != "/foo/bar" {
		t.Errorf("Path = %q, want %q", resp.Path, "/foo/bar")
	}
	if resp.BodyLength != len("hello") {
		t.Errorf("BodyLength = %d, want %d", resp.BodyLength, len("hello"))
	}
	if got := resp.Headers["X-Api-Key"]; len(got) != 1 || got[0] != "abc123" {
		t.Errorf("Headers[X-Api-Key] = %v, want [abc123]", got)
	}
}
