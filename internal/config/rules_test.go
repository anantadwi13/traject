package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRules_MissingFileReturnsEmpty(t *testing.T) {
	raw, err := LoadRules(filepath.Join(t.TempDir(), "rules.yaml"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(raw.Rules) != 0 {
		t.Errorf("Rules = %v, want empty", raw.Rules)
	}
}

func TestLoadRules_ParsesRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	content := `default_action: reject
rules:
  - match:
      proto: https
      host: "*.example.com"
      path: /v1/users
      path_case_sensitive: true
      methods: [GET, POST]
    action: allow
    inject:
      request:
        headers:
          X-Api-Key: "abc123"
      response:
        headers:
          X-Served-By: "traject"
  - match:
      methods: [DELETE]
    action: reject
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write rules: %v", err)
	}

	raw, err := LoadRules(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if raw.DefaultAction != "reject" {
		t.Errorf("DefaultAction = %q, want %q", raw.DefaultAction, "reject")
	}
	if len(raw.Rules) != 2 {
		t.Fatalf("len(Rules) = %d, want 2", len(raw.Rules))
	}

	r0 := raw.Rules[0]
	if r0.Match.Proto != "https" {
		t.Errorf("Rules[0].Match.Proto = %q, want %q", r0.Match.Proto, "https")
	}
	if r0.Match.Host != "*.example.com" {
		t.Errorf("Rules[0].Match.Host = %q, want %q", r0.Match.Host, "*.example.com")
	}
	if r0.Match.Path != "/v1/users" {
		t.Errorf("Rules[0].Match.Path = %q, want %q", r0.Match.Path, "/v1/users")
	}
	if !r0.Match.PathCaseSensitive {
		t.Error("Rules[0].Match.PathCaseSensitive = false, want true")
	}
	if len(r0.Match.Methods) != 2 || r0.Match.Methods[0] != "GET" || r0.Match.Methods[1] != "POST" {
		t.Errorf("Rules[0].Match.Methods = %v, want [GET POST]", r0.Match.Methods)
	}
	if r0.Action != "allow" {
		t.Errorf("Rules[0].Action = %q, want %q", r0.Action, "allow")
	}
	if r0.Inject == nil || r0.Inject.Request == nil || r0.Inject.Request.Headers["X-Api-Key"] != "abc123" {
		t.Errorf("Rules[0].Inject.Request.Headers[X-Api-Key] = %v, want abc123", r0.Inject)
	}
	if r0.Inject.Response == nil || r0.Inject.Response.Headers["X-Served-By"] != "traject" {
		t.Errorf("Rules[0].Inject.Response.Headers[X-Served-By] = %v, want traject", r0.Inject)
	}

	r1 := raw.Rules[1]
	if r1.Match.Host != "" {
		t.Errorf("Rules[1].Match.Host = %q, want empty (any host)", r1.Match.Host)
	}
	if len(r1.Match.Methods) != 1 || r1.Match.Methods[0] != "DELETE" {
		t.Errorf("Rules[1].Match.Methods = %v, want [DELETE]", r1.Match.Methods)
	}
	if r1.Action != "reject" {
		t.Errorf("Rules[1].Action = %q, want %q", r1.Action, "reject")
	}
	if r1.Inject != nil {
		t.Errorf("Rules[1].Inject = %v, want nil", r1.Inject)
	}
}

func TestLoadRules_InvalidYAMLReturnsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(path, []byte("rules: [unterminated"), 0o644); err != nil {
		t.Fatalf("write rules: %v", err)
	}

	if _, err := LoadRules(path); err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}
