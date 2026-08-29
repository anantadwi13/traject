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
	content := `rules:
  - match: "*.example.com"
    headers:
      X-Api-Key: "abc123"
  - match: "api.internal.com"
    headers:
      Authorization: "Bearer xyz"
      X-Env: "staging"
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write rules: %v", err)
	}

	raw, err := LoadRules(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(raw.Rules) != 2 {
		t.Fatalf("len(Rules) = %d, want 2", len(raw.Rules))
	}
	if raw.Rules[0].Match != "*.example.com" {
		t.Errorf("Rules[0].Match = %q, want %q", raw.Rules[0].Match, "*.example.com")
	}
	if raw.Rules[1].Headers["X-Env"] != "staging" {
		t.Errorf("Rules[1].Headers[X-Env] = %q, want %q", raw.Rules[1].Headers["X-Env"], "staging")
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
