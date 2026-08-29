package rules

import (
	"testing"

	"github.com/anantadwi13/traject/internal/config"
)

func TestCompile_ExactAndWildcardMatch(t *testing.T) {
	raw := &config.RawRules{Rules: []config.RawRule{
		{Match: "*.example.com", Headers: map[string]string{"X-Api-Key": "abc123"}},
		{Match: "api.internal.com", Headers: map[string]string{"Authorization": "Bearer xyz"}},
	}}

	rs, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	headers, pattern, ok := rs.Lookup("foo.example.com")
	if !ok || pattern != "*.example.com" || headers.Get("X-Api-Key") != "abc123" {
		t.Fatalf("Lookup(foo.example.com) = %v, %q, %v", headers, pattern, ok)
	}

	headers, pattern, ok = rs.Lookup("api.internal.com")
	if !ok || pattern != "api.internal.com" || headers.Get("Authorization") != "Bearer xyz" {
		t.Fatalf("Lookup(api.internal.com) = %v, %q, %v", headers, pattern, ok)
	}
}

func TestCompile_WildcardDoesNotMatchApexOrDeeperSubdomain(t *testing.T) {
	raw := &config.RawRules{Rules: []config.RawRule{
		{Match: "*.example.com", Headers: map[string]string{"X-Api-Key": "abc123"}},
	}}
	rs, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if _, _, ok := rs.Lookup("example.com"); ok {
		t.Error("Lookup(example.com) matched, want no match for apex domain")
	}
}

func TestLookup_NoMatchReturnsFalse(t *testing.T) {
	rs, err := Compile(&config.RawRules{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if _, _, ok := rs.Lookup("unknown.com"); ok {
		t.Error("Lookup(unknown.com) matched, want no match")
	}
}

func TestLookup_MostSpecificRuleWins(t *testing.T) {
	raw := &config.RawRules{Rules: []config.RawRule{
		{Match: "*.example.com", Headers: map[string]string{"X-Env": "broad"}},
		{Match: "*.sub.example.com", Headers: map[string]string{"X-Env": "specific"}},
	}}
	rs, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	headers, pattern, ok := rs.Lookup("foo.sub.example.com")
	if !ok || pattern != "*.sub.example.com" || headers.Get("X-Env") != "specific" {
		t.Fatalf("Lookup(foo.sub.example.com) = %v, %q, %v, want specific rule", headers, pattern, ok)
	}
}

func TestCompile_InvalidWildcardReturnsError(t *testing.T) {
	raw := &config.RawRules{Rules: []config.RawRule{{Match: "*."}}}
	if _, err := Compile(raw); err == nil {
		t.Fatal("expected error for invalid wildcard, got nil")
	}
}

func TestCompile_InvalidMidStringWildcardReturnsError(t *testing.T) {
	raw := &config.RawRules{Rules: []config.RawRule{{Match: "api.*.com"}}}
	if _, err := Compile(raw); err == nil {
		t.Fatal("expected error for invalid wildcard placement, got nil")
	}
}
