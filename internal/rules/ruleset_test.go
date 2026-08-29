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
	if _, _, ok := rs.Lookup("a.b.example.com"); ok {
		t.Error("Lookup(a.b.example.com) matched, want no match: \"*.example.com\" is single-level")
	}
	if _, _, ok := rs.Lookup(".example.com"); ok {
		t.Error("Lookup(.example.com) matched, want no match for empty label")
	}
	if _, _, ok := rs.Lookup("foo.example.com"); !ok {
		t.Error("Lookup(foo.example.com) did not match, want match for single-level subdomain")
	}
	if _, _, ok := rs.Lookup("notexample.com"); ok {
		t.Error("Lookup(notexample.com) matched, want no match")
	}
}

func TestLookup_IsCaseInsensitive(t *testing.T) {
	raw := &config.RawRules{Rules: []config.RawRule{
		{Match: "API.Internal.COM", Headers: map[string]string{"Authorization": "Bearer xyz"}},
		{Match: "*.Example.COM", Headers: map[string]string{"X-Api-Key": "abc123"}},
	}}
	rs, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	headers, _, ok := rs.Lookup("api.internal.com")
	if !ok || headers.Get("Authorization") != "Bearer xyz" {
		t.Errorf("Lookup(api.internal.com) = %v, %v, want mixed-case exact rule to match", headers, ok)
	}

	headers, _, ok = rs.Lookup("foo.example.com")
	if !ok || headers.Get("X-Api-Key") != "abc123" {
		t.Errorf("Lookup(foo.example.com) = %v, %v, want mixed-case wildcard rule to match", headers, ok)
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
