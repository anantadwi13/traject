package rules

import (
	"testing"

	"github.com/anantadwi13/traject/internal/config"
)

func TestLookup_ExactHostMatch(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "api.internal.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"Authorization": "Bearer xyz"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	d := rs.Lookup("https", "api.internal.com", "/", "GET")
	if d.Action != ActionAllow || d.RequestHeaders.Get("Authorization") != "Bearer xyz" {
		t.Fatalf("Lookup = %+v", d)
	}
}

func TestLookup_WildcardHostMatchesOneLevelOnly(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "*.example.com"}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if d := rs.Lookup("http", "foo.example.com", "/", "GET"); d.Pattern == "" {
		t.Error("foo.example.com did not match *.example.com")
	}
	if d := rs.Lookup("http", "example.com", "/", "GET"); d.Pattern != "" {
		t.Error("apex example.com matched *.example.com, want no match")
	}
	if d := rs.Lookup("http", "a.b.example.com", "/", "GET"); d.Pattern != "" {
		t.Error("a.b.example.com matched *.example.com, want no match (single-level only)")
	}
}

func TestLookup_OmittedHostMatchesAnyHost(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Methods: []string{"DELETE"}}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	for _, host := range []string{"api.example.com", "anything.else"} {
		d := rs.Lookup("https", host, "/whatever", "DELETE")
		if d.Action != ActionReject {
			t.Errorf("Lookup(%q, DELETE) action = %v, want reject", host, d.Action)
		}
	}
	if d := rs.Lookup("https", "api.example.com", "/whatever", "GET"); d.Action != ActionAllow {
		t.Errorf("GET should not match a DELETE-only rule, got action = %v", d.Action)
	}
}

func TestLookup_PathPrefixBoundary(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Path: "/v1/users"}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	cases := []struct {
		path      string
		wantMatch bool
	}{
		{"/v1/users", true},
		{"/v1/users/123", true},
		{"/v1/usersXYZ", false},
		{"/v1/user", false},
	}
	for _, c := range cases {
		d := rs.Lookup("http", "any.host", c.path, "GET")
		gotMatch := d.Action == ActionReject
		if gotMatch != c.wantMatch {
			t.Errorf("path %q: matched = %v, want %v", c.path, gotMatch, c.wantMatch)
		}
	}
}

// TestLookup_NormalizesRequestPathBeforeMatching covers the traversal
// bypass: net/http hands a raw Handler the request path exactly as the
// client wrote it, so a rule matching "/admin" must still fire for
// "/public/../admin" — an upstream that normalizes would otherwise serve
// the rejected resource.
func TestLookup_NormalizesRequestPathBeforeMatching(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Path: "/admin"}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	cases := []struct {
		path      string
		wantMatch bool
	}{
		{"/admin/secret", true},
		{"/public/../admin/secret", true},
		{"//admin/secret", true},
		{"/./admin/secret", true},
		{"/../admin/secret", true}, // what url parsing makes of "/%2e%2e/admin/secret"
		{"/admin/../public", false},
		{"/public/secret", false},
		{"/adminXYZ", false},
	}
	for _, c := range cases {
		d := rs.Lookup("http", "any.host", c.path, "GET")
		if gotMatch := d.Action == ActionReject; gotMatch != c.wantMatch {
			t.Errorf("path %q: matched = %v, want %v", c.path, gotMatch, c.wantMatch)
		}
	}
}

// TestLookup_EmptyPathDoesNotBecomeDot guards the path.Clean("") == "."
// edge case: an absent path must keep meaning "no path", not the literal
// current-directory string.
func TestLookup_EmptyPathDoesNotBecomeDot(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Path: "."}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if d := rs.Lookup("http", "any.host", "", "GET"); d.Action == ActionReject {
		t.Error("empty request path matched a rule for \".\"")
	}
}

func TestLookup_PathCaseInsensitiveByDefault(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Path: "/V1/Users"}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if d := rs.Lookup("http", "any.host", "/v1/users", "GET"); d.Action != ActionReject {
		t.Error("path match should be case-insensitive by default")
	}
}

func TestLookup_PathCaseSensitiveOptIn(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Path: "/V1/Users", PathCaseSensitive: true}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if d := rs.Lookup("http", "any.host", "/v1/users", "GET"); d.Action == ActionReject {
		t.Error("path_case_sensitive: true should require exact case, got match on differently-cased path")
	}
	if d := rs.Lookup("http", "any.host", "/V1/Users", "GET"); d.Action != ActionReject {
		t.Error("path_case_sensitive: true should still match the exact-case path")
	}
}

func TestLookup_ProtoScoping(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Proto: "https"}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if d := rs.Lookup("https", "any.host", "/", "GET"); d.Action != ActionReject {
		t.Error("https request should match a proto: https rule")
	}
	if d := rs.Lookup("http", "any.host", "/", "GET"); d.Action != ActionAllow {
		t.Error("http request should not match a proto: https rule")
	}
}

func TestLookup_MethodMatchIsCaseNormalized(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Methods: []string{"get", "Post"}}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if d := rs.Lookup("http", "any.host", "/", "GET"); d.Action != ActionReject {
		t.Error("GET should match a rule configured with lowercase \"get\"")
	}
	if d := rs.Lookup("http", "any.host", "/", "DELETE"); d.Action != ActionAllow {
		t.Error("DELETE should not match a rule scoped to GET/POST")
	}
}

func TestLookup_CustomMethodAcceptedWithoutValidation(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Methods: []string{"PURGE"}}, Action: "reject"},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if d := rs.Lookup("http", "any.host", "/", "PURGE"); d.Action != ActionReject {
		t.Error("custom method PURGE should be accepted and matched")
	}
}

func TestLookup_DefaultActionAppliesWhenNoRuleMatches(t *testing.T) {
	rs, err := Compile(&config.RawRules{DefaultAction: "reject"})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	d := rs.Lookup("http", "unmatched.host", "/", "GET")
	if d.Action != ActionReject {
		t.Errorf("Action = %v, want reject", d.Action)
	}
	if d.Pattern != "" {
		t.Errorf("Pattern = %q, want empty when only default_action applied", d.Pattern)
	}
}

func TestLookup_DefaultActionDefaultsToAllow(t *testing.T) {
	rs, err := Compile(&config.RawRules{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	d := rs.Lookup("http", "unmatched.host", "/", "GET")
	if d.Action != ActionAllow {
		t.Errorf("Action = %v, want allow", d.Action)
	}
}

func TestLookup_NoOpRuleMatchesAndReportsPatternWithoutEffect(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "api.internal.com"}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	d := rs.Lookup("http", "api.internal.com", "/", "GET")
	if d.Action != ActionAllow {
		t.Errorf("Action = %v, want allow (default when action omitted)", d.Action)
	}
	if d.Pattern == "" {
		t.Error("Pattern is empty, want the no-op rule's pattern for dry-run visibility")
	}
	if len(d.RequestHeaders) != 0 || len(d.ResponseHeaders) != 0 {
		t.Errorf("no-op rule should inject no headers, got request=%v response=%v", d.RequestHeaders, d.ResponseHeaders)
	}
}

func TestLookup_FileOrderPrecedenceFirstMatchWins(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "*.example.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "broad"}}},
		},
		{
			Match:  config.Matcher{Host: "*.example.com", Path: "/admin"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "specific"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Even though the second rule is more specific (adds a path
	// restriction), the broader rule is listed first and wins under
	// file-order precedence: both rules match "foo.example.com" + "/admin".
	d := rs.Lookup("http", "foo.example.com", "/admin", "GET")
	if d.RequestHeaders.Get("X-Env") != "broad" {
		t.Errorf("X-Env = %q, want %q (first rule in file order wins)", d.RequestHeaders.Get("X-Env"), "broad")
	}
}

func TestLookup_PatternFormatIncludesRuleNumberAndAsterisksForOmittedFields(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "api.internal.com"}},                      // rule #1
		{Match: config.Matcher{Methods: []string{"DELETE"}}, Action: "reject"}, // rule #2
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	d := rs.Lookup("http", "api.internal.com", "/", "GET")
	if want := "#1 * api.internal.com * [*]"; d.Pattern != want {
		t.Errorf("Pattern = %q, want %q", d.Pattern, want)
	}

	d = rs.Lookup("https", "anything.else", "/x", "DELETE")
	if want := "#2 * * * [DELETE]"; d.Pattern != want {
		t.Errorf("Pattern = %q, want %q", d.Pattern, want)
	}
}

func TestCompile_InvalidActionReturnsError(t *testing.T) {
	if _, err := Compile(&config.RawRules{Rules: []config.RawRule{{Action: "banana"}}}); err == nil {
		t.Fatal("expected error for invalid action, got nil")
	}
}

func TestCompile_InvalidDefaultActionReturnsError(t *testing.T) {
	if _, err := Compile(&config.RawRules{DefaultAction: "banana"}); err == nil {
		t.Fatal("expected error for invalid default_action, got nil")
	}
}

func TestCompile_InvalidProtoReturnsError(t *testing.T) {
	if _, err := Compile(&config.RawRules{Rules: []config.RawRule{{Match: config.Matcher{Proto: "ftp"}}}}); err == nil {
		t.Fatal("expected error for invalid proto, got nil")
	}
}

func TestCompile_InvalidWildcardHostReturnsError(t *testing.T) {
	if _, err := Compile(&config.RawRules{Rules: []config.RawRule{{Match: config.Matcher{Host: "*."}}}}); err == nil {
		t.Fatal("expected error for invalid wildcard host, got nil")
	}
}

func TestCompile_InvalidMidStringWildcardHostReturnsError(t *testing.T) {
	if _, err := Compile(&config.RawRules{Rules: []config.RawRule{{Match: config.Matcher{Host: "api.*.com"}}}}); err == nil {
		t.Fatal("expected error for invalid wildcard placement, got nil")
	}
}

func TestLen_CountsAllRules(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "a.com"}},
		{Match: config.Matcher{Host: "b.com"}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if rs.Len() != 2 {
		t.Errorf("Len() = %d, want 2", rs.Len())
	}
}
