# Path/Method Access Control & Response Header Injection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend traject's `rules.yaml` so rules match on protocol, host, path, and method (not just host), can allow (with optional request/response header injection) or reject a request, and support a hot-reloadable `default_action` for unmatched requests.

**Architecture:** `internal/config` gains nested `Matcher`/`InjectSpec`/`InjectRule` YAML types (pure parsing, no validation). `internal/rules` recompiles `RawRules` into an ordered slice of `compiledRule`s (replacing the old exact-map/wildcard-list `RuleSet`); `Lookup` scans in file order and returns a `Decision` (allow/reject + request/response headers + a logged pattern string). `internal/proxyhandler`'s `handlePlainHTTP` and `serveTunnelRequest` call `Lookup` with the request's proto/host/path/method, short-circuit to `403` on reject, and inject response headers before writing the response back.

**Tech Stack:** Go standard library + `gopkg.in/yaml.v3` (already a dependency, no new ones).

**Spec:** `docs/superpowers/specs/2026-08-29-path-method-access-control-design.md`

## Global Constraints

- All tests run via `go test ./... -race`; every task must leave this green before its commit.
- No new dependencies beyond the existing `gopkg.in/yaml.v3` — everything else is standard library (per the base design spec's "Dependencies kept minimal").
- Rule validation (action values, host wildcard syntax, proto values) happens only in `internal/rules.Compile`; `internal/config` stays pure types + YAML loading, no validation (spec §3).
- This is a breaking change to `rules.yaml`'s schema; there is no compatibility shim (spec §1/§7) — old-format files simply won't parse into the new types the way the caller expects.
- Follow existing repo conventions: exported types/functions get a one-line-or-short doc comment; inline comments are added only where the code isn't self-explanatory (see root `CLAUDE.md`).
- Run `gofmt -l .` (or `make fmt`) before each commit; it should print nothing.

---

## Task 1: Config schema — nested match/inject types

**Files:**
- Modify: `internal/config/rules.go`
- Test: `internal/config/rules_test.go`

**Interfaces:**
- Produces: `config.Matcher{Proto, Host, Path string; PathCaseSensitive bool; Methods []string}`, `config.InjectSpec{Headers map[string]string}`, `config.InjectRule{Request, Response *InjectSpec}`, `config.RawRule{Match Matcher; Action string; Inject *InjectRule}`, `config.RawRules{DefaultAction string; Rules []RawRule}`, `config.LoadRules(path string) (*RawRules, error)` (signature unchanged).

- [ ] **Step 1: Write the failing test**

Replace the entire contents of `internal/config/rules_test.go`:

```go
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/config/... -run TestLoadRules -v`
Expected: FAIL (compile error) — `RawRule.Match` is currently a `string`, not a `Matcher`; `Headers` field doesn't exist on the new expected shape; `DefaultAction` doesn't exist on `RawRules`.

- [ ] **Step 3: Write minimal implementation**

Replace the entire contents of `internal/config/rules.go`:

```go
package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

// Matcher describes which requests a rule applies to. Every field is
// optional; an omitted field matches any value for that dimension (e.g.
// an omitted Host matches every host).
type Matcher struct {
	Proto             string   `yaml:"proto,omitempty"`
	Host              string   `yaml:"host,omitempty"`
	Path              string   `yaml:"path,omitempty"`
	PathCaseSensitive bool     `yaml:"path_case_sensitive,omitempty"`
	Methods           []string `yaml:"methods,omitempty"`
}

// InjectSpec holds the headers to set on one side (request or response)
// of a matched, allowed request.
type InjectSpec struct {
	Headers map[string]string `yaml:"headers,omitempty"`
}

// InjectRule holds the optional request- and response-side header
// injection for a matched, allowed request.
type InjectRule struct {
	Request  *InjectSpec `yaml:"request,omitempty"`
	Response *InjectSpec `yaml:"response,omitempty"`
}

// RawRule is one entry in rules.yaml, as parsed (uncompiled, unvalidated
// beyond YAML syntax).
type RawRule struct {
	Match  Matcher     `yaml:"match"`
	Action string      `yaml:"action,omitempty"`
	Inject *InjectRule `yaml:"inject,omitempty"`
}

// RawRules is the top-level rules.yaml document.
type RawRules struct {
	DefaultAction string    `yaml:"default_action,omitempty"`
	Rules         []RawRule `yaml:"rules"`
}

// LoadRules reads rules.yaml from path. If the file does not exist, it
// returns an empty RawRules and no error, so traject can start before
// any rules file has been created.
func LoadRules(path string) (*RawRules, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &RawRules{}, nil
	}
	if err != nil {
		return nil, err
	}

	var raw RawRules
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	return &raw, nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/config/... -v`
Expected: PASS (all tests in the package)

- [ ] **Step 5: Commit**

```bash
git add internal/config/rules.go internal/config/rules_test.go
git commit -m "feat(config): nested match/inject rule schema with default_action"
```

---

## Task 2: Rules engine — compiled rule list, Decision, Compile/Lookup

**Files:**
- Modify: `internal/rules/ruleset.go`
- Test: `internal/rules/ruleset_test.go`

**Interfaces:**
- Consumes: `config.Matcher`, `config.InjectRule`, `config.InjectSpec`, `config.RawRule`, `config.RawRules` (Task 1).
- Produces: `rules.Action` (`ActionAllow`, `ActionReject`), `rules.Decision{Action Action; RequestHeaders, ResponseHeaders http.Header; Pattern string}`, `rules.RuleSet`, `rules.Compile(raw *config.RawRules) (*RuleSet, error)`, `(*RuleSet).Lookup(proto, hostname, path, method string) Decision`, `(*RuleSet).Len() int`.

- [ ] **Step 1: Write the failing test**

Replace the entire contents of `internal/rules/ruleset_test.go`:

```go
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
			Match:  config.Matcher{Host: "*.sub.example.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "specific"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Even though "*.sub.example.com" is the more specific pattern, the
	// broader rule is listed first and wins under file-order precedence.
	d := rs.Lookup("http", "foo.sub.example.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "broad" {
		t.Errorf("X-Env = %q, want %q (first rule in file order wins)", d.RequestHeaders.Get("X-Env"), "broad")
	}
}

func TestLookup_PatternFormatIncludesRuleNumberAndAsterisksForOmittedFields(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "api.internal.com"}},                       // rule #1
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/rules/... -run 'TestLookup|TestCompile|TestLen' -v`
Expected: FAIL (compile error) — `ActionAllow`/`ActionReject`/`Decision` don't exist yet, and `Compile`/`Lookup` still use the old `config.RawRule.Match string`/`Headers map[string]string` shape and the old 1-argument `Lookup(hostname)` signature.

- [ ] **Step 3: Write minimal implementation**

Replace the entire contents of `internal/rules/ruleset.go`:

```go
package rules

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/anantadwi13/traject/internal/config"
)

// Action is the effect a matched rule (or the configured default) has on
// a request.
type Action int

const (
	ActionAllow Action = iota
	ActionReject
)

// Decision is the result of looking up a request against a RuleSet.
type Decision struct {
	Action          Action
	RequestHeaders  http.Header
	ResponseHeaders http.Header
	Pattern         string // e.g. "#3 https api.example.com /v1/users [GET,POST]"; "" if only the default action applied
}

type compiledRule struct {
	proto             string // "", "http", or "https"
	host              string // normalized exact host, or "" (any host, if hostSuffix also "")
	hostSuffix        string // normalized ".suffix" for a *.wildcard host, or ""
	path              string // normalized, lowercased-unless-case-sensitive prefix; "" = any
	pathCaseSensitive bool
	methods           map[string]struct{} // empty = any
	action            Action
	requestHeaders    http.Header
	responseHeaders   http.Header
	pattern           string
}

// RuleSet is an immutable, compiled, ordered list of rules. Create one
// with Compile; use Lookup to find the decision for a request.
type RuleSet struct {
	rules         []compiledRule
	defaultAction Action
}

// Compile builds a RuleSet from raw rule definitions, in file order. It
// returns an error if any rule's action, the top-level default_action, a
// rule's proto, or a rule's host match pattern is invalid.
func Compile(raw *config.RawRules) (*RuleSet, error) {
	defaultAction, err := parseAction(raw.DefaultAction, ActionAllow)
	if err != nil {
		return nil, fmt.Errorf("default_action: %w", err)
	}

	rs := &RuleSet{defaultAction: defaultAction}

	for i, r := range raw.Rules {
		cr, err := compileRule(i, r)
		if err != nil {
			return nil, fmt.Errorf("rule #%d: %w", i+1, err)
		}
		rs.rules = append(rs.rules, cr)
	}

	return rs, nil
}

func compileRule(index int, r config.RawRule) (compiledRule, error) {
	action, err := parseAction(r.Action, ActionAllow)
	if err != nil {
		return compiledRule{}, err
	}

	cr := compiledRule{
		proto:             strings.ToLower(r.Match.Proto),
		pathCaseSensitive: r.Match.PathCaseSensitive,
		action:            action,
		requestHeaders:    http.Header{},
		responseHeaders:   http.Header{},
	}

	if cr.proto != "" && cr.proto != "http" && cr.proto != "https" {
		return compiledRule{}, fmt.Errorf("invalid proto %q: must be \"http\" or \"https\"", r.Match.Proto)
	}

	host := strings.ToLower(r.Match.Host)
	if host != "" {
		if strings.HasPrefix(host, "*.") {
			suffix := host[1:] // ".example.com"
			if suffix == "." {
				return compiledRule{}, fmt.Errorf("invalid wildcard match %q: no domain after \"*.\"", r.Match.Host)
			}
			cr.hostSuffix = suffix
		} else if strings.Contains(host, "*") {
			return compiledRule{}, fmt.Errorf("invalid match %q: wildcard must be a single leading \"*.\" segment", r.Match.Host)
		} else {
			cr.host = host
		}
	}

	path := r.Match.Path
	if !cr.pathCaseSensitive {
		path = strings.ToLower(path)
	}
	cr.path = strings.TrimSuffix(path, "/")

	if len(r.Match.Methods) > 0 {
		cr.methods = make(map[string]struct{}, len(r.Match.Methods))
		for _, m := range r.Match.Methods {
			cr.methods[strings.ToUpper(m)] = struct{}{}
		}
	}

	if r.Inject != nil {
		if r.Inject.Request != nil {
			for k, v := range r.Inject.Request.Headers {
				cr.requestHeaders.Set(k, v)
			}
		}
		if r.Inject.Response != nil {
			for k, v := range r.Inject.Response.Headers {
				cr.responseHeaders.Set(k, v)
			}
		}
	}

	cr.pattern = formatPattern(index+1, r.Match)

	return cr, nil
}

func parseAction(raw string, def Action) (Action, error) {
	switch strings.ToLower(raw) {
	case "":
		return def, nil
	case "allow":
		return ActionAllow, nil
	case "reject":
		return ActionReject, nil
	default:
		return 0, fmt.Errorf("invalid action %q: must be \"allow\" or \"reject\"", raw)
	}
}

// formatPattern builds the logged representation of a rule: its 1-based
// file position followed by proto/host/path/methods, with "*" standing
// in for any omitted (match-anything) dimension. E.g. a rule matching
// only DELETE at file position 5 renders as "#5 * * * [DELETE]". Values
// are shown as originally written (not the internally-normalized
// comparison form), since this is for human-facing logs.
func formatPattern(n int, m config.Matcher) string {
	proto := "*"
	if m.Proto != "" {
		proto = strings.ToLower(m.Proto)
	}
	host := "*"
	if m.Host != "" {
		host = strings.ToLower(m.Host)
	}
	path := "*"
	if m.Path != "" {
		path = m.Path
	}
	methods := "*"
	if len(m.Methods) > 0 {
		upper := make([]string, len(m.Methods))
		for i, meth := range m.Methods {
			upper[i] = strings.ToUpper(meth)
		}
		methods = strings.Join(upper, ",")
	}
	return "#" + strconv.Itoa(n) + " " + proto + " " + host + " " + path + " [" + methods + "]"
}

// Lookup returns the decision for a request: the first rule (in file
// order) whose proto, host, path, and method all match, or the
// configured default action if none do.
func (rs *RuleSet) Lookup(proto, hostname, path, method string) Decision {
	proto = strings.ToLower(proto)
	hostname = strings.ToLower(hostname)
	method = strings.ToUpper(method)

	for _, r := range rs.rules {
		if r.matches(proto, hostname, path, method) {
			return Decision{
				Action:          r.action,
				RequestHeaders:  r.requestHeaders,
				ResponseHeaders: r.responseHeaders,
				Pattern:         r.pattern,
			}
		}
	}

	return Decision{Action: rs.defaultAction}
}

func (r *compiledRule) matches(proto, hostname, path, method string) bool {
	if r.proto != "" && r.proto != proto {
		return false
	}
	if !r.hostMatches(hostname) {
		return false
	}
	if !r.pathMatches(path) {
		return false
	}
	if len(r.methods) > 0 {
		if _, ok := r.methods[method]; !ok {
			return false
		}
	}
	return true
}

func (r *compiledRule) hostMatches(hostname string) bool {
	if r.host == "" && r.hostSuffix == "" {
		return true
	}
	if r.host != "" {
		return hostname == r.host
	}
	return matchesWildcard(hostname, r.hostSuffix)
}

func (r *compiledRule) pathMatches(reqPath string) bool {
	if r.path == "" {
		return true
	}
	if !r.pathCaseSensitive {
		reqPath = strings.ToLower(reqPath)
	}
	return reqPath == r.path || strings.HasPrefix(reqPath, r.path+"/")
}

// matchesWildcard reports whether hostname is exactly one label deeper
// than suffix (".example.com"). "foo.example.com" matches; the apex
// "example.com" and the deeper "a.b.example.com" do not.
func matchesWildcard(hostname, suffix string) bool {
	if !strings.HasSuffix(hostname, suffix) {
		return false
	}
	label := hostname[:len(hostname)-len(suffix)]
	return label != "" && !strings.Contains(label, ".")
}

// Len returns the total number of rules in the set, for logging.
func (rs *RuleSet) Len() int {
	return len(rs.rules)
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/rules/... -run 'TestLookup|TestCompile|TestLen' -v -race`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/rules/ruleset.go internal/rules/ruleset_test.go
git commit -m "feat(rules): match on proto/host/path/method with allow/reject decisions"
```

---

## Task 3: Rules engine — Engine.Lookup signature

**Files:**
- Modify: `internal/rules/engine.go`
- Test: `internal/rules/engine_test.go`

**Interfaces:**
- Consumes: `rules.RuleSet`, `rules.Decision`, `rules.Compile` (Task 2).
- Produces: `(*Engine).Lookup(proto, hostname, path, method string) Decision` (signature changed from `Lookup(hostname string) (http.Header, string, bool)`); `NewEngine`/`Swap` unchanged.

- [ ] **Step 1: Write the failing test**

Replace the entire contents of `internal/rules/engine_test.go`:

```go
package rules

import (
	"testing"

	"github.com/anantadwi13/traject/internal/config"
)

func TestEngine_LookupDelegatesToCurrentRuleSet(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "api.internal.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "v1"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	e := NewEngine(rs)

	d := e.Lookup("http", "api.internal.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "v1" {
		t.Fatalf("Lookup before swap = %+v", d)
	}
}

func TestEngine_SwapReplacesActiveRuleSet(t *testing.T) {
	rsV1, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "api.internal.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "v1"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	rsV2, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "api.internal.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "v2"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	e := NewEngine(rsV1)

	e.Swap(rsV2)

	d := e.Lookup("http", "api.internal.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "v2" {
		t.Fatalf("Lookup after swap = %+v, want v2", d)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/rules/... -run TestEngine -v`
Expected: FAIL (compile error) — `Engine.Lookup` still takes one argument and returns `(http.Header, string, bool)`.

- [ ] **Step 3: Write minimal implementation**

Replace the entire contents of `internal/rules/engine.go`:

```go
package rules

import "sync/atomic"

// Engine holds the currently active RuleSet and allows it to be swapped
// atomically (e.g. by the reload poller) without locking readers.
type Engine struct {
	current atomic.Pointer[RuleSet]
}

// NewEngine creates an Engine starting with the given RuleSet.
func NewEngine(initial *RuleSet) *Engine {
	e := &Engine{}
	e.current.Store(initial)
	return e
}

// Lookup delegates to the currently active RuleSet.
func (e *Engine) Lookup(proto, hostname, path, method string) Decision {
	return e.current.Load().Lookup(proto, hostname, path, method)
}

// Swap atomically replaces the active RuleSet.
func (e *Engine) Swap(rs *RuleSet) {
	e.current.Store(rs)
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/rules/... -run TestEngine -v -race`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/rules/engine.go internal/rules/engine_test.go
git commit -m "feat(rules): update Engine.Lookup to proto/host/path/method signature"
```

---

## Task 4: Rules reload — update tests for new schema/signature

**Files:**
- Test: `internal/rules/reload_test.go`
- (No change to `internal/rules/reload.go` — it only calls `config.LoadRules`, `Compile`, and `Engine.Swap`/`Len`, none of which changed shape at the call site.)

**Interfaces:**
- Consumes: `Engine.Lookup(proto, hostname, path, method string) Decision`, `Compile` (Tasks 2–3).
- Produces: none new — this task only brings the existing reload tests back to green under the new types.

- [ ] **Step 1: Write the failing test**

Replace the entire contents of `internal/rules/reload_test.go`:

```go
package rules

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/anantadwi13/traject/internal/config"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writeRules(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write rules: %v", err)
	}
}

func mustCompile(t *testing.T, raw *config.RawRules) *RuleSet {
	t.Helper()
	if raw == nil {
		raw = &config.RawRules{}
	}
	rs, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return rs
}

func TestReloadOnce_PicksUpChangedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	writeRules(t, path, "rules:\n  - match:\n      host: \"api.internal.com\"\n    inject:\n      request:\n        headers:\n          X-Env: \"v1\"\n")

	engine := NewEngine(mustCompile(t, nil))
	lastMod := reloadOnce(engine, path, time.Time{}, discardLogger())

	d := engine.Lookup("http", "api.internal.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "v1" {
		t.Fatalf("after first reload: %+v", d)
	}

	time.Sleep(10 * time.Millisecond) // ensure the new mtime is strictly later
	writeRules(t, path, "rules:\n  - match:\n      host: \"api.internal.com\"\n    inject:\n      request:\n        headers:\n          X-Env: \"v2\"\n")

	reloadOnce(engine, path, lastMod, discardLogger())

	d = engine.Lookup("http", "api.internal.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "v2" {
		t.Fatalf("after second reload: %+v, want v2", d)
	}
}

func TestReloadOnce_InvalidYAMLKeepsPreviousRuleSet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	writeRules(t, path, "rules:\n  - match:\n      host: \"api.internal.com\"\n    inject:\n      request:\n        headers:\n          X-Env: \"v1\"\n")

	engine := NewEngine(mustCompile(t, nil))
	lastMod := reloadOnce(engine, path, time.Time{}, discardLogger())

	time.Sleep(10 * time.Millisecond)
	writeRules(t, path, "rules: [unterminated")

	reloadOnce(engine, path, lastMod, discardLogger())

	d := engine.Lookup("http", "api.internal.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "v1" {
		t.Fatalf("after invalid reload: %+v, want unchanged v1", d)
	}
}

func TestWatchAndReload_StopsOnContextCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	writeRules(t, path, "rules: []")

	engine := NewEngine(mustCompile(t, nil))
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		WatchAndReload(ctx, engine, path, 10*time.Millisecond, discardLogger())
		close(done)
	}()

	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WatchAndReload did not stop after context cancel")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/rules/... -run 'TestReloadOnce|TestWatchAndReload' -v`
Expected: FAIL (compile error) — the old file used `Match: "api.internal.com"` / `Headers: map[string]string{...}` and a 1-argument `Lookup`.

- [ ] **Step 3: Write minimal implementation**

No production code changes needed — `internal/rules/reload.go` is unaffected by the schema/signature changes (it only calls `config.LoadRules`, `rules.Compile`, `Engine.Swap`, `RuleSet.Len`). Re-run the tests; they should already pass once the test file above matches the new types.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/rules/... -v -race`
Expected: PASS (entire `internal/rules` package, all tests from Tasks 2–4)

- [ ] **Step 5: Commit**

```bash
git add internal/rules/reload_test.go
git commit -m "test(rules): update reload tests for nested match/inject schema"
```

---

## Task 5: proxyhandler — InjectHeaders operates on any http.Header

**Files:**
- Modify: `internal/proxyhandler/headers.go`
- Test: `internal/proxyhandler/headers_test.go`

**Interfaces:**
- Produces: `proxyhandler.InjectHeaders(h http.Header, ruleHeaders http.Header)` (signature changed from `InjectHeaders(req *http.Request, ruleHeaders http.Header)`); `StripHopByHopHeaders` unchanged.

- [ ] **Step 1: Write the failing test**

Replace the entire contents of `internal/proxyhandler/headers_test.go`:

```go
package proxyhandler

import (
	"net/http"
	"testing"
)

func TestInjectHeaders_OverwritesExistingHeader(t *testing.T) {
	h := http.Header{}
	h.Set("X-Api-Key", "client-value")

	InjectHeaders(h, http.Header{"X-Api-Key": {"rule-value"}})

	if got := h.Get("X-Api-Key"); got != "rule-value" {
		t.Errorf("X-Api-Key = %q, want %q", got, "rule-value")
	}
}

func TestInjectHeaders_AddsNewHeader(t *testing.T) {
	h := http.Header{}

	InjectHeaders(h, http.Header{"X-Env": {"staging"}})

	if got := h.Get("X-Env"); got != "staging" {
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/proxyhandler/... -run 'TestInjectHeaders|TestStripHopByHopHeaders' -v`
Expected: FAIL (compile error) — `InjectHeaders` still takes `*http.Request` as its first argument.

- [ ] **Step 3: Write minimal implementation**

Replace the entire contents of `internal/proxyhandler/headers.go`:

```go
package proxyhandler

import "net/http"

// hopByHopHeaders lists headers that are specific to a single
// transport-level connection and must not be forwarded by a proxy.
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Transfer-Encoding",
	"TE",
	"Trailer",
	"Upgrade",
	"Proxy-Authenticate",
	"Proxy-Authorization",
}

// InjectHeaders overwrites h with ruleHeaders. Existing headers of the
// same name are replaced. Used for both a request's headers (rule
// request-side injection) and a response's headers (rule response-side
// injection) — the caller decides which http.Header to pass.
func InjectHeaders(h http.Header, ruleHeaders http.Header) {
	for k, v := range ruleHeaders {
		if len(v) == 0 {
			continue
		}
		h.Set(k, v[0])
	}
}

// StripHopByHopHeaders removes headers that must not be forwarded past a
// single connection hop.
func StripHopByHopHeaders(h http.Header) {
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/proxyhandler/... -run 'TestInjectHeaders|TestStripHopByHopHeaders' -v`
Expected: PASS

Note: `internal/proxyhandler/http.go` and `connect.go` still call `InjectHeaders(req, headers)` with the old signature at this point, so `go build ./...` will fail until Tasks 6–7 update those call sites. That's expected — do not fix them here.

- [ ] **Step 5: Commit**

```bash
git add internal/proxyhandler/headers.go internal/proxyhandler/headers_test.go
git commit -m "feat(proxyhandler): InjectHeaders operates on any http.Header"
```

---

## Task 6: proxyhandler — plain HTTP path integrates Decision (reject + response injection)

**Files:**
- Modify: `internal/proxyhandler/http.go`
- Test: `internal/proxyhandler/handler_http_test.go`

**Interfaces:**
- Consumes: `rules.Engine.Lookup(proto, hostname, path, method string) rules.Decision`, `rules.ActionReject`/`rules.ActionAllow` (Tasks 2–3), `proxyhandler.InjectHeaders(h http.Header, ruleHeaders http.Header)` (Task 5).
- Produces: updated `(*Handler).handlePlainHTTP` behavior — rejects before `RoundTrip`, injects response headers before writing the response. `hostOnly` unchanged. Also introduces the `requestInject` test helper, reused by Task 7's tests.

- [ ] **Step 1: Write the failing test**

Replace the entire contents of `internal/proxyhandler/handler_http_test.go`:

```go
package proxyhandler

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anantadwi13/traject/internal/config"
	"github.com/anantadwi13/traject/internal/rules"
)

func newTestEngine(t *testing.T, raw *config.RawRules) *rules.Engine {
	t.Helper()
	rs, err := rules.Compile(raw)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return rules.NewEngine(rs)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func proxyClient(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	pURL, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}
}

// requestInject builds an InjectRule that only sets request-side headers,
// the shape most tests in this package need.
func requestInject(headers map[string]string) *config.InjectRule {
	return &config.InjectRule{Request: &config.InjectSpec{Headers: headers}}
}

func TestHandlePlainHTTP_InjectsAndOverwritesHeaders(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("X-Api-Key", "client-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

// TestHandlePlainHTTP_MatchesMixedCaseHostAgainstLowercaseRule guards
// against a silent fail-open: hostnames are case-insensitive, so a
// request for "EXAMPLE.COM" must still match a rule configured as
// "example.com". A miss here would forward the request without its rule
// headers and log exactly like a legitimately-unmatched host.
func TestHandlePlainHTTP_MatchesMixedCaseHostAgainstLowercaseRule(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: "example.com"}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}})

	// Route the named host to the local upstream without touching DNS.
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}
	h := &Handler{Rules: engine, Transport: transport, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, "http://EXAMPLE.COM/", nil)
	if req.Host != "" && !strings.EqualFold(req.Host, "EXAMPLE.COM") {
		t.Fatalf("test setup: req.Host = %q", req.Host)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

func TestHandlePlainHTTP_NonMatchingHostPassesThrough(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	engine := newTestEngine(t, &config.RawRules{})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("X-Custom", "client-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if received.Get("X-Custom") != "client-value" {
		t.Errorf("upstream received X-Custom = %q, want unchanged %q", received.Get("X-Custom"), "client-value")
	}
}

func TestHandlePlainHTTP_UpstreamFailureReturns502(t *testing.T) {
	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil) // nothing listens on port 1
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
}

func TestHandlePlainHTTP_RejectRuleReturns403WithoutContactingUpstream(t *testing.T) {
	var upstreamHit bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost, Path: "/admin"}, Action: "reject"},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/admin", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if upstreamHit {
		t.Error("upstream was contacted for a rejected request")
	}
}

func TestHandlePlainHTTP_InjectsResponseHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{
			Match: config.Matcher{Host: upstreamHost},
			Inject: &config.InjectRule{
				Response: &config.InjectSpec{Headers: map[string]string{"X-Served-By": "traject"}},
			},
		},
	}})

	h := &Handler{Rules: engine, Transport: &http.Transport{}, Logger: discardLogger()}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	client := proxyClient(t, proxySrv.URL)

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-Served-By"); got != "traject" {
		t.Errorf("X-Served-By = %q, want %q", got, "traject")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/proxyhandler/... -run TestHandlePlainHTTP -v`
Expected: FAIL (compile error) — `handler_http_test.go` now uses `config.Matcher`/`Inject` shapes the package doesn't produce yet, and the two new tests (`RejectRuleReturns403...`, `InjectsResponseHeaders`) fail against the unchanged `http.go`.

- [ ] **Step 3: Write minimal implementation**

Replace the entire contents of `internal/proxyhandler/http.go`:

```go
package proxyhandler

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/anantadwi13/traject/internal/rules"
)

func (h *Handler) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	hostname := hostOnly(r.Host)

	decision := h.Rules.Lookup("http", hostname, r.URL.Path, r.Method)

	if decision.Action == rules.ActionReject {
		LogRequest(h.Logger, RequestLog{
			Method:      r.Method,
			Scheme:      "http",
			Host:        hostname,
			MatchedRule: decision.Pattern,
			Status:      http.StatusForbidden,
			LatencyMs:   time.Since(start).Milliseconds(),
			RemoteAddr:  r.RemoteAddr,
		})
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	InjectHeaders(r.Header, decision.RequestHeaders)
	StripHopByHopHeaders(r.Header)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""

	reqCounter := &CountingReader{Reader: r.Body}
	outReq.Body = io.NopCloser(reqCounter)

	resp, err := h.Transport.RoundTrip(outReq)
	if err != nil {
		LogError(h.Logger, hostname, "upstream_dial", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	InjectHeaders(resp.Header, decision.ResponseHeaders)
	StripHopByHopHeaders(resp.Header)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)

	respCounter := &CountingWriter{Writer: w}
	io.Copy(respCounter, resp.Body)

	LogRequest(h.Logger, RequestLog{
		Method:        r.Method,
		Scheme:        "http",
		Host:          hostname,
		MatchedRule:   decision.Pattern,
		Status:        resp.StatusCode,
		LatencyMs:     time.Since(start).Milliseconds(),
		RemoteAddr:    r.RemoteAddr,
		RequestBytes:  reqCounter.N,
		ResponseBytes: respCounter.N,
	})
}

// hostOnly strips an optional ":port" suffix from a host[:port] string and
// lowercases the result. Hostnames are case-insensitive, so normalizing
// here (and in rules.Compile) keeps a request for "API.Internal.COM" from
// silently missing a rule configured as "api.internal.com" — a miss that
// would forward the request without its rule headers and log identically
// to a legitimately-unmatched host. Used by both the plain-HTTP and the
// CONNECT path.
func hostOnly(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(host)
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/proxyhandler/... -run TestHandlePlainHTTP -v`
Expected: PASS

Note: `connect.go` still calls `InjectHeaders(req, headers)` with the old 3-return-value `Lookup` at this point, so the full package won't build yet — that's Task 7.

- [ ] **Step 5: Commit**

```bash
git add internal/proxyhandler/http.go internal/proxyhandler/handler_http_test.go
git commit -m "feat(proxyhandler): plain HTTP path enforces reject and injects response headers"
```

---

## Task 7: proxyhandler — CONNECT tunnel path integrates Decision (reject + response injection)

**Files:**
- Modify: `internal/proxyhandler/connect.go`
- Test: `internal/proxyhandler/connect_test.go`

**Interfaces:**
- Consumes: `rules.Engine.Lookup(proto, hostname, path, method string) rules.Decision`, `rules.ActionReject` (Tasks 2–3), `proxyhandler.InjectHeaders(h http.Header, ruleHeaders http.Header)` (Task 5), `requestInject` helper (Task 6).
- Produces: updated `(*Handler).serveTunnelRequest` behavior — rejects (draining the request body first, so the tunnel stays usable) without calling `RoundTrip`, keeps the tunnel open on reject, injects response headers before writing the response back. `handleConnect`/`ensurePort`/`writeErrorResponse` unchanged.

- [ ] **Step 1: Write the failing test**

Replace the entire contents of `internal/proxyhandler/connect_test.go`:

```go
package proxyhandler

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/config"
)

// threadSafeBuffer wraps bytes.Buffer with mutex protection and a wait mechanism for concurrent access
type threadSafeBuffer struct {
	mu          sync.Mutex
	buf         bytes.Buffer
	lastLogTime int64 // Use int64 to track when last write occurred
}

func (b *threadSafeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *threadSafeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHandleConnect_InjectsHeadersThroughTunnel(t *testing.T) {
	var received http.Header
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}

	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}})

	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("X-Api-Key", "client-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

func TestHandleConnect_StripsHopByHopHeaders(t *testing.T) {
	var received http.Header
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	req.Header.Set("Proxy-Authorization", "Basic client-secret")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()
	io.ReadAll(resp.Body)

	if received.Get("Proxy-Authorization") != "" {
		t.Errorf("upstream received Proxy-Authorization = %q, want stripped", received.Get("Proxy-Authorization"))
	}
}

// newTunnelTestProxy starts a proxy Handler that trusts upstreamCert (if
// non-nil) and returns an http.Client configured to use that proxy and to
// trust its MITM CA, a counter of the CONNECT requests the proxy received,
// and an accessor for the CONNECT targets it saw.
func newTunnelTestProxy(t *testing.T, raw *config.RawRules, upstreamCert *x509.Certificate) (*http.Client, *atomic.Int64, func() []string) {
	t.Helper()

	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}

	upstreamPool := x509.NewCertPool()
	if upstreamCert != nil {
		upstreamPool.AddCert(upstreamCert)
	}

	h := &Handler{
		Rules:     newTestEngine(t, raw),
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}

	var connectCount atomic.Int64
	var mu sync.Mutex
	var connectTargets []string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectCount.Add(1)
			mu.Lock()
			connectTargets = append(connectTargets, r.Host)
			mu.Unlock()
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	targets := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), connectTargets...)
	}
	return client, &connectCount, targets
}

func TestHandleConnect_KeepAliveServesSequentialRequestsOnOneTunnel(t *testing.T) {
	var mu sync.Mutex
	var receivedKeys []string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		receivedKeys = append(receivedKeys, r.Header.Get("X-Api-Key"))
		mu.Unlock()
		w.Write([]byte(r.URL.Path))
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	client, connectCount, _ := newTunnelTestProxy(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}}, upstream.Certificate())

	for _, path := range []string{"/one", "/two", "/three"} {
		resp, err := client.Get(upstream.URL + path)
		if err != nil {
			t.Fatalf("client.Get(%s): %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read body for %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status for %s = %d, want 200", path, resp.StatusCode)
		}
		if string(body) != path {
			t.Errorf("body for %s = %q, want %q", path, body, path)
		}
	}

	if got := connectCount.Load(); got != 1 {
		t.Fatalf("CONNECT count = %d, want 1: the three requests should share one tunnel", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(receivedKeys) != 3 {
		t.Fatalf("upstream saw %d requests, want 3", len(receivedKeys))
	}
	for i, key := range receivedKeys {
		if key != "rule-value" {
			t.Errorf("request %d: upstream received X-Api-Key = %q, want %q (headers must be injected on every keep-alive request)", i, key, "rule-value")
		}
	}
}

func TestEnsurePort(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.com:8443", "example.com:8443"},
		{"example.com", "example.com:443"},
		{"127.0.0.1:8443", "127.0.0.1:8443"},
		{"127.0.0.1", "127.0.0.1:443"},
	}
	for _, c := range cases {
		if got := ensurePort(c.in, "443"); got != c.want {
			t.Errorf("ensurePort(%q, \"443\") = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestHandleConnect_DialsUpstreamOnCONNECTTargetPort proves the upstream
// dial uses the port from the CONNECT target rather than a hardcoded 443:
// the upstream listens on an ephemeral port and nothing in the test
// environment listens on 443, so a successful round trip can only mean
// the real port was used.
func TestHandleConnect_DialsUpstreamOnCONNECTTargetPort(t *testing.T) {
	var gotRequest bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequest = true
		w.Write([]byte("reached-upstream"))
	}))
	t.Cleanup(upstream.Close)

	_, upstreamPort, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}
	if upstreamPort == "443" {
		t.Skipf("upstream landed on port 443, test cannot distinguish")
	}

	client, _, targets := newTunnelTestProxy(t, &config.RawRules{}, upstream.Certificate())

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != "reached-upstream" {
		t.Errorf("body = %q, want %q", body, "reached-upstream")
	}
	if !gotRequest {
		t.Error("upstream never received the request")
	}
	recorded := targets()
	if len(recorded) != 1 {
		t.Fatalf("recorded CONNECT targets = %v, want exactly one", recorded)
	}
	if _, port, err := net.SplitHostPort(recorded[0]); err != nil || port != upstreamPort {
		t.Errorf("CONNECT target = %q, want port %s", recorded[0], upstreamPort)
	}
}

// TestHandleConnect_UpstreamFailureReturnsParseable502 covers the failure
// path inside an already-established tunnel: the proxy cannot use
// http.ResponseWriter there, so it writes a raw response. The client must
// get a well-formed 502 rather than a corrupt or hung connection.
func TestHandleConnect_UpstreamFailureReturnsParseable502(t *testing.T) {
	// A listener that is bound and then closed gives an address that
	// reliably refuses connections.
	deadListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := deadListener.Addr().String()
	deadListener.Close()

	client, _, _ := newTunnelTestProxy(t, &config.RawRules{}, nil)

	resp, err := client.Get("https://" + deadAddr + "/anything")
	if err != nil {
		t.Fatalf("client.Get: %v (want a parseable 502 response, not a transport error)", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("body = %q, want empty", body)
	}
}

func TestHandleConnect_LogsRequestAndResponseByteCounts(t *testing.T) {
	requestBody := "hello-from-client"
	responseBody := "hello-from-upstream"

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		w.Write([]byte(responseBody))
	}))
	t.Cleanup(upstream.Close)

	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	logBuf := &threadSafeBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, nil))

	engine := newTestEngine(t, &config.RawRules{})
	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    logger,
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	req, _ := http.NewRequest(http.MethodPost, upstream.URL, strings.NewReader(requestBody))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()

	// Small sleep to allow logging to complete (especially important with race detector)
	time.Sleep(100 * time.Millisecond)

	// Thread-safe buffer ensures logging has completed
	logContent := strings.TrimSpace(logBuf.String())
	if logContent == "" {
		t.Fatalf("log buffer is empty")
	}

	lines := strings.Split(logContent, "\n")
	var entry map[string]interface{}
	found := false

	for _, line := range lines {
		if line == "" {
			continue
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if msg, ok := entry["msg"]; ok && msg == "request" {
			found = true
			break
		}
	}

	if !found {
		t.Fatalf("no request log line found. Buffer content: %s", logContent)
	}

	if got, ok := entry["request_bytes"].(float64); ok && got == float64(len(requestBody)) {
		// pass
	} else {
		t.Errorf("request_bytes = %v, want %d", got, len(requestBody))
	}

	if got, ok := entry["response_bytes"].(float64); ok && got == float64(len(responseBody)) {
		// pass
	} else {
		t.Errorf("response_bytes = %v, want %d", got, len(responseBody))
	}
}

func TestHandleConnect_RejectRuleReturns403AndKeepsTunnelOpenForNextRequest(t *testing.T) {
	var upstreamHits int
	var mu sync.Mutex
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHits++
		mu.Unlock()
		w.Write([]byte(r.URL.Path))
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	client, connectCount, _ := newTunnelTestProxy(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: upstreamHost, Path: "/admin"}, Action: "reject"},
	}}, upstream.Certificate())

	// The rejected request carries a body, so this also exercises draining
	// it before the next keep-alive request is read off the same tunnel.
	resp, err := client.Post(upstream.URL+"/admin", "text/plain", strings.NewReader("rejected-body"))
	if err != nil {
		t.Fatalf("client.Post(/admin): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status for /admin = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}

	resp, err = client.Get(upstream.URL + "/public")
	if err != nil {
		t.Fatalf("client.Get(/public): %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status for /public = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if string(body) != "/public" {
		t.Errorf("body for /public = %q, want %q", body, "/public")
	}

	if got := connectCount.Load(); got != 1 {
		t.Errorf("CONNECT count = %d, want 1: a rejected request must not close the tunnel", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if upstreamHits != 1 {
		t.Errorf("upstream was hit %d times, want 1 (only the allowed /public request)", upstreamHits)
	}
}

func TestHandleConnect_InjectsResponseHeaders(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{
			Match: config.Matcher{Host: upstreamHost},
			Inject: &config.InjectRule{
				Response: &config.InjectSpec{Headers: map[string]string{"X-Served-By": "traject"}},
			},
		},
	}})

	h := &Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(testCA),
		Tunnels:   NewTunnelRegistry(),
		Logger:    discardLogger(),
	}
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-Served-By"); got != "traject" {
		t.Errorf("X-Served-By = %q, want %q", got, "traject")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/proxyhandler/... -v`
Expected: FAIL (compile error) — `connect.go` still calls `InjectHeaders(req, headers)` and `h.Rules.Lookup(hostname)` with the old signatures; the package won't build until Step 3.

- [ ] **Step 3: Write minimal implementation**

Replace the entire contents of `internal/proxyhandler/connect.go`:

```go
package proxyhandler

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/anantadwi13/traject/internal/rules"
)

// tunnelIdleTimeout bounds how long an established CONNECT tunnel may
// wait for a client request (the first one, or the next keep-alive one)
// before the tunnel is torn down.
const tunnelIdleTimeout = 90 * time.Second

func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request) {
	// Tied to http.Server.BaseContext, which is canceled once the graceful
	// drain has finished (hijacked tunnels are outside that drain and are
	// additionally force-closed via the tunnel registry).
	ctx := r.Context()
	hostname := hostOnly(r.Host)
	// upstreamAddr keeps the CONNECT target's port (defaulting to 443 if
	// somehow absent) — hostname alone would make RoundTrip default to
	// 443 even when the client CONNECTed to a non-standard HTTPS port.
	upstreamAddr := ensurePort(r.Host, "443")

	leaf, err := h.Leafs.GetCertificate(hostname)
	if err != nil {
		LogError(h.Logger, hostname, "leaf_cert_sign", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		LogError(h.Logger, hostname, "hijack", err)
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
	})
	defer tlsConn.Close()

	h.Tunnels.Add(tlsConn)
	defer h.Tunnels.Remove(tlsConn)

	if err := tlsConn.Handshake(); err != nil {
		LogError(h.Logger, hostname, "client_tls_handshake", err)
		return
	}

	reader := bufio.NewReader(tlsConn)
	for {
		// Bound how long the tunnel may sit waiting for the next request:
		// a client that CONNECTs and then goes silent would otherwise park
		// this goroutine, its file descriptor and its tunnel-registry
		// entry forever.
		tlsConn.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))

		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				LogError(h.Logger, hostname, "read_tunnel_request", err)
			}
			return
		}
		// The request line and headers are in; clear the deadline so
		// streaming a large or slow request body isn't cut short by the
		// idle timeout.
		tlsConn.SetReadDeadline(time.Time{})

		req.RemoteAddr = tlsConn.RemoteAddr().String()
		req = req.WithContext(ctx) // so RoundTrip below honors server shutdown

		if h.serveTunnelRequest(tlsConn, req, hostname, upstreamAddr) {
			return
		}
	}
}

// ensurePort returns hostport unchanged if it already has a ":port"
// suffix, or with defaultPort appended otherwise. CONNECT targets should
// always include a port, but this defends against a malformed one.
func ensurePort(hostport, defaultPort string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(hostport, defaultPort)
}

// serveTunnelRequest handles one HTTP request inside an established MITM
// tunnel. It returns true if the tunnel should be closed. hostname (bare,
// no port) is used for rule matching and logging; upstreamAddr (with
// port) is used for the actual upstream dial.
func (h *Handler) serveTunnelRequest(clientConn net.Conn, req *http.Request, hostname, upstreamAddr string) bool {
	start := time.Now()

	decision := h.Rules.Lookup("https", hostname, req.URL.Path, req.Method)

	if decision.Action == rules.ActionReject {
		// Drain and close the request body before responding: the tunnel
		// is a raw byte stream this loop parses one HTTP request at a
		// time, so if the client sent a body and we don't consume it, the
		// next iteration's http.ReadRequest would desync mid-body instead
		// of reading the next request line.
		io.Copy(io.Discard, req.Body)
		req.Body.Close()

		LogRequest(h.Logger, RequestLog{
			Method:      req.Method,
			Scheme:      "https",
			Host:        hostname,
			MatchedRule: decision.Pattern,
			Status:      http.StatusForbidden,
			LatencyMs:   time.Since(start).Milliseconds(),
			RemoteAddr:  req.RemoteAddr,
		})
		writeErrorResponse(clientConn, http.StatusForbidden)
		return false
	}

	InjectHeaders(req.Header, decision.RequestHeaders)
	StripHopByHopHeaders(req.Header)

	req.URL.Scheme = "https"
	req.URL.Host = upstreamAddr
	req.RequestURI = ""

	reqCounter := &CountingReader{Reader: req.Body}
	req.Body = io.NopCloser(reqCounter)

	resp, err := h.Transport.RoundTrip(req)
	if err != nil {
		LogError(h.Logger, hostname, "upstream_tls", err)
		writeErrorResponse(clientConn, http.StatusBadGateway)
		return true
	}
	defer resp.Body.Close()

	InjectHeaders(resp.Header, decision.ResponseHeaders)
	StripHopByHopHeaders(resp.Header)

	respCounter := &CountingReader{Reader: resp.Body}
	resp.Body = io.NopCloser(respCounter)

	if err := resp.Write(clientConn); err != nil {
		return true
	}

	LogRequest(h.Logger, RequestLog{
		Method:        req.Method,
		Scheme:        "https",
		Host:          hostname,
		MatchedRule:   decision.Pattern,
		Status:        resp.StatusCode,
		LatencyMs:     time.Since(start).Milliseconds(),
		RemoteAddr:    req.RemoteAddr,
		RequestBytes:  reqCounter.N,
		ResponseBytes: respCounter.N,
	})

	return false
}

// writeErrorResponse writes a minimal HTTP response with an empty body
// directly to a raw connection (used once a CONNECT tunnel is already
// established, so we can't use http.ResponseWriter).
func writeErrorResponse(w io.Writer, status int) {
	resp := &http.Response{
		StatusCode: status,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Content-Length": {"0"}},
		Body:       http.NoBody,
	}
	resp.Write(w)
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./... -race`
Expected: PASS — the entire module builds and every package's tests pass (this is the first point since Task 5 where the whole build is green again).

- [ ] **Step 5: Commit**

```bash
git add internal/proxyhandler/connect.go internal/proxyhandler/connect_test.go
git commit -m "feat(proxyhandler): CONNECT tunnel path enforces reject and injects response headers"
```

---

## Task 8: e2e — reject and response-header-injection coverage

**Files:**
- Modify: `e2e/testdata/rules.yaml`
- Modify: `e2e/e2e_test.go`
- (No change to `docker-compose.e2e.yml` — it already mounts `e2e/testdata/rules.yaml` into the `traject` container.)

**Interfaces:**
- Consumes: the full schema and behavior from Tasks 1–7, exercised through a real built `traject` binary.
- Produces: nothing new exported — this task only extends the e2e fixture and test suite.

- [ ] **Step 1: Write the failing test (fixture + test)**

Replace the entire contents of `e2e/testdata/rules.yaml`:

```yaml
rules:
  - match:
      host: "echoserver"
      path: "/reject-check"
    action: reject
  - match:
      host: "echoserver"
    inject:
      request:
        headers:
          X-Traject-Test: "injected"
      response:
        headers:
          X-Traject-Response-Test: "injected-response"
```

Append these two test functions to the end of `e2e/e2e_test.go` (after `TestE2E_HTTPSRequestGetsHeaderInjectedThroughMITM`):

```go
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `make e2e-up`
Expected: FAIL — before this task's fixture change, `e2e/testdata/rules.yaml` uses the old flat schema (`match: "echoserver"` / `headers:`), which no longer parses into `config.RawRule`'s new nested shape the way the old code expected (the container's `traject` would fail to compile the rule file, or the new tests would fail since neither the reject path nor the response header exists yet). Confirm the two new tests specifically fail before the fixture/test changes are both in place.

- [ ] **Step 3: Write minimal implementation**

The "implementation" here is the fixture change itself (Step 1's `rules.yaml`) plus Tasks 1–7 already being in place — there is no additional production code to write. Re-run to confirm.

- [ ] **Step 4: Run test to verify it passes**

Run: `make e2e-up`
Expected: PASS — all e2e tests, including `TestE2E_HTTPRequestGetsHeaderInjected`, `TestE2E_HTTPSRequestGetsHeaderInjectedThroughMITM`, `TestE2E_RejectRuleReturnsForbidden`, and `TestE2E_ResponseHeaderInjected`.

Then run: `make e2e-down` to tear down the compose environment.

- [ ] **Step 5: Commit**

```bash
git add e2e/testdata/rules.yaml e2e/e2e_test.go
git commit -m "test(e2e): cover reject rules and response header injection"
```

---

## Task 9: Documentation — README and CLAUDE.md

**Files:**
- Modify: `README.md`
- Modify: `CLAUDE.md`

**Interfaces:**
- Consumes: the final schema and behavior from Tasks 1–8. Produces: no code, documentation only.

- [ ] **Step 1: Update README.md's Configuration section**

In `README.md`, replace the `rules.yaml` example block and the paragraph after it (currently reading from `` `{data_dir}/rules.yaml` (hot-reloaded... `` through `` ...then the longest matching wildcard). ``) with:

```markdown
`{data_dir}/rules.yaml` (hot-reloaded, polled every `reload_interval_seconds`):
```yaml
default_action: allow           # optional; "allow" (default) or "reject" for unmatched requests

rules:
  - match:
      proto: https                # optional: "http" or "https"; omitted = both
      host: "*.example.com"       # optional: exact hostname or *.wildcard; omitted = any host
      path: /v1/users              # optional: prefix match; omitted = all paths
      path_case_sensitive: false   # optional, default false (case-insensitive prefix match)
      methods: [GET, POST]         # optional: omitted = all methods
    action: allow                  # optional: "allow" (default) or "reject"
    inject:
      request:
        headers:
          X-Api-Key: "abc123"
      response:
        headers:
          X-Served-By: "traject"

  # host-agnostic rule: reject DELETE on any host
  - match:
      methods: [DELETE]
    action: reject
```

`match.host` supports the same wildcard as before (`*.example.com` matches
`foo.example.com`, not `example.com` or `a.b.example.com`), and can be
omitted entirely to match any host. `match.path` is a case-insensitive
prefix match by default (`match.path_case_sensitive: true` opts into
exact-case matching). Rules are evaluated in file order — the first rule
whose `proto`/`host`/`path`/`methods` all match wins, so put more specific
rules earlier in the file. If no rule matches, `default_action` applies
(default `allow`).

A rule with neither `action` nor `inject` is still useful: it matches (and
its position/pattern shows up in `matched_rule` in the request logs) but
has no effect, which is a lightweight way to check a rule's match
conditions against real traffic before adding enforcement.
```

- [ ] **Step 2: Update README.md's Security section reference (if present)**

Confirm the existing bullet `` **Protect `rules.yaml`.** It holds credentials in plaintext... `` still reads correctly — it does, since `inject.request.headers`/`inject.response.headers` still hold plaintext values. No change needed there.

- [ ] **Step 3: Update CLAUDE.md's Architecture section**

In `CLAUDE.md`, in the `internal/rules` bullet, replace:

```
- **`internal/rules`** — `RuleEngine` holds the compiled rule set behind
  `atomic.Pointer[RuleSet]`: exact-match map + wildcard list sorted by
  specificity. `Lookup(hostname)` never locks. `reload.go` polls
  `rules.yaml`'s mtime on a ticker and atomically swaps in a newly compiled
  set on change; a bad reload logs and keeps the previous set.
```

with:

```
- **`internal/rules`** — `RuleEngine` holds the compiled rule set behind
  `atomic.Pointer[RuleSet]`: an ordered slice of compiled rules, each
  matching on protocol/host/path/methods (any dimension may be omitted to
  match everything). `Lookup(proto, hostname, path, method)` scans in file
  order — the first full match wins — and never locks; a match yields an
  allow/reject `Decision` with optional request/response header injection.
  `reload.go` polls `rules.yaml`'s mtime on a ticker and atomically swaps
  in a newly compiled set on change; a bad reload logs and keeps the
  previous set.
```

In the `internal/proxyhandler` bullet, replace `` `headers.go` holds the shared inject/hop-by-hop-strip logic used by both
  paths. `` with `` `headers.go` holds the shared inject/hop-by-hop-strip logic, applied to
  both request and response headers, used by both paths; a `reject`
  decision short-circuits before the upstream round trip. ``

In the "Data flow" paragraph, replace:

```
**Data flow:** `Listener → Handler → RuleEngine.Lookup(hostname) → inject
headers → strip hop-by-hop headers → http.Transport.RoundTrip → response
copied back to client`. The HTTPS/CONNECT path adds a TLS-termination step
via the CA Manager before that same per-request logic runs, once per tunnel,
looping to handle keep-alive.
```

with:

```
**Data flow:** `Listener → Handler → RuleEngine.Lookup(proto, host, path,
method) → allow: inject request headers → strip hop-by-hop headers →
http.Transport.RoundTrip → inject response headers → strip hop-by-hop
headers → response copied back to client` (reject: respond `403` without
contacting upstream). The HTTPS/CONNECT path adds a TLS-termination step
via the CA Manager before that same per-request logic runs, once per tunnel,
looping to handle keep-alive.
```

- [ ] **Step 4: Verify**

Run: `git diff -- README.md CLAUDE.md` and read it through once to confirm the YAML examples are valid (no stray indentation) and the prose reads coherently in context.

- [ ] **Step 5: Commit**

```bash
git add README.md CLAUDE.md
git commit -m "docs: document path/method access control and response header injection"
```

---

## Self-Review Notes

- **Spec coverage:** §2 schema → Task 1; §3 config types → Task 1; §4 engine internals (compiled rule, Decision, Lookup, pattern format) → Task 2; Engine signature → Task 3; §5 handler integration (both paths, reject short-circuit, response injection, CONNECT-timing limitation) → Tasks 6–7; §6 logging → Tasks 2, 6, 7 (pattern format carries through `MatchedRule`); §7 migration notes → Task 9 (README); §8 testing strategy → Tasks 1–8 collectively. No spec section is without a task.
- **Correctness catch during planning:** the CONNECT reject path must drain and close `req.Body` before writing the 403 (Task 7) — otherwise a rejected request with a body (e.g. a rejected `POST`) would desync the next keep-alive request read off the same tunnel. This is exercised by `TestHandleConnect_RejectRuleReturns403AndKeepsTunnelOpenForNextRequest` using `client.Post` with a body.
- **Type/signature consistency:** `rules.Decision`, `rules.ActionAllow`/`ActionReject`, and `Lookup(proto, hostname, path, method string) Decision` are introduced in Task 2 and used with identical names/signatures in Tasks 3, 4, 6, and 7. `proxyhandler.InjectHeaders(h http.Header, ruleHeaders http.Header)` is introduced in Task 5 and used identically in Tasks 6–7. `config.Matcher`/`InjectSpec`/`InjectRule`/`RawRule`/`RawRules` are introduced in Task 1 and used identically everywhere else.
- **No placeholders:** every step above contains complete, compilable code — no "TBD", no "add tests for the above" without the actual test code, no forward references to undefined names.
