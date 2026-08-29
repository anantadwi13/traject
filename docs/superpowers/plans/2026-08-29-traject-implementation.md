# traject Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `traject`, a Go forward proxy that injects/overwrites HTTP headers per destination domain, with HTTPS interception (MITM) via a locally-managed CA.

**Architecture:** Five independently-testable components — CA Manager, Rule Engine, Config Loader, Request Handler, and the `cmd/traject` entrypoint that wires them together — built from scratch on `net/http` + `crypto/tls` (no MITM library). Plain HTTP requests are header-injected and forwarded via `http.Transport`; HTTPS `CONNECT` requests are hijacked, TLS-terminated with a CA-signed leaf cert, and each decrypted request inside the tunnel goes through the same header-injection/forwarding logic.

**Tech Stack:** Go (standard library: `net/http`, `crypto/tls`, `crypto/x509`, `log/slog`, `context`); `gopkg.in/yaml.v3` for config parsing; `golang.org/x/sync/singleflight` for leaf-cert signing coalescing.

**Spec:** `docs/superpowers/specs/2026-08-29-traject-proxy-design.md`

## Global Constraints

- Module path: `github.com/anantadwi13/traject`.
- Env var prefix: `TRAJECT_`. Data directory: `TRAJECT_DATA_DIR`, default `~/.traject`.
- Data dir layout: `config.yaml` (static, read once), `rules.yaml` (hot-reloaded), `ca.crt`/`ca.key` (generated if absent, or user-supplied).
- Header conflict resolution: rule headers always overwrite client-supplied headers of the same name (`http.Header.Set`, never merge).
- Rule precedence: most-specific match wins (exact > deeper wildcard > broader wildcard); no merging across rules.
- CA root: RSA 2048, ~10 year validity, for maximum client trust-store compatibility. Leaf certs: ECDSA P-256, `NotBefore: now-1h`, `NotAfter: min(now+1y, ca.NotAfter)`, cached in memory only (process lifetime), signing coalesced per hostname.
- MITM leaf-cert TLS server config sets `NextProtos: []string{"http/1.1"}` — the CONNECT loop only implements HTTP/1.1 framing.
- Logging: structured JSON via `log/slog` to stdout only (no file output, no level toggle).
- All connection-handling goroutines must `recover()` from panics and close only that connection.
- Every outbound call and long-running loop (reload poller) must respect `context.Context` cancellation for graceful shutdown.
- Body streaming: request/response bodies are never buffered in full — wrap in counting `io.Reader`/`io.Writer` to get sizes.

---

## Task 1: Project Scaffolding

**Files:**
- Create: `go.mod`
- Create: `.gitignore`
- Create: `README.md`

**Interfaces:**
- Produces: a Go module `github.com/anantadwi13/traject` that later tasks add packages to.

- [ ] **Step 1: Initialize the Go module**

```bash
cd /home/lima.guest/workspace/exploration/client-proxy
go mod init github.com/anantadwi13/traject
```

- [ ] **Step 2: Create `.gitignore`**

```
/traject
/echoserver
/gentestcert
*.test
*.out
.DS_Store
```

- [ ] **Step 3: Create a minimal `README.md` stub**

```markdown
# traject

A Go forward proxy that injects/overwrites HTTP headers per destination
domain, with HTTPS interception via a locally-managed CA.

See `docs/superpowers/specs/2026-08-29-traject-proxy-design.md` for the
full design.
```

- [ ] **Step 4: Commit**

```bash
git add go.mod .gitignore README.md
git commit -m "chore: scaffold traject go module"
```

---

## Task 2: Config Loading (`config.yaml` and `rules.yaml`)

**Files:**
- Create: `internal/config/config.go`
- Create: `internal/config/config_test.go`
- Create: `internal/config/rules.go`
- Create: `internal/config/rules_test.go`

**Interfaces:**
- Consumes: nothing (first package with logic).
- Produces:
  - `config.Config{ListenAddr, CACertFile, CAKeyFile, UpstreamCADir, ReloadIntervalSeconds}`
  - `config.LoadConfig(path string) (*config.Config, error)`
  - `config.RawRule{Match string, Headers map[string]string}`
  - `config.RawRules{Rules []config.RawRule}`
  - `config.LoadRules(path string) (*config.RawRules, error)`
  - Used by Task 3 (`rules.Compile`), Task 4 (reload poller), Task 12 (`cmd/traject` wiring).

- [ ] **Step 1: Add the YAML dependency**

```bash
go get gopkg.in/yaml.v3
```

- [ ] **Step 2: Write the failing tests for `config.yaml` loading**

`internal/config/config_test.go`:
```go
package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig_MissingFileReturnsDefaults(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.ReloadIntervalSeconds != DefaultReloadIntervalSeconds {
		t.Errorf("ReloadIntervalSeconds = %d, want %d", cfg.ReloadIntervalSeconds, DefaultReloadIntervalSeconds)
	}
}

func TestLoadConfig_ParsesValuesAndAppliesDefaultsForOmitted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "listen_addr: \":9090\"\nupstream_ca_dir: \"/data/upstream-cas\"\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListenAddr != ":9090" {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, ":9090")
	}
	if cfg.UpstreamCADir != "/data/upstream-cas" {
		t.Errorf("UpstreamCADir = %q, want %q", cfg.UpstreamCADir, "/data/upstream-cas")
	}
	if cfg.ReloadIntervalSeconds != DefaultReloadIntervalSeconds {
		t.Errorf("ReloadIntervalSeconds = %d, want default %d", cfg.ReloadIntervalSeconds, DefaultReloadIntervalSeconds)
	}
}

func TestLoadConfig_InvalidYAMLReturnsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("listen_addr: [unterminated"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	if _, err := LoadConfig(path); err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}
```

- [ ] **Step 3: Run the tests to verify they fail**

```bash
go test ./internal/config/... -run TestLoadConfig -v
```
Expected: FAIL (`LoadConfig`, `DefaultListenAddr`, `DefaultReloadIntervalSeconds` undefined).

- [ ] **Step 4: Implement `config.go`**

`internal/config/config.go`:
```go
package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

const (
	DefaultListenAddr            = ":8080"
	DefaultReloadIntervalSeconds = 5
)

type Config struct {
	ListenAddr            string `yaml:"listen_addr"`
	CACertFile            string `yaml:"ca_cert_file"`
	CAKeyFile             string `yaml:"ca_key_file"`
	UpstreamCADir         string `yaml:"upstream_ca_dir"`
	ReloadIntervalSeconds int    `yaml:"reload_interval_seconds"`
}

// LoadConfig reads config.yaml from path. If the file does not exist, it
// returns a Config with built-in defaults and no error, so traject can
// run before the file has been created.
func LoadConfig(path string) (*Config, error) {
	cfg := &Config{
		ListenAddr:            DefaultListenAddr,
		ReloadIntervalSeconds: DefaultReloadIntervalSeconds,
	}

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.ReloadIntervalSeconds == 0 {
		cfg.ReloadIntervalSeconds = DefaultReloadIntervalSeconds
	}

	return cfg, nil
}
```

- [ ] **Step 5: Run the tests to verify they pass**

```bash
go test ./internal/config/... -run TestLoadConfig -v
```
Expected: PASS

- [ ] **Step 6: Write the failing tests for `rules.yaml` loading**

`internal/config/rules_test.go`:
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
```

- [ ] **Step 7: Run the tests to verify they fail**

```bash
go test ./internal/config/... -run TestLoadRules -v
```
Expected: FAIL (`LoadRules`, `RawRule`, `RawRules` undefined).

- [ ] **Step 8: Implement `rules.go`**

`internal/config/rules.go`:
```go
package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

type RawRule struct {
	Match   string            `yaml:"match"`
	Headers map[string]string `yaml:"headers"`
}

type RawRules struct {
	Rules []RawRule `yaml:"rules"`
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

- [ ] **Step 9: Run the tests to verify they pass**

```bash
go test ./internal/config/... -v
```
Expected: PASS (all `config` package tests)

- [ ] **Step 10: Commit**

```bash
git add go.mod go.sum internal/config
git commit -m "feat: load config.yaml and rules.yaml"
```

---

## Task 3: Rule Engine (compile, match, atomic swap)

**Files:**
- Create: `internal/rules/ruleset.go`
- Create: `internal/rules/ruleset_test.go`
- Create: `internal/rules/engine.go`
- Create: `internal/rules/engine_test.go`

**Interfaces:**
- Consumes: `config.RawRules`, `config.RawRule` (Task 2).
- Produces:
  - `rules.RuleSet` (opaque, compiled), `rules.Compile(raw *config.RawRules) (*rules.RuleSet, error)`
  - `(*rules.RuleSet) Lookup(hostname string) (http.Header, string, bool)` — headers, matched pattern (or `""`), found
  - `(*rules.RuleSet) Len() int`
  - `rules.Engine`, `rules.NewEngine(initial *rules.RuleSet) *rules.Engine`
  - `(*rules.Engine) Lookup(hostname string) (http.Header, string, bool)`
  - `(*rules.Engine) Swap(rs *rules.RuleSet)`
  - Used by Task 4 (reload poller), Task 10/11 (request handlers), Task 12 (wiring).

- [ ] **Step 1: Write the failing tests for `RuleSet`**

`internal/rules/ruleset_test.go`:
```go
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
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/rules/... -run TestCompile -v
go test ./internal/rules/... -run TestLookup -v
```
Expected: FAIL (package `rules` / `Compile` undefined).

- [ ] **Step 3: Implement `ruleset.go`**

`internal/rules/ruleset.go`:
```go
package rules

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/anantadwi13/traject/internal/config"
)

// RuleSet is an immutable, compiled set of domain-match rules. Create one
// with Compile; use Lookup to find headers for a hostname.
type RuleSet struct {
	exact    map[string]http.Header
	wildcard []wildcardRule // sorted by specificity, most specific first
}

type wildcardRule struct {
	pattern string // original pattern, e.g. "*.example.com", for logging
	suffix  string // ".example.com"
	headers http.Header
}

// Compile builds a RuleSet from raw rule definitions. It returns an error
// if any rule's match pattern is invalid.
func Compile(raw *config.RawRules) (*RuleSet, error) {
	rs := &RuleSet{exact: make(map[string]http.Header)}

	for _, r := range raw.Rules {
		headers := make(http.Header, len(r.Headers))
		for k, v := range r.Headers {
			headers.Set(k, v)
		}

		if strings.HasPrefix(r.Match, "*.") {
			suffix := r.Match[1:] // ".example.com"
			if suffix == "." {
				return nil, fmt.Errorf("invalid wildcard match %q: no domain after \"*.\"", r.Match)
			}
			rs.wildcard = append(rs.wildcard, wildcardRule{
				pattern: r.Match,
				suffix:  suffix,
				headers: headers,
			})
			continue
		}

		if strings.Contains(r.Match, "*") {
			return nil, fmt.Errorf("invalid match %q: wildcard must be a single leading \"*.\" segment", r.Match)
		}

		rs.exact[r.Match] = headers
	}

	sort.Slice(rs.wildcard, func(i, j int) bool {
		return len(rs.wildcard[i].suffix) > len(rs.wildcard[j].suffix)
	})

	return rs, nil
}

// Lookup returns the headers for the most specific rule matching hostname,
// the pattern string that matched, and whether any rule matched.
func (rs *RuleSet) Lookup(hostname string) (http.Header, string, bool) {
	if headers, ok := rs.exact[hostname]; ok {
		return headers, hostname, true
	}

	for _, w := range rs.wildcard {
		if strings.HasSuffix(hostname, w.suffix) {
			return w.headers, w.pattern, true
		}
	}

	return nil, "", false
}

// Len returns the total number of rules in the set, for logging.
func (rs *RuleSet) Len() int {
	return len(rs.exact) + len(rs.wildcard)
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./internal/rules/... -run 'TestCompile|TestLookup' -v
```
Expected: PASS

- [ ] **Step 5: Write the failing tests for `Engine`**

`internal/rules/engine_test.go`:
```go
package rules

import (
	"testing"

	"github.com/anantadwi13/traject/internal/config"
)

func TestEngine_LookupDelegatesToCurrentRuleSet(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: "api.internal.com", Headers: map[string]string{"X-Env": "v1"}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	e := NewEngine(rs)

	headers, _, ok := e.Lookup("api.internal.com")
	if !ok || headers.Get("X-Env") != "v1" {
		t.Fatalf("Lookup before swap = %v, %v", headers, ok)
	}
}

func TestEngine_SwapReplacesActiveRuleSet(t *testing.T) {
	rsV1, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: "api.internal.com", Headers: map[string]string{"X-Env": "v1"}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	rsV2, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{Match: "api.internal.com", Headers: map[string]string{"X-Env": "v2"}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	e := NewEngine(rsV1)

	e.Swap(rsV2)

	headers, _, ok := e.Lookup("api.internal.com")
	if !ok || headers.Get("X-Env") != "v2" {
		t.Fatalf("Lookup after swap = %v, %v, want v2", headers, ok)
	}
}
```

- [ ] **Step 6: Run the tests to verify they fail**

```bash
go test ./internal/rules/... -run TestEngine -v
```
Expected: FAIL (`Engine`, `NewEngine` undefined).

- [ ] **Step 7: Implement `engine.go`**

`internal/rules/engine.go`:
```go
package rules

import (
	"net/http"
	"sync/atomic"
)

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
func (e *Engine) Lookup(hostname string) (http.Header, string, bool) {
	return e.current.Load().Lookup(hostname)
}

// Swap atomically replaces the active RuleSet.
func (e *Engine) Swap(rs *RuleSet) {
	e.current.Store(rs)
}
```

- [ ] **Step 8: Run the tests to verify they pass**

```bash
go test ./internal/rules/... -v
```
Expected: PASS (all `rules` package tests)

- [ ] **Step 9: Commit**

```bash
git add internal/rules
git commit -m "feat: add rule engine with domain matching and atomic reload"
```

---

## Task 4: Rules Hot-Reload Poller

**Files:**
- Create: `internal/rules/reload.go`
- Create: `internal/rules/reload_test.go`

**Interfaces:**
- Consumes: `config.LoadRules` (Task 2), `rules.Compile`, `rules.Engine` (Task 3).
- Produces:
  - `rules.WatchAndReload(ctx context.Context, engine *rules.Engine, rulesPath string, interval time.Duration, logger *slog.Logger)` — blocks until `ctx` is canceled.
  - Used by Task 12 (`cmd/traject` wiring, run as a goroutine).

- [ ] **Step 1: Write the failing tests**

`internal/rules/reload_test.go`:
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
	writeRules(t, path, "rules:\n  - match: \"api.internal.com\"\n    headers:\n      X-Env: \"v1\"\n")

	engine := NewEngine(mustCompile(t, nil))
	lastMod := reloadOnce(engine, path, time.Time{}, discardLogger())

	headers, _, ok := engine.Lookup("api.internal.com")
	if !ok || headers.Get("X-Env") != "v1" {
		t.Fatalf("after first reload: headers=%v ok=%v", headers, ok)
	}

	time.Sleep(10 * time.Millisecond) // ensure the new mtime is strictly later
	writeRules(t, path, "rules:\n  - match: \"api.internal.com\"\n    headers:\n      X-Env: \"v2\"\n")

	reloadOnce(engine, path, lastMod, discardLogger())

	headers, _, ok = engine.Lookup("api.internal.com")
	if !ok || headers.Get("X-Env") != "v2" {
		t.Fatalf("after second reload: headers=%v ok=%v, want v2", headers, ok)
	}
}

func TestReloadOnce_InvalidYAMLKeepsPreviousRuleSet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	writeRules(t, path, "rules:\n  - match: \"api.internal.com\"\n    headers:\n      X-Env: \"v1\"\n")

	engine := NewEngine(mustCompile(t, nil))
	lastMod := reloadOnce(engine, path, time.Time{}, discardLogger())

	time.Sleep(10 * time.Millisecond)
	writeRules(t, path, "rules: [unterminated")

	reloadOnce(engine, path, lastMod, discardLogger())

	headers, _, ok := engine.Lookup("api.internal.com")
	if !ok || headers.Get("X-Env") != "v1" {
		t.Fatalf("after invalid reload: headers=%v ok=%v, want unchanged v1", headers, ok)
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

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/rules/... -run 'TestReloadOnce|TestWatchAndReload' -v
```
Expected: FAIL (`reloadOnce`, `WatchAndReload` undefined).

- [ ] **Step 3: Implement `reload.go`**

`internal/rules/reload.go`:
```go
package rules

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/anantadwi13/traject/internal/config"
)

// reloadOnce checks whether rulesPath's mtime has changed since lastMod.
// If so, it reloads and compiles the file and swaps it into engine. It
// returns the mtime to remember for the next call: the new file's mtime
// on success, or the unchanged lastMod on no-change or failure (so a
// persistently broken file is retried every tick, and the previous rule
// set keeps serving).
func reloadOnce(engine *Engine, rulesPath string, lastMod time.Time, logger *slog.Logger) time.Time {
	info, err := os.Stat(rulesPath)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Error("stat rules file failed", "path", rulesPath, "error", err)
		}
		return lastMod
	}
	if !info.ModTime().After(lastMod) {
		return lastMod
	}

	raw, err := config.LoadRules(rulesPath)
	if err != nil {
		logger.Error("reload rules failed, keeping previous rule set", "path", rulesPath, "error", err)
		return lastMod
	}

	rs, err := Compile(raw)
	if err != nil {
		logger.Error("compile rules failed, keeping previous rule set", "path", rulesPath, "error", err)
		return lastMod
	}

	engine.Swap(rs)
	logger.Info("rules reloaded", "path", rulesPath, "rule_count", rs.Len())
	return info.ModTime()
}

// WatchAndReload polls rulesPath every interval and hot-reloads engine
// when the file changes. It blocks until ctx is canceled.
func WatchAndReload(ctx context.Context, engine *Engine, rulesPath string, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var lastMod time.Time
	if info, err := os.Stat(rulesPath); err == nil {
		lastMod = info.ModTime()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			lastMod = reloadOnce(engine, rulesPath, lastMod, logger)
		}
	}
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./internal/rules/... -v -race
```
Expected: PASS (all `rules` package tests, race-clean)

- [ ] **Step 5: Commit**

```bash
git add internal/rules
git commit -m "feat: add rules.yaml hot-reload poller"
```

---

## Task 5: CA Manager — Generate, Load, Save

**Files:**
- Create: `internal/ca/ca.go`
- Create: `internal/ca/ca_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `ca.CA{Cert *x509.Certificate, Key *rsa.PrivateKey}`
  - `ca.Generate() (*ca.CA, error)`
  - `ca.Load(certPath, keyPath string) (*ca.CA, error)`
  - `(*ca.CA) Save(certPath, keyPath string) error`
  - `ca.LoadOrGenerate(certPath, keyPath string) (*ca.CA, bool, error)` — bool reports whether a new CA was generated.
  - Used by Task 6 (`SignLeaf`, `LeafManager`), Task 12 (wiring), Task 14 (`cmd/gentestcert`).

- [ ] **Step 1: Write the failing tests**

`internal/ca/ca_test.go`:
```go
package ca

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerate_ProducesValidSelfSignedCA(t *testing.T) {
	c, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !c.Cert.IsCA {
		t.Error("generated cert is not marked IsCA")
	}
	if c.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("generated cert missing KeyUsageCertSign")
	}
	if time.Until(c.Cert.NotAfter) < 9*365*24*time.Hour {
		t.Errorf("NotAfter = %v, want at least ~9 years out", c.Cert.NotAfter)
	}
}

func TestSaveAndLoad_RoundTrips(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	original, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := original.Save(certPath, keyPath); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(certPath, keyPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.Cert.Equal(original.Cert) {
		t.Error("loaded cert does not match original")
	}
	if loaded.Key.N.Cmp(original.Key.N) != 0 {
		t.Error("loaded key does not match original")
	}
}

func TestLoadOrGenerate_GeneratesWhenMissing(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	c, generated, err := LoadOrGenerate(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerate: %v", err)
	}
	if !generated {
		t.Error("generated = false, want true for missing files")
	}
	if c == nil {
		t.Fatal("ca is nil")
	}
	if _, err := Load(certPath, keyPath); err != nil {
		t.Errorf("expected files to be saved to disk, Load failed: %v", err)
	}
}

func TestLoadOrGenerate_LoadsExisting(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	original, _, err := LoadOrGenerate(certPath, keyPath)
	if err != nil {
		t.Fatalf("first LoadOrGenerate: %v", err)
	}

	loaded, generated, err := LoadOrGenerate(certPath, keyPath)
	if err != nil {
		t.Fatalf("second LoadOrGenerate: %v", err)
	}
	if generated {
		t.Error("generated = true, want false when files already exist")
	}
	if !loaded.Cert.Equal(original.Cert) {
		t.Error("second load did not return the same CA")
	}
}

func TestLoad_AcceptsPKCS8EncodedKey(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	original, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: original.Cert.Raw})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(original.Key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	loaded, err := Load(certPath, keyPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Key.N.Cmp(original.Key.N) != 0 {
		t.Error("loaded PKCS8 key does not match original")
	}
}
```

This covers both CA key formats a user might bring: `Save` always writes PKCS1 (so our own round-trip is unaffected), while `TestLoad_AcceptsPKCS8EncodedKey` proves `Load` also accepts a PKCS8-encoded key, since a user-supplied CA is not guaranteed to use PKCS1.

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/ca/... -v
```
Expected: FAIL (package `ca` undefined).

- [ ] **Step 3: Implement `ca.go`**

`internal/ca/ca.go`:
```go
package ca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// CA holds a certificate authority's certificate and private key, used to
// sign leaf certificates for MITM interception.
type CA struct {
	Cert *x509.Certificate
	Key  *rsa.PrivateKey
}

// Generate creates a new self-signed root CA: RSA 2048, ~10 year
// validity. RSA is used for maximum compatibility with client trust
// stores.
func Generate() (*CA, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate CA serial: %w", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "traject MITM CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse generated CA certificate: %w", err)
	}

	return &CA{Cert: cert, Key: key}, nil
}

// Load reads a CA certificate and private key from PEM files.
func Load(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("decode CA cert PEM from %s: no PEM block found", certPath)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("decode CA key PEM from %s: no PEM block found", keyPath)
	}
	key, err := parseRSAPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}

	return &CA{Cert: cert, Key: key}, nil
}

// parseRSAPrivateKey accepts both PKCS1 ("RSA PRIVATE KEY") and PKCS8
// ("PRIVATE KEY") encoded RSA private keys, since a user-supplied
// "bring your own CA" key may be in either format.
func parseRSAPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("not a valid PKCS1 or PKCS8 RSA private key: %w", err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not an RSA private key")
	}
	return rsaKey, nil
}

// Save writes the CA's certificate and private key as PEM files. The key
// file is written with mode 0600.
func (c *CA) Save(certPath, keyPath string) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return fmt.Errorf("create cert dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return fmt.Errorf("create key dir: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Cert.Raw})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write CA cert: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(c.Key)})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write CA key: %w", err)
	}

	return nil
}

// LoadOrGenerate loads an existing CA from certPath/keyPath if both files
// exist, or generates and saves a new one otherwise. The bool return
// reports whether a new CA was generated.
func LoadOrGenerate(certPath, keyPath string) (*CA, bool, error) {
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if certErr == nil && keyErr == nil {
		ca, err := Load(certPath, keyPath)
		return ca, false, err
	}

	c, err := Generate()
	if err != nil {
		return nil, false, err
	}
	if err := c.Save(certPath, keyPath); err != nil {
		return nil, false, err
	}
	return c, true, nil
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./internal/ca/... -v
```
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/ca
git commit -m "feat: add CA generate/load/save"
```

---

## Task 6: Leaf Certificate Signing and Caching

**Files:**
- Create: `internal/ca/leaf.go`
- Create: `internal/ca/leaf_test.go`

**Interfaces:**
- Consumes: `ca.CA` (Task 5).
- Produces:
  - `(*ca.CA) SignLeaf(hostname string) (*tls.Certificate, error)`
  - `ca.LeafManager`, `ca.NewLeafManager(signer leafSigner) *ca.LeafManager` (accepts anything implementing `SignLeaf`, so `*ca.CA` works directly)
  - `(*ca.LeafManager) GetCertificate(hostname string) (*tls.Certificate, error)`
  - Used by Task 11 (CONNECT/MITM handler), Task 12 (wiring), Task 14 (`cmd/gentestcert`).

- [ ] **Step 1: Add the singleflight dependency**

```bash
go get golang.org/x/sync/singleflight
```

- [ ] **Step 2: Write the failing tests**

`internal/ca/leaf_test.go`:
```go
package ca

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSignLeaf_HasCorrectDNSNameAndValidity(t *testing.T) {
	c, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	leaf, err := c.SignLeaf("api.example.com")
	if err != nil {
		t.Fatalf("SignLeaf: %v", err)
	}

	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "api.example.com" {
		t.Errorf("DNSNames = %v, want [api.example.com]", cert.DNSNames)
	}
	if cert.NotAfter.After(c.Cert.NotAfter) {
		t.Errorf("leaf NotAfter %v is after CA NotAfter %v", cert.NotAfter, c.Cert.NotAfter)
	}
}

func TestSignLeaf_VerifiesAgainstCA(t *testing.T) {
	c, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	leaf, err := c.SignLeaf("api.example.com")
	if err != nil {
		t.Fatalf("SignLeaf: %v", err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(c.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: roots}); err != nil {
		t.Errorf("leaf did not verify against CA: %v", err)
	}
}

func TestSignLeaf_SetsIPAddressesForIPLiteralHostname(t *testing.T) {
	c, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	leaf, err := c.SignLeaf("127.0.0.1")
	if err != nil {
		t.Fatalf("SignLeaf: %v", err)
	}

	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("IPAddresses = %v, want [127.0.0.1]", cert.IPAddresses)
	}
	if len(cert.DNSNames) != 0 {
		t.Errorf("DNSNames = %v, want empty for an IP-literal hostname", cert.DNSNames)
	}

	roots := x509.NewCertPool()
	roots.AddCert(c.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "127.0.0.1", Roots: roots}); err != nil {
		t.Errorf("leaf did not verify for IP literal: %v", err)
	}
}

func TestLeafManager_CachesSignedCertificate(t *testing.T) {
	c, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	m := NewLeafManager(c)

	first, err := m.GetCertificate("api.example.com")
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	second, err := m.GetCertificate("api.example.com")
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}

	if first != second {
		t.Error("expected the same cached *tls.Certificate on second call")
	}
}

type countingSigner struct {
	inner leafSigner
	count *int32
}

func (s *countingSigner) SignLeaf(hostname string) (*tls.Certificate, error) {
	atomic.AddInt32(s.count, 1)
	return s.inner.SignLeaf(hostname)
}

func TestLeafManager_ConcurrentRequestsForNewHostnameCoalesce(t *testing.T) {
	c, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	var signCount int32
	m := NewLeafManager(&countingSigner{inner: c, count: &signCount})

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.GetCertificate("api.example.com"); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("GetCertificate: %v", err)
	}

	if got := atomic.LoadInt32(&signCount); got != 1 {
		t.Errorf("SignLeaf called %d times, want 1", got)
	}
}
```

- [ ] **Step 3: Run the tests to verify they fail**

```bash
go test ./internal/ca/... -run 'TestSignLeaf|TestLeafManager' -v
```
Expected: FAIL (`SignLeaf`, `LeafManager`, `NewLeafManager`, `leafSigner` undefined).

- [ ] **Step 4: Implement `leaf.go`**

`internal/ca/leaf.go`:
```go
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// SignLeaf generates a new ECDSA P-256 leaf certificate for hostname,
// signed by c. The leaf's validity is bounded by the CA's own NotAfter.
func (c *CA) SignLeaf(hostname string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate leaf serial: %w", err)
	}

	notBefore := time.Now().Add(-1 * time.Hour)
	notAfter := notBefore.AddDate(1, 0, 1)
	if notAfter.After(c.Cert.NotAfter) {
		notAfter = c.Cert.NotAfter
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// Go's TLS verification checks IPAddresses (not DNSNames) when the
	// name being verified is an IP literal — relevant for tests and any
	// upstream reached by IP rather than hostname.
	if ip := net.ParseIP(hostname); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{hostname}
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, template, c.Cert, &key.PublicKey, c.Key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{leafDER, c.Cert.Raw},
		PrivateKey:  key,
	}, nil
}

// leafSigner is the dependency LeafManager needs; *CA satisfies it.
// Defined as an interface so tests can wrap a CA to count signing calls.
type leafSigner interface {
	SignLeaf(hostname string) (*tls.Certificate, error)
}

// LeafManager caches leaf certificates signed by a CA, keyed by hostname,
// for the process's lifetime. Concurrent requests for the same new
// hostname are coalesced so signing happens at most once.
type LeafManager struct {
	ca    leafSigner
	mu    sync.RWMutex
	cache map[string]*tls.Certificate
	group singleflight.Group
}

// NewLeafManager creates a LeafManager backed by signer (typically a
// *CA).
func NewLeafManager(signer leafSigner) *LeafManager {
	return &LeafManager{
		ca:    signer,
		cache: make(map[string]*tls.Certificate),
	}
}

// GetCertificate returns a cached leaf certificate for hostname, signing
// and caching a new one if none exists yet.
func (m *LeafManager) GetCertificate(hostname string) (*tls.Certificate, error) {
	m.mu.RLock()
	cert, ok := m.cache[hostname]
	m.mu.RUnlock()
	if ok {
		return cert, nil
	}

	result, err, _ := m.group.Do(hostname, func() (interface{}, error) {
		m.mu.RLock()
		cert, ok := m.cache[hostname]
		m.mu.RUnlock()
		if ok {
			return cert, nil
		}

		cert, err := m.ca.SignLeaf(hostname)
		if err != nil {
			return nil, err
		}

		m.mu.Lock()
		m.cache[hostname] = cert
		m.mu.Unlock()

		return cert, nil
	})
	if err != nil {
		return nil, err
	}
	return result.(*tls.Certificate), nil
}
```

- [ ] **Step 5: Run the tests to verify they pass**

```bash
go test ./internal/ca/... -v -race
```
Expected: PASS (all `ca` package tests, race-clean)

- [ ] **Step 6: Commit**

```bash
git add go.mod go.sum internal/ca
git commit -m "feat: add leaf certificate signing with cache and coalescing"
```

---

## Task 7: Upstream TLS Trust Pool

**Files:**
- Create: `internal/ca/upstream.go`
- Create: `internal/ca/upstream_test.go`

**Interfaces:**
- Consumes: `ca.CA` (Task 5, test-only).
- Produces:
  - `ca.LoadUpstreamPool(dir string) (*x509.CertPool, error)` — returns `nil, nil` when `dir == ""` (use Go's default system roots).
  - Used by Task 12 (wiring the outbound `http.Transport`).

- [ ] **Step 1: Write the failing tests**

`internal/ca/upstream_test.go`:
```go
package ca

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadUpstreamPool_EmptyDirReturnsNil(t *testing.T) {
	pool, err := LoadUpstreamPool("")
	if err != nil {
		t.Fatalf("LoadUpstreamPool: %v", err)
	}
	if pool != nil {
		t.Error("expected nil pool for empty dir setting")
	}
}

func TestLoadUpstreamPool_LoadsCertFilesFromDir(t *testing.T) {
	dir := t.TempDir()
	c, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := c.Save(filepath.Join(dir, "test-ca.crt"), filepath.Join(dir, "test-ca.key")); err != nil {
		t.Fatalf("Save: %v", err)
	}

	pool, err := LoadUpstreamPool(dir)
	if err != nil {
		t.Fatalf("LoadUpstreamPool: %v", err)
	}
	if pool == nil {
		t.Fatal("expected non-nil pool")
	}
	if _, err := c.Cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Errorf("CA cert does not verify against its own pool: %v", err)
	}
}

func TestLoadUpstreamPool_NoMatchingFilesReturnsError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("not a cert"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}

	if _, err := LoadUpstreamPool(dir); err == nil {
		t.Fatal("expected error for dir with no cert files, got nil")
	}
}

func TestLoadUpstreamPool_MissingDirReturnsError(t *testing.T) {
	if _, err := LoadUpstreamPool(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error for missing dir, got nil")
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/ca/... -run TestLoadUpstreamPool -v
```
Expected: FAIL (`LoadUpstreamPool` undefined).

- [ ] **Step 3: Implement `upstream.go`**

`internal/ca/upstream.go`:
```go
package ca

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadUpstreamPool builds a certificate pool for verifying upstream TLS
// connections: a clone of the system root pool plus every *.crt/*.pem
// file found directly inside dir. If dir is empty, it returns nil,
// meaning callers should fall back to Go's default (system roots only).
func LoadUpstreamPool(dir string) (*x509.CertPool, error) {
	if dir == "" {
		return nil, nil
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read upstream CA dir %s: %w", dir, err)
	}

	added := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".crt" && ext != ".pem" {
			continue
		}

		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read upstream CA file %s: %w", entry.Name(), err)
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("no valid certificates found in %s", entry.Name())
		}
		added++
	}

	if added == 0 {
		return nil, fmt.Errorf("upstream CA dir %s has no *.crt/*.pem files", dir)
	}

	return pool, nil
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./internal/ca/... -v -race
```
Expected: PASS (all `ca` package tests, race-clean)

- [ ] **Step 5: Commit**

```bash
git add internal/ca
git commit -m "feat: add upstream CA trust pool loader"
```

---

## Task 8: Proxy Utilities — Header Injection, Hop-by-Hop Stripping, Byte Counting, Logging

**Files:**
- Create: `internal/proxyhandler/headers.go`
- Create: `internal/proxyhandler/headers_test.go`
- Create: `internal/proxyhandler/counting.go`
- Create: `internal/proxyhandler/counting_test.go`
- Create: `internal/proxyhandler/logging.go`
- Create: `internal/proxyhandler/logging_test.go`

**Interfaces:**
- Consumes: nothing (pure helpers).
- Produces:
  - `proxyhandler.InjectHeaders(req *http.Request, ruleHeaders http.Header)`
  - `proxyhandler.StripHopByHopHeaders(h http.Header)`
  - `proxyhandler.CountingReader{io.Reader; N int64}`, `proxyhandler.CountingWriter{io.Writer; N int64}`
  - `proxyhandler.RequestLog{Method, Scheme, Host, MatchedRule string; Status int; LatencyMs int64; RemoteAddr string; RequestBytes, ResponseBytes int64}`
  - `proxyhandler.LogRequest(logger *slog.Logger, rl RequestLog)`
  - `proxyhandler.LogError(logger *slog.Logger, host, stage string, err error)`
  - Used by Task 10 (plain HTTP handler) and Task 11 (CONNECT/MITM handler).

- [ ] **Step 1: Write the failing tests for header helpers**

`internal/proxyhandler/headers_test.go`:
```go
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
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/proxyhandler/... -run 'TestInjectHeaders|TestStripHopByHopHeaders' -v
```
Expected: FAIL (package `proxyhandler` undefined).

- [ ] **Step 3: Implement `headers.go`**

`internal/proxyhandler/headers.go`:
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

// InjectHeaders overwrites req's headers with ruleHeaders. Existing
// client-supplied headers of the same name are replaced.
func InjectHeaders(req *http.Request, ruleHeaders http.Header) {
	for k, v := range ruleHeaders {
		if len(v) == 0 {
			continue
		}
		req.Header.Set(k, v[0])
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

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./internal/proxyhandler/... -run 'TestInjectHeaders|TestStripHopByHopHeaders' -v
```
Expected: PASS

- [ ] **Step 5: Write the failing tests for byte counting**

`internal/proxyhandler/counting_test.go`:
```go
package proxyhandler

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestCountingReader_CountsBytesRead(t *testing.T) {
	cr := &CountingReader{Reader: strings.NewReader("hello world")}

	data, err := io.ReadAll(cr)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(data) != "hello world" {
		t.Errorf("data = %q, want %q", data, "hello world")
	}
	if cr.N != int64(len("hello world")) {
		t.Errorf("N = %d, want %d", cr.N, len("hello world"))
	}
}

func TestCountingWriter_CountsBytesWritten(t *testing.T) {
	var buf bytes.Buffer
	cw := &CountingWriter{Writer: &buf}

	n, err := cw.Write([]byte("hello world"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len("hello world") {
		t.Errorf("Write returned %d, want %d", n, len("hello world"))
	}
	if cw.N != int64(len("hello world")) {
		t.Errorf("N = %d, want %d", cw.N, len("hello world"))
	}
}
```

- [ ] **Step 6: Run the tests to verify they fail**

```bash
go test ./internal/proxyhandler/... -run 'TestCountingReader|TestCountingWriter' -v
```
Expected: FAIL (`CountingReader`, `CountingWriter` undefined).

- [ ] **Step 7: Implement `counting.go`**

`internal/proxyhandler/counting.go`:
```go
package proxyhandler

import "io"

// CountingReader wraps an io.Reader and tracks how many bytes have been
// read through it, without buffering.
type CountingReader struct {
	io.Reader
	N int64
}

func (c *CountingReader) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.N += int64(n)
	return n, err
}

// CountingWriter wraps an io.Writer and tracks how many bytes have been
// written through it, without buffering.
type CountingWriter struct {
	io.Writer
	N int64
}

func (c *CountingWriter) Write(p []byte) (int, error) {
	n, err := c.Writer.Write(p)
	c.N += int64(n)
	return n, err
}
```

- [ ] **Step 8: Run the tests to verify they pass**

```bash
go test ./internal/proxyhandler/... -run 'TestCountingReader|TestCountingWriter' -v
```
Expected: PASS

- [ ] **Step 9: Write the failing tests for structured logging**

`internal/proxyhandler/logging_test.go`:
```go
package proxyhandler

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
)

func TestLogRequest_EmitsExpectedFields(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	LogRequest(logger, RequestLog{
		Method:        "GET",
		Scheme:        "https",
		Host:          "api.example.com",
		MatchedRule:   "*.example.com",
		Status:        200,
		LatencyMs:     42,
		RemoteAddr:    "10.0.0.1:5555",
		RequestBytes:  100,
		ResponseBytes: 200,
	})

	var entry map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}

	want := map[string]interface{}{
		"method":       "GET",
		"scheme":       "https",
		"host":         "api.example.com",
		"matched_rule": "*.example.com",
		"remote_addr":  "10.0.0.1:5555",
	}
	for k, v := range want {
		if entry[k] != v {
			t.Errorf("field %q = %v, want %v", k, entry[k], v)
		}
	}
	if entry["status"].(float64) != 200 {
		t.Errorf("status = %v, want 200", entry["status"])
	}
}

func TestLogRequest_NoMatchedRuleLogsDash(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	LogRequest(logger, RequestLog{Method: "GET", Scheme: "http", Host: "unknown.com"})

	var entry map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if entry["matched_rule"] != "-" {
		t.Errorf("matched_rule = %v, want \"-\"", entry["matched_rule"])
	}
}
```

- [ ] **Step 10: Run the tests to verify they fail**

```bash
go test ./internal/proxyhandler/... -run TestLogRequest -v
```
Expected: FAIL (`LogRequest`, `RequestLog` undefined).

- [ ] **Step 11: Implement `logging.go`**

`internal/proxyhandler/logging.go`:
```go
package proxyhandler

import "log/slog"

// RequestLog captures the fields logged for every proxied request.
type RequestLog struct {
	Method        string
	Scheme        string
	Host          string
	MatchedRule   string
	Status        int
	LatencyMs     int64
	RemoteAddr    string
	RequestBytes  int64
	ResponseBytes int64
}

// LogRequest emits a structured per-request log line.
func LogRequest(logger *slog.Logger, rl RequestLog) {
	matched := rl.MatchedRule
	if matched == "" {
		matched = "-"
	}
	logger.Info("request",
		"method", rl.Method,
		"scheme", rl.Scheme,
		"host", rl.Host,
		"matched_rule", matched,
		"status", rl.Status,
		"latency_ms", rl.LatencyMs,
		"remote_addr", rl.RemoteAddr,
		"request_bytes", rl.RequestBytes,
		"response_bytes", rl.ResponseBytes,
	)
}

// LogError emits a structured per-connection error log line.
func LogError(logger *slog.Logger, host, stage string, err error) {
	logger.Error("connection error", "host", host, "stage", stage, "error", err)
}
```

- [ ] **Step 12: Run the tests to verify they pass**

```bash
go test ./internal/proxyhandler/... -v
```
Expected: PASS (all `proxyhandler` package tests so far)

- [ ] **Step 13: Commit**

```bash
git add internal/proxyhandler
git commit -m "feat: add proxy header, byte-counting, and logging utilities"
```

---

## Task 9: Tunnel Registry (for graceful shutdown of hijacked connections)

**Files:**
- Create: `internal/proxyhandler/tunnels.go`
- Create: `internal/proxyhandler/tunnels_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `proxyhandler.TunnelRegistry`, `proxyhandler.NewTunnelRegistry() *TunnelRegistry`
  - `(*TunnelRegistry) Add(c net.Conn)`, `(*TunnelRegistry) Remove(c net.Conn)`, `(*TunnelRegistry) CloseAll()`
  - Used by Task 11 (CONNECT/MITM handler) and Task 12 (graceful shutdown in `cmd/traject`).

- [ ] **Step 1: Write the failing tests**

`internal/proxyhandler/tunnels_test.go`:
```go
package proxyhandler

import (
	"net"
	"sync"
	"testing"
)

type fakeConn struct {
	net.Conn
	mu     sync.Mutex
	closed bool
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeConn) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func TestTunnelRegistry_CloseAllClosesRegisteredConns(t *testing.T) {
	r := NewTunnelRegistry()
	c1 := &fakeConn{}
	c2 := &fakeConn{}
	r.Add(c1)
	r.Add(c2)

	r.CloseAll()

	if !c1.isClosed() || !c2.isClosed() {
		t.Error("expected both connections to be closed")
	}
}

func TestTunnelRegistry_RemoveExcludesFromCloseAll(t *testing.T) {
	r := NewTunnelRegistry()
	c1 := &fakeConn{}
	r.Add(c1)
	r.Remove(c1)

	r.CloseAll()

	if c1.isClosed() {
		t.Error("expected removed connection not to be closed")
	}
}

func TestTunnelRegistry_ConcurrentAddRemoveIsSafe(t *testing.T) {
	r := NewTunnelRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &fakeConn{}
			r.Add(c)
			r.Remove(c)
		}()
	}
	wg.Wait()
}
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/proxyhandler/... -run TestTunnelRegistry -v
```
Expected: FAIL (`TunnelRegistry`, `NewTunnelRegistry` undefined).

- [ ] **Step 3: Implement `tunnels.go`**

`internal/proxyhandler/tunnels.go`:
```go
package proxyhandler

import (
	"net"
	"sync"
)

// TunnelRegistry tracks active hijacked CONNECT tunnel connections so
// they can be closed during graceful shutdown, since they fall outside
// http.Server.Shutdown's normal bookkeeping.
type TunnelRegistry struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

// NewTunnelRegistry creates an empty TunnelRegistry.
func NewTunnelRegistry() *TunnelRegistry {
	return &TunnelRegistry{conns: make(map[net.Conn]struct{})}
}

// Add registers a tunnel connection.
func (r *TunnelRegistry) Add(c net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns[c] = struct{}{}
}

// Remove unregisters a tunnel connection.
func (r *TunnelRegistry) Remove(c net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, c)
}

// CloseAll closes every currently registered tunnel connection.
func (r *TunnelRegistry) CloseAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		c.Close()
	}
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./internal/proxyhandler/... -v -race
```
Expected: PASS (all `proxyhandler` package tests, race-clean)

- [ ] **Step 5: Commit**

```bash
git add internal/proxyhandler
git commit -m "feat: add tunnel registry for graceful shutdown"
```

---

## Task 10: Plain HTTP Request Handler

**Files:**
- Create: `internal/proxyhandler/handler.go`
- Create: `internal/proxyhandler/http.go`
- Create: `internal/proxyhandler/handler_http_test.go`

**Interfaces:**
- Consumes: `rules.Engine` (Task 3), `ca.LeafManager` (Task 6), `TunnelRegistry` (Task 9), `InjectHeaders`/`StripHopByHopHeaders`/`CountingReader`/`CountingWriter`/`LogRequest`/`LogError` (Task 8).
- Produces:
  - `proxyhandler.Handler{Rules *rules.Engine, Transport *http.Transport, Leafs *ca.LeafManager, Tunnels *TunnelRegistry, Logger *slog.Logger}`
  - `(*Handler) ServeHTTP(w http.ResponseWriter, r *http.Request)` — dispatches `CONNECT` vs. plain HTTP.
  - `hostOnly(hostport string) string` (unexported, strips an optional `:port` suffix)
  - Used by Task 11 (adds `handleConnect` to the same `Handler`), Task 12 (`cmd/traject` wiring).

- [ ] **Step 1: Write the failing tests**

`internal/proxyhandler/handler_http_test.go`:
```go
package proxyhandler

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestHandlePlainHTTP_InjectsAndOverwritesHeaders(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	upstreamHost := hostOnly(upstream.Listener.Addr().String())
	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: upstreamHost, Headers: map[string]string{"X-Api-Key": "rule-value"}},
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
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/proxyhandler/... -run TestHandlePlainHTTP -v
```
Expected: FAIL (`Handler` undefined).

- [ ] **Step 3: Implement `handler.go`**

`internal/proxyhandler/handler.go`:
```go
package proxyhandler

import (
	"log/slog"
	"net/http"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/rules"
)

// Handler is the proxy's HTTP entrypoint: it dispatches plain HTTP
// requests and HTTPS CONNECT requests to the appropriate handling path.
type Handler struct {
	Rules     *rules.Engine
	Transport *http.Transport
	Leafs     *ca.LeafManager
	Tunnels   *TunnelRegistry
	Logger    *slog.Logger
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			h.Logger.Error("panic handling request", "host", r.Host, "panic", rec)
		}
	}()

	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handlePlainHTTP(w, r)
}
```

- [ ] **Step 4: Implement `http.go`**

`internal/proxyhandler/http.go`:
```go
package proxyhandler

import (
	"io"
	"net"
	"net/http"
	"time"
)

func (h *Handler) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	hostname := hostOnly(r.Host)

	headers, pattern, matched := h.Rules.Lookup(hostname)
	if matched {
		InjectHeaders(r, headers)
	}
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
		MatchedRule:   pattern,
		Status:        resp.StatusCode,
		LatencyMs:     time.Since(start).Milliseconds(),
		RemoteAddr:    r.RemoteAddr,
		RequestBytes:  reqCounter.N,
		ResponseBytes: respCounter.N,
	})
}

// hostOnly strips an optional ":port" suffix from a host[:port] string.
func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}
```

- [ ] **Step 5: Run the tests to verify they pass**

```bash
go test ./internal/proxyhandler/... -run TestHandlePlainHTTP -v
```
Expected: PASS

- [ ] **Step 6: Run the full package test suite**

```bash
go test ./internal/proxyhandler/... -v -race
```
Expected: PASS (all `proxyhandler` package tests, race-clean)

- [ ] **Step 7: Commit**

```bash
git add internal/proxyhandler
git commit -m "feat: add plain HTTP proxy request handler"
```

---

## Task 11: HTTPS CONNECT / MITM Handler

**Files:**
- Create: `internal/proxyhandler/connect.go`
- Create: `internal/proxyhandler/connect_test.go`

**Interfaces:**
- Consumes: `Handler` (Task 10), `ca.LeafManager.GetCertificate` (Task 6), `TunnelRegistry.Add`/`Remove` (Task 9), `InjectHeaders`/`StripHopByHopHeaders`/`CountingReader`/`LogRequest`/`LogError`/`hostOnly` (Tasks 8, 10).
- Produces: `(*Handler) handleConnect(w http.ResponseWriter, r *http.Request)` (unexported), wired into `ServeHTTP` (already dispatches to it from Task 10); `ensurePort(hostport, defaultPort string) string` (unexported helper — preserves the CONNECT target's port for the upstream dial, since rule matching and the leaf cert both use the bare hostname but the actual TLS connection to the real destination must use its real port, not always 443). Used by Task 12 (`cmd/traject` wiring) only indirectly, via `Handler.ServeHTTP`.

- [ ] **Step 1: Write the failing tests**

`internal/proxyhandler/connect_test.go`:
```go
package proxyhandler

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/config"
)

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
		{Match: upstreamHost, Headers: map[string]string{"X-Api-Key": "rule-value"}},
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

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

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

	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	var entry map[string]interface{}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}

	if got := entry["request_bytes"].(float64); got != float64(len(requestBody)) {
		t.Errorf("request_bytes = %v, want %d", got, len(requestBody))
	}
	if got := entry["response_bytes"].(float64); got != float64(len(responseBody)) {
		t.Errorf("response_bytes = %v, want %d", got, len(responseBody))
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./internal/proxyhandler/... -run TestHandleConnect -v
```
Expected: FAIL (`handleConnect` not called — `CONNECT` requests currently fall through to `handlePlainHTTP` and error out, or `Leafs`/`Tunnels` usage doesn't exist yet).

- [ ] **Step 3: Implement `connect.go`**

`internal/proxyhandler/connect.go`:
```go
package proxyhandler

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"
)

func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context() // tied to http.Server.BaseContext; canceled on shutdown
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
		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				LogError(h.Logger, hostname, "read_tunnel_request", err)
			}
			return
		}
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

	headers, pattern, matched := h.Rules.Lookup(hostname)
	if matched {
		InjectHeaders(req, headers)
	}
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
		MatchedRule:   pattern,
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

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./internal/proxyhandler/... -run TestHandleConnect -v
```
Expected: PASS

- [ ] **Step 5: Run the full package test suite with the race detector**

```bash
go test ./internal/proxyhandler/... -v -race
```
Expected: PASS (all `proxyhandler` package tests, race-clean)

- [ ] **Step 6: Commit**

```bash
git add internal/proxyhandler
git commit -m "feat: add HTTPS CONNECT/MITM request handler"
```

---

## Task 12: `cmd/traject` — Wiring, Env Parsing, Graceful Shutdown

**Files:**
- Create: `cmd/traject/main.go`
- Create: `cmd/traject/run.go`
- Create: `cmd/traject/run_test.go`

**Interfaces:**
- Consumes: `config.LoadConfig`/`LoadRules` (Task 2), `rules.Compile`/`NewEngine`/`WatchAndReload` (Tasks 3, 4), `ca.LoadOrGenerate`/`LoadUpstreamPool`/`NewLeafManager` (Tasks 5–7), `proxyhandler.Handler`/`NewTunnelRegistry` (Tasks 9–11).
- Produces: `Run(ctx context.Context, dataDir string, logger *slog.Logger, listenAddrOverride string, ready chan<- string) error` — `listenAddrOverride` (empty string = use `config.yaml`'s `listen_addr`) and `ready` (nil in production) exist purely so tests can bind an ephemeral port and learn its address; `main()` calls `Run(ctx, dataDir, logger, "", nil)`.

- [ ] **Step 1: Write the failing tests**

`cmd/traject/run_test.go`:
```go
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
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./cmd/traject/... -v
```
Expected: FAIL (`Run` undefined).

- [ ] **Step 3: Implement `run.go`**

`cmd/traject/run.go`:
```go
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/config"
	"github.com/anantadwi13/traject/internal/proxyhandler"
	"github.com/anantadwi13/traject/internal/rules"
)

// Run wires up and runs the proxy until ctx is canceled, then performs a
// graceful shutdown. listenAddrOverride, if non-empty, overrides
// config.yaml's listen_addr (used by tests to bind an ephemeral port).
// If ready is non-nil, the actual bound address is sent to it once the
// listener is up (used by tests; nil in production).
func Run(ctx context.Context, dataDir string, logger *slog.Logger, listenAddrOverride string, ready chan<- string) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	cfg, err := config.LoadConfig(filepath.Join(dataDir, "config.yaml"))
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	listenAddr := cfg.ListenAddr
	if listenAddrOverride != "" {
		listenAddr = listenAddrOverride
	}

	certPath := cfg.CACertFile
	if certPath == "" {
		certPath = filepath.Join(dataDir, "ca.crt")
	}
	keyPath := cfg.CAKeyFile
	if keyPath == "" {
		keyPath = filepath.Join(dataDir, "ca.key")
	}

	rootCA, generated, err := ca.LoadOrGenerate(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load or generate CA: %w", err)
	}
	if generated {
		logger.Info("generated new CA", "cert_path", certPath)
	} else {
		logger.Info("loaded existing CA", "cert_path", certPath)
	}

	upstreamPool, err := ca.LoadUpstreamPool(cfg.UpstreamCADir)
	if err != nil {
		return fmt.Errorf("load upstream CA pool: %w", err)
	}

	rulesPath := filepath.Join(dataDir, "rules.yaml")
	rawRules, err := config.LoadRules(rulesPath)
	if err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	ruleSet, err := rules.Compile(rawRules)
	if err != nil {
		return fmt.Errorf("compile rules: %w", err)
	}
	engine := rules.NewEngine(ruleSet)

	logger.Info("startup", "listen_addr", listenAddr, "data_dir", dataDir, "rule_count", ruleSet.Len())

	handler := &proxyhandler.Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(rootCA),
		Tunnels:   proxyhandler.NewTunnelRegistry(),
		Logger:    logger,
	}

	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	if ready != nil {
		ready <- listener.Addr().String()
	}

	server := &http.Server{
		Handler:     handler,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	go rules.WatchAndReload(ctx, engine, rulesPath, time.Duration(cfg.ReloadIntervalSeconds)*time.Second, logger)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown of HTTP server failed", "error", err)
	}
	handler.Tunnels.CloseAll()

	return nil
}
```

- [ ] **Step 4: Implement `main.go`**

`cmd/traject/main.go`:
```go
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	dataDir := os.Getenv("TRAJECT_DATA_DIR")
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			logger.Error("resolve home directory", "error", err)
			os.Exit(1)
		}
		dataDir = filepath.Join(home, ".traject")
	}

	if err := Run(ctx, dataDir, logger, "", nil); err != nil {
		logger.Error("traject exited with error", "error", err)
		os.Exit(1)
	}
}
```

- [ ] **Step 5: Run the tests to verify they pass**

```bash
go test ./cmd/traject/... -v -race
```
Expected: PASS

- [ ] **Step 6: Build the binary and smoke-test it manually**

```bash
go build -o /tmp/traject ./cmd/traject
TRAJECT_DATA_DIR=/tmp/traject-data /tmp/traject &
sleep 1
ls /tmp/traject-data   # expect: ca.crt, ca.key
curl -sS -x http://127.0.0.1:8080 http://example.com/ -o /dev/null -w '%{http_code}\n'
kill %1
```
Expected: `ca.crt`/`ca.key` created, `curl` prints an HTTP status code (proxy forwarded the request), process exits cleanly on `kill` (SIGTERM triggers graceful shutdown).

- [ ] **Step 7: Commit**

```bash
git add go.mod go.sum cmd/traject
git commit -m "feat: wire up cmd/traject entrypoint with graceful shutdown"
```

---

## Task 13: `cmd/echoserver` — Test-Support Echo Server

**Files:**
- Create: `cmd/echoserver/main.go`
- Create: `cmd/echoserver/main_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces: an `echoserver` binary (HTTP + optional HTTPS) that responds to any request with JSON `{method, path, headers, body_length}`. `echoResponse` struct and `echoHandler` function, used only by this task's test and by the e2e Docker image (Task 15).

- [ ] **Step 1: Write the failing test**

`cmd/echoserver/main_test.go`:
```go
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
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
go test ./cmd/echoserver/... -v
```
Expected: FAIL (package `main` in `cmd/echoserver` doesn't exist yet).

- [ ] **Step 3: Implement `main.go`**

`cmd/echoserver/main.go`:
```go
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
)

type echoResponse struct {
	Method     string              `json:"method"`
	Path       string              `json:"path"`
	Headers    map[string][]string `json:"headers"`
	BodyLength int                 `json:"body_length"`
}

func echoHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	resp := echoResponse{
		Method:     r.Method,
		Path:       r.URL.Path,
		Headers:    map[string][]string(r.Header),
		BodyLength: len(body),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func main() {
	httpAddr := flag.String("http-addr", ":8080", "HTTP listen address")
	httpsAddr := flag.String("https-addr", ":8443", "HTTPS listen address")
	tlsCert := flag.String("tls-cert", "", "path to TLS certificate for the HTTPS listener")
	tlsKey := flag.String("tls-key", "", "path to TLS key for the HTTPS listener")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", echoHandler)

	errCh := make(chan error, 2)
	go func() {
		log.Printf("echoserver: HTTP listening on %s", *httpAddr)
		errCh <- http.ListenAndServe(*httpAddr, mux)
	}()

	if *tlsCert != "" && *tlsKey != "" {
		go func() {
			log.Printf("echoserver: HTTPS listening on %s", *httpsAddr)
			errCh <- http.ListenAndServeTLS(*httpsAddr, *tlsCert, *tlsKey, mux)
		}()
	}

	log.Fatal(<-errCh)
}
```

- [ ] **Step 4: Run the test to verify it passes**

```bash
go test ./cmd/echoserver/... -v
```
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add cmd/echoserver
git commit -m "feat: add echoserver test-support HTTP/HTTPS echo server"
```

---

## Task 14: `cmd/gentestcert` — Test CA and Leaf Generator (for e2e)

**Files:**
- Create: `cmd/gentestcert/main.go`
- Create: `cmd/gentestcert/main_test.go`

**Interfaces:**
- Consumes: `ca.LoadOrGenerate`, `(*ca.CA) SignLeaf` (Tasks 5, 6).
- Produces: a `gentestcert` binary/`run(outDir, hostname string) error` function that writes `ca.crt`, `ca.key`, `leaf.crt`, `leaf.key` into `outDir` — the leaf signed by the CA for `hostname`. Used only by the e2e Docker Compose setup (Task 15).

- [ ] **Step 1: Write the failing tests**

`cmd/gentestcert/main_test.go`:
```go
package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestRun_GeneratesCAAndLeafSignedByIt(t *testing.T) {
	outDir := t.TempDir()

	if err := run(outDir, "echoserver"); err != nil {
		t.Fatalf("run: %v", err)
	}

	caData, err := os.ReadFile(filepath.Join(outDir, "ca.crt"))
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}
	caBlock, _ := pem.Decode(caData)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	leafData, err := os.ReadFile(filepath.Join(outDir, "leaf.crt"))
	if err != nil {
		t.Fatalf("read leaf.crt: %v", err)
	}
	leafBlock, _ := pem.Decode(leafData)
	leafCert, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	if len(leafCert.DNSNames) != 1 || leafCert.DNSNames[0] != "echoserver" {
		t.Errorf("leaf DNSNames = %v, want [echoserver]", leafCert.DNSNames)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leafCert.Verify(x509.VerifyOptions{DNSName: "echoserver", Roots: roots}); err != nil {
		t.Errorf("leaf did not verify against generated CA: %v", err)
	}

	if _, err := os.Stat(filepath.Join(outDir, "leaf.key")); err != nil {
		t.Errorf("expected leaf.key to be written: %v", err)
	}
}

func TestRun_ReusesExistingCAOnSecondCall(t *testing.T) {
	outDir := t.TempDir()

	if err := run(outDir, "echoserver"); err != nil {
		t.Fatalf("first run: %v", err)
	}
	firstCA, err := os.ReadFile(filepath.Join(outDir, "ca.crt"))
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}

	if err := run(outDir, "other-host"); err != nil {
		t.Fatalf("second run: %v", err)
	}
	secondCA, err := os.ReadFile(filepath.Join(outDir, "ca.crt"))
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}

	if string(firstCA) != string(secondCA) {
		t.Error("expected the same CA to be reused across calls with the same out-dir")
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
go test ./cmd/gentestcert/... -v
```
Expected: FAIL (package `main` in `cmd/gentestcert` doesn't exist yet).

- [ ] **Step 3: Implement `main.go`**

`cmd/gentestcert/main.go`:
```go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"log"
	"os"
	"path/filepath"

	"github.com/anantadwi13/traject/internal/ca"
)

func main() {
	outDir := flag.String("out-dir", "", "directory to write ca.crt, ca.key, leaf.crt, leaf.key into")
	hostname := flag.String("hostname", "", "hostname to sign a leaf certificate for")
	flag.Parse()

	if *outDir == "" || *hostname == "" {
		log.Fatal("both -out-dir and -hostname are required")
	}

	if err := run(*outDir, *hostname); err != nil {
		log.Fatal(err)
	}
}

func run(outDir, hostname string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	testCA, _, err := ca.LoadOrGenerate(filepath.Join(outDir, "ca.crt"), filepath.Join(outDir, "ca.key"))
	if err != nil {
		return err
	}

	leaf, err := testCA.SignLeaf(hostname)
	if err != nil {
		return err
	}

	return writeLeaf(outDir, leaf)
}

func writeLeaf(outDir string, leaf *tls.Certificate) error {
	leafCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	if err := os.WriteFile(filepath.Join(outDir, "leaf.crt"), leafCertPEM, 0o644); err != nil {
		return err
	}

	keyBytes, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		return err
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	return os.WriteFile(filepath.Join(outDir, "leaf.key"), leafKeyPEM, 0o600)
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
go test ./cmd/gentestcert/... -v
```
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add cmd/gentestcert
git commit -m "feat: add gentestcert tool for e2e test CA/leaf generation"
```

---

## Task 15: Docker Compose End-to-End Test

**Files:**
- Create: `Dockerfile`
- Create: `docker-compose.e2e.yml`
- Create: `e2e/testdata/config.yaml`
- Create: `e2e/testdata/rules.yaml`
- Create: `e2e/e2e_test.go`

**Interfaces:**
- Consumes: `cmd/traject`, `cmd/echoserver`, `cmd/gentestcert` binaries (Tasks 12–14).
- Produces: a `docker compose -f docker-compose.e2e.yml` stack that proves the full MITM path works end-to-end, run only via `go test -tags=e2e` inside the `e2e-runner` service (never part of `go test ./...`, due to the `e2e` build tag).

- [ ] **Step 1: Write the multi-stage `Dockerfile`**

`Dockerfile`:
```dockerfile
FROM golang:1.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/traject ./cmd/traject
RUN CGO_ENABLED=0 go build -o /out/echoserver ./cmd/echoserver
RUN CGO_ENABLED=0 go build -o /out/gentestcert ./cmd/gentestcert

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/traject /usr/local/bin/traject
COPY --from=build /out/echoserver /usr/local/bin/echoserver
COPY --from=build /out/gentestcert /usr/local/bin/gentestcert
ENTRYPOINT ["/usr/local/bin/traject"]
```

- [ ] **Step 2: Write `e2e/testdata/config.yaml` and `e2e/testdata/rules.yaml`**

`e2e/testdata/config.yaml`:
```yaml
listen_addr: ":8080"
upstream_ca_dir: "/upstream-cas"
reload_interval_seconds: 5
```

`e2e/testdata/rules.yaml`:
```yaml
rules:
  - match: "echoserver"
    headers:
      X-Traject-Test: "injected"
```

- [ ] **Step 3: Write `docker-compose.e2e.yml`**

`docker-compose.e2e.yml`:
```yaml
services:
  certgen:
    build: .
    entrypoint: ["/usr/local/bin/gentestcert"]
    command: ["-out-dir=/certs", "-hostname=echoserver"]
    volumes:
      - certs:/certs

  echoserver:
    build: .
    entrypoint: ["/usr/local/bin/echoserver"]
    command: ["-http-addr=:8080", "-https-addr=:8443", "-tls-cert=/certs/leaf.crt", "-tls-key=/certs/leaf.key"]
    depends_on:
      certgen:
        condition: service_completed_successfully
    volumes:
      - certs:/certs:ro

  traject:
    build: .
    entrypoint: ["/usr/local/bin/traject"]
    environment:
      - TRAJECT_DATA_DIR=/data
    depends_on:
      certgen:
        condition: service_completed_successfully
      echoserver:
        condition: service_started
    volumes:
      - traject-data:/data
      - certs:/upstream-cas:ro
      - ./e2e/testdata/config.yaml:/data/config.yaml:ro
      - ./e2e/testdata/rules.yaml:/data/rules.yaml:ro

  e2e-runner:
    build:
      context: .
      target: build
    working_dir: /src
    command: ["go", "test", "-tags=e2e", "./e2e/...", "-v"]
    depends_on:
      traject:
        condition: service_started
      echoserver:
        condition: service_started
    volumes:
      - traject-data:/data:ro
    environment:
      - TRAJECT_PROXY_ADDR=traject:8080
      - ECHOSERVER_HOST=echoserver
      - TRAJECT_CA_PATH=/data/ca.crt

volumes:
  certs:
  traject-data:
```

- [ ] **Step 4: Write the e2e test**

`e2e/e2e_test.go`:
```go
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
```

- [ ] **Step 5: Run the e2e stack**

```bash
docker compose -f docker-compose.e2e.yml up --build --abort-on-container-exit --exit-code-from e2e-runner
```
Expected: `certgen` exits 0, `echoserver`/`traject` start and stay running, `e2e-runner` prints `PASS` for both `TestE2E_HTTPRequestGetsHeaderInjected` and `TestE2E_HTTPSRequestGetsHeaderInjectedThroughMITM`, and the overall `docker compose` command exits 0.

- [ ] **Step 6: Tear down**

```bash
docker compose -f docker-compose.e2e.yml down -v
```

- [ ] **Step 7: Commit**

```bash
git add Dockerfile docker-compose.e2e.yml e2e
git commit -m "test: add Docker Compose end-to-end test for the MITM proxy path"
```

---

## Task 16: README — Setup, Configuration, and CA Installation

**Files:**
- Modify: `README.md`

**Interfaces:**
- Consumes: nothing (documentation only).
- Produces: a complete `README.md` covering build/run, `config.yaml`/`rules.yaml` reference, and per-OS CA trust installation steps.

- [ ] **Step 1: Rewrite `README.md`**

`README.md`:
```markdown
# traject

A Go forward proxy that injects or overwrites HTTP headers on outbound
requests, based on rules keyed by destination domain. HTTPS traffic is
intercepted (MITM) using a locally-managed CA, so header injection also
works for encrypted requests.

See `docs/superpowers/specs/2026-08-29-traject-proxy-design.md` for the
full design.

## Build and run

```bash
go build -o traject ./cmd/traject
TRAJECT_DATA_DIR=~/.traject ./traject
```

`TRAJECT_DATA_DIR` defaults to `~/.traject` if unset. On first run,
traject creates that directory and generates a CA (`ca.crt`, `ca.key`)
inside it if one doesn't already exist.

## Configuration

`{data_dir}/config.yaml` (read once at startup):
```yaml
listen_addr: ":8080"
ca_cert_file: ""              # optional override; default: {data_dir}/ca.crt
ca_key_file: ""                # optional override; default: {data_dir}/ca.key
upstream_ca_dir: ""            # optional; extra trusted CAs for verifying upstream TLS
reload_interval_seconds: 5     # how often rules.yaml is polled for changes
```

`{data_dir}/rules.yaml` (hot-reloaded, polled every `reload_interval_seconds`):
```yaml
rules:
  - match: "*.example.com"      # single-level wildcard subdomain match
    headers:
      X-Api-Key: "abc123"
  - match: "api.internal.com"   # exact hostname match
    headers:
      Authorization: "Bearer xyz"
      X-Env: "staging"
```

Rule headers always overwrite any client-supplied header of the same
name. When multiple rules could match a host, the most specific one wins
(exact match, then the longest matching wildcard).

## Installing the CA on client VMs

Clients must trust traject's CA to accept its MITM-generated certificates.
Copy `{data_dir}/ca.crt` from the host running traject to each client VM,
then install it into that VM's trust store:

**Debian/Ubuntu:**
```bash
sudo cp ca.crt /usr/local/share/ca-certificates/traject.crt
sudo update-ca-certificates
```

**RHEL/CentOS/Fedora:**
```bash
sudo cp ca.crt /etc/pki/ca-trust/source/anchors/traject.crt
sudo update-ca-trust
```

**macOS:**
```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ca.crt
```

**Windows (PowerShell, run as Administrator):**
```powershell
Import-Certificate -FilePath ca.crt -CertStoreLocation Cert:\LocalMachine\Root
```

Then point the client at the proxy via the standard proxy environment
variables:
```bash
export HTTP_PROXY=http://<proxy-host>:8080
export HTTPS_PROXY=http://<proxy-host>:8080
```

## Testing

```bash
go test ./... -race
```

## End-to-end test (Docker Compose)

```bash
docker compose -f docker-compose.e2e.yml up --build --abort-on-container-exit --exit-code-from e2e-runner
docker compose -f docker-compose.e2e.yml down -v
```
```

- [ ] **Step 2: Commit**

```bash
git add README.md
git commit -m "docs: write full README with setup and CA install instructions"
```

---
