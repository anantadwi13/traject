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
