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

func TestLoadConfig_NonPositiveReloadIntervalFallsBackToDefault(t *testing.T) {
	for _, value := range []string{"-1", "0"} {
		t.Run(value, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			content := "listen_addr: \":9090\"\nreload_interval_seconds: " + value + "\n"
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.ReloadIntervalSeconds != DefaultReloadIntervalSeconds {
				t.Errorf("ReloadIntervalSeconds = %d, want default %d", cfg.ReloadIntervalSeconds, DefaultReloadIntervalSeconds)
			}
		})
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
