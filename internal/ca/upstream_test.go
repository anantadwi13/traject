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
