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
