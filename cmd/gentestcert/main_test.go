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
