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
