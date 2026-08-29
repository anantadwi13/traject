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
