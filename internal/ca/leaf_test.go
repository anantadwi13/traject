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
