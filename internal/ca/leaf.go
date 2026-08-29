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
