// Package certstore creates an ephemeral in-memory local CA without OpenSSL.
//
// Security invariants:
//   - Ephemeral ECDSA P-256 CA and leaf private keys live strictly in memory
//     and are never written to disk or installed in any OS trust store.
//   - Close clears cached leaf certificates and key references so subsequent
//     Leaf calls fail closed.
package certstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync"
	"time"
)

type CA struct {
	Certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	mu          sync.Mutex
	cache       map[string]*tls.Certificate
	closed      bool
}

func serial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return n, nil
}

// NewEphemeral creates a short-lived in-memory ECDSA P-256 CA for a single
// proxy run. Neither the private key nor the certificate is persisted to
// any user config directory or OS trust store.
func NewEphemeral() (*CA, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialNumber, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "Withhold Ephemeral Run CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &CA{Certificate: cert, key: key, cache: make(map[string]*tls.Certificate)}, certPEM, nil
}

// Close clears cached leaf certificates and drops references to the CA private
// key. Subsequent Leaf calls fail closed. Close is idempotent.
func (c *CA) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache != nil {
		clear(c.cache)
		c.cache = nil
	}
	c.key = nil
	c.Certificate = nil
	c.closed = true
}

func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.key == nil || c.Certificate == nil {
		return nil, errors.New("CA is closed")
	}
	if cert := c.cache[host]; cert != nil && time.Now().Add(time.Minute).Before(cert.Leaf.NotAfter) {
		return cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialNumber, err := serial()
	if err != nil {
		return nil, err
	}
	cert := &x509.Certificate{SerialNumber: serialNumber, Subject: pkix.Name{CommonName: host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if cert.NotAfter.After(c.Certificate.NotAfter) {
		cert.NotAfter = c.Certificate.NotAfter
	}
	if !time.Now().Before(cert.NotAfter) {
		return nil, errors.New("CA has expired")
	}
	if ip := net.ParseIP(host); ip != nil {
		cert.IPAddresses = []net.IP{ip}
	} else {
		cert.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, c.Certificate, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pair := &tls.Certificate{Certificate: [][]byte{der, c.Certificate.Raw}, PrivateKey: key, Leaf: parsed}
	if len(c.cache) >= 128 {
		clear(c.cache)
	}
	c.cache[host] = pair
	return pair, nil
}
