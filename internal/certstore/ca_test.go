package certstore

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestNewEphemeralSignsVerifiedLeavesWithoutDiskState(t *testing.T) {
	t.Parallel()
	ca, certPEM, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	if len(certPEM) == 0 || ca.Certificate == nil || ca.key == nil {
		t.Fatal("ephemeral CA incomplete")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("ephemeral CA PEM failed to parse")
	}
	for _, host := range []string{"api.example.com", "127.0.0.1", "::1"} {
		leaf, err := ca.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(leaf.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: time.Now()}); err != nil {
			t.Fatalf("verify %s: %v", host, err)
		}
	}
	ca.Close()
	ca.Close() // idempotent
	if ca.key != nil || ca.Certificate != nil || ca.cache != nil {
		t.Fatal("expected Close to clear CA key, certificate, and leaf cache")
	}
	if _, err := ca.Leaf("api.example.com"); err == nil {
		t.Fatal("expected Leaf after Close to fail")
	}
}
