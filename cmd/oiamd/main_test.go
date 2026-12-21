package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/config"
)

func TestServerTLSChecksIssuerAndExpiry(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{
		Issuer:      "https://issuer.example.test",
		TLSCertFile: filepath.Join(dir, "cert.pem"), TLSKeyFile: filepath.Join(dir, "key.pem"),
	}
	if _, err := serverTLS(cfg); err == nil {
		t.Fatal("accepted missing key pair")
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.TLSKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, tc := range []struct {
		host    string
		expires time.Time
		valid   bool
	}{
		{"issuer.example.test", now.Add(time.Hour), true},
		{"other.example.test", now.Add(time.Hour), false},
		{"issuer.example.test", now.Add(-time.Minute), false},
	} {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1), DNSNames: []string{tc.host},
			NotBefore: now.Add(-time.Hour), NotAfter: tc.expires,
		}
		cert, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.TLSCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := serverTLS(cfg); (err == nil) != tc.valid {
			t.Fatal("unexpected TLS certificate validation result")
		}
	}
}
