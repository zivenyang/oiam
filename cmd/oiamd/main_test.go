package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/config"
)

func testTLSConfig(t *testing.T, host string, expires time.Time) config.Config {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Config{
		Issuer:      "https://issuer.example.test",
		TLSCertFile: filepath.Join(dir, "cert.pem"), TLSKeyFile: filepath.Join(dir, "key.pem"),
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
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: expires,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.TLSCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestServerTLSChecksIssuerAndExpiry(t *testing.T) {
	if _, err := serverTLS(config.Config{}); err == nil {
		t.Fatal("accepted missing key pair")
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
		cfg := testTLSConfig(t, tc.host, tc.expires)
		if _, err := serverTLS(cfg); (err == nil) != tc.valid {
			t.Fatal("unexpected TLS certificate validation result")
		}
	}
}

func TestListenerBeforeDatabaseAndReleaseOnFailure(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	addr := busy.Addr().String()
	cfg := testTLSConfig(t, "issuer.example.test", time.Now().Add(time.Hour))
	var master [32]byte
	rand.Read(master[:])
	path := filepath.Join(t.TempDir(), "master-key")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(master[:])), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OIAM_MASTER_KEY_FILE", path)
	t.Setenv("OIAM_TLS_CERT_FILE", cfg.TLSCertFile)
	t.Setenv("OIAM_TLS_KEY_FILE", cfg.TLSKeyFile)
	t.Setenv("OIAM_ISSUER", cfg.Issuer)
	t.Setenv("OIAM_LISTEN_ADDR", addr)
	t.Setenv("OIAM_DATABASE_URL", "postgres://localhost:invalid/oiam_test")

	if err := run(t.Context()); err == nil || err.Error() != "cannot listen on OIAM_LISTEN_ADDR" {
		t.Fatalf("expected listener conflict before database initialization, got %v", err)
	}
	if err := busy.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context()); err == nil || err.Error() != "invalid database configuration" {
		t.Fatalf("expected database initialization failure, got %v", err)
	}
	reopened, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal("startup failure left the listener open")
	}
	reopened.Close()
}
