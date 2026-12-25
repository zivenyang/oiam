package config_test

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zivenyang/oiam/internal/config"
)

func TestValidIssuer(t *testing.T) {
	for _, issuer := range []string{"https://issuer.example.test", "https://127.0.0.1:18090", "https://[::1]", "https://localhost"} {
		if !config.ValidIssuer(issuer) {
			t.Errorf("rejected %q", issuer)
		}
	}
	for _, issuer := range []string{
		"", "http://localhost", "https://", "https://:443", "https://localhost:", "https://localhost:0",
		"https://example.test:65536", "https://user@localhost", "https://localhost/", "https://[::1]:443", "https://Example.test", "https://example.test:08090", "https://localhost/path",
		"https://localhost?", "https://localhost?k=v", "https://localhost#", "https://localhost#tag",
		"https://*.example.test", "https://host..test", "https://[host]", "https://[::1%25zone]",
	} {
		if config.ValidIssuer(issuer) {
			t.Errorf("accepted %q", issuer)
		}
	}
}

func testKey(t *testing.T) string {
	t.Helper()
	var key [32]byte
	rand.Read(key[:])
	name := filepath.Join(t.TempDir(), "test-key")
	if err := os.WriteFile(name, []byte(hex.EncodeToString(key[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OIAM_MASTER_KEY_FILE", name)
	t.Setenv("OIAM_DATABASE_URL", "postgres://localhost/oiam_test")
	t.Setenv("OIAM_ISSUER", "https://example.test")
	return name
}

func TestKeyDerivationAndServerOptions(t *testing.T) {
	testKey(t)
	c, err := config.Load(false)
	if err != nil {
		t.Fatal(err)
	}
	if c.DelegationAdminCheck == [32]byte{} || c.DelegationAdminCheck == c.WrapKey || c.DelegationAdminCheck == c.CryptoKey || c.DelegationAdminCheck == c.DelegationWrapKey {
		t.Fatal("admin verifier must be independent")
	}
	if c.DelegationWrapKey == [32]byte{} || c.DelegationWrapKey == c.WrapKey || c.DelegationWrapKey == c.CryptoKey || c.WrapKey == c.CryptoKey || c.WrapKey == [32]byte{} || c.CryptoKey == [32]byte{} {
		t.Fatal("missing or shared derived key")
	}
	t.Setenv("OIAM_LISTEN_ADDR", "")
	t.Setenv("OIAM_TLS_CERT_FILE", "")
	t.Setenv("OIAM_TLS_KEY_FILE", "")
	if _, err := config.Load(true); err == nil {
		t.Fatal("server accepted missing TLS files")
	}
	t.Setenv("OIAM_TLS_CERT_FILE", "server.pem")
	t.Setenv("OIAM_TLS_KEY_FILE", "server.key")
	restart, err := config.Load(true)
	if err != nil || restart.DelegationAdminCheck != c.DelegationAdminCheck || restart.DelegationWrapKey != c.DelegationWrapKey || restart.WrapKey != c.WrapKey || restart.CryptoKey != c.CryptoKey || restart.ListenAddr != "127.0.0.1:18090" {
		t.Fatal("server and CLI do not share stable keys or default address")
	}
	t.Setenv("OIAM_ISSUER", "https://another.example.test")
	other, err := config.Load(false)
	if err != nil || other.DelegationAdminCheck == c.DelegationAdminCheck || other.DelegationWrapKey == c.DelegationWrapKey || other.WrapKey == c.WrapKey || other.CryptoKey == c.CryptoKey {
		t.Fatal("keys not bound to issuer")
	}
	t.Setenv("OIAM_LISTEN_ADDR", "127.0.0.1:99999")
	if _, err := config.Load(true); err == nil {
		t.Fatal("accepted invalid listener")
	}
	t.Setenv("OIAM_DATABASE_URL", "")
	if _, err := config.Load(false); err == nil {
		t.Fatal("accepted missing database URL")
	}
}

func TestPrivateFiles(t *testing.T) {
	name := testKey(t)
	t.Setenv("OIAM_CLIENT_SECRET_FILE", name)
	if secret, err := config.ClientSecret(); err != nil || len(secret) != 64 {
		t.Fatal("cannot load random client secret")
	}
	if err := os.Chmod(name, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ClientSecret(); err == nil {
		t.Fatal("accepted group-readable client secret")
	}
	if _, err := config.Load(false); err == nil {
		t.Fatal("accepted group-readable master key")
	}
	if err := os.Chmod(name, 0600); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{rand.Text(), strings.Repeat("0", 64), strings.Repeat("g", 64), strings.Repeat("a", 1024)} {
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Load(false); err == nil || strings.Contains(err.Error(), value) {
			t.Fatal("accepted or echoed invalid master key")
		}
	}
	if _, err := config.ClientSecret(); err == nil {
		t.Fatal("accepted oversized client secret")
	}
}
