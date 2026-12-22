// Package config validates oiam configuration before any database changes.
package config

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type Config struct {
	DatabaseURL, Issuer, ListenAddr       string
	TLSCertFile, TLSKeyFile               string
	WrapKey, CryptoKey, DelegationWrapKey [32]byte
	DelegationAdminCheck                  [32]byte
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	secretFormat = regexp.MustCompile(`^[a-zA-Z0-9._~-]{32,256}$`)
)

// ValidIssuer accepts a fixed HTTPS origin. The issuer is compared verbatim
// across restarts and never derived from a request or proxy header.
func ValidIssuer(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || value != "https://"+u.Host {
		return false
	}
	host := u.Hostname()
	if host == "" || host != strings.ToLower(host) || u.Port() == "443" || strings.HasPrefix(u.Port(), "0") ||
		strings.HasSuffix(u.Host, ":") || (u.Port() != "" && !validPort(u.Port())) {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String() == host && addr.Zone() == "" && addr.Is6() == strings.HasPrefix(u.Host, "[")
	}
	if strings.HasPrefix(u.Host, "[") || len(host) > 253 {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func validPort(port string) bool {
	p, err := strconv.ParseUint(port, 10, 16)
	return err == nil && p != 0
}

// Load requires the same issuer and master key for the daemon and CLI.
// Only the daemon needs a listener and a TLS key pair.
func Load(server bool) (Config, error) {
	var c Config
	c.DatabaseURL = os.Getenv("OIAM_DATABASE_URL")
	c.Issuer = os.Getenv("OIAM_ISSUER")
	if strings.TrimSpace(c.DatabaseURL) == "" {
		return Config{}, errors.New("OIAM_DATABASE_URL is required")
	}
	if !ValidIssuer(c.Issuer) {
		return Config{}, errors.New("OIAM_ISSUER must be a canonical HTTPS origin without a trailing slash or default port")
	}
	if server {
		c.ListenAddr = os.Getenv("OIAM_LISTEN_ADDR")
		if c.ListenAddr == "" {
			c.ListenAddr = "127.0.0.1:18090"
		}
		if _, port, err := net.SplitHostPort(c.ListenAddr); err != nil || !validPort(port) {
			return Config{}, errors.New("invalid OIAM_LISTEN_ADDR")
		}
		c.TLSCertFile = os.Getenv("OIAM_TLS_CERT_FILE")
		c.TLSKeyFile = os.Getenv("OIAM_TLS_KEY_FILE")
		if c.TLSCertFile == "" || c.TLSKeyFile == "" {
			return Config{}, errors.New("OIAM_TLS_CERT_FILE and OIAM_TLS_KEY_FILE are required")
		}
	}

	master := privateFile("OIAM_MASTER_KEY_FILE")
	defer clear(master)
	var raw [32]byte
	defer clear(raw[:])
	if len(master) != hex.EncodedLen(len(raw)) {
		return Config{}, errors.New("OIAM_MASTER_KEY_FILE must be a private file containing 64 random hex digits")
	}
	if _, err := hex.Decode(raw[:], master); err != nil || raw == [32]byte{} {
		return Config{}, errors.New("OIAM_MASTER_KEY_FILE must be a private file containing 64 random hex digits")
	}
	wrap, err := hkdf.Key(sha256.New, raw[:], []byte(c.Issuer), "oiam/v1/oidc/signing-key-wrap", 32)
	if err != nil {
		return Config{}, errors.New("key derivation failed")
	}
	cryptoKey, err := hkdf.Key(sha256.New, raw[:], []byte(c.Issuer), "oiam/v1/oidc/protocol", 32)
	if err != nil {
		return Config{}, errors.New("key derivation failed")
	}
	delegation, err := hkdf.Key(sha256.New, raw[:], []byte(c.Issuer), "oiam/v1/delegation/signing-key-wrap", 32)
	if err != nil {
		return Config{}, errors.New("key derivation failed")
	}
	// This verifier is never used for encryption or signing. It binds the
	// admin tool to the same master without needing either signing key.
	check, err := hkdf.Key(sha256.New, raw[:], []byte(c.Issuer), "oiam/v1/delegation/admin-check", 32)
	if err != nil {
		return Config{}, errors.New("key derivation failed")
	}
	c.DelegationAdminCheck = [32]byte(check)
	c.DelegationWrapKey = [32]byte(delegation)
	c.WrapKey, c.CryptoKey = [32]byte(wrap), [32]byte(cryptoKey)
	return c, nil
}

func ClientSecret() (string, error) {
	value := privateFile("OIAM_CLIENT_SECRET_FILE")
	defer clear(value)
	if !secretFormat.Match(value) {
		return "", errors.New("OIAM_CLIENT_SECRET_FILE must be a private file containing 32-256 random URL-unreserved characters")
	}
	return string(value), nil
}

// Accept a single line with an optional trailing newline. File or path
// diagnostics must not be logged.
func privateFile(env string) []byte {
	file, err := os.Open(os.Getenv(env))
	if err != nil {
		return nil
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 {
		return nil
	}
	value, err := io.ReadAll(io.LimitReader(file, 259))
	if err != nil {
		return nil
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(value, []byte("\n")), []byte("\r"))
}
