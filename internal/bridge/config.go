// Package bridge implements the isolated mTLS transport for internal v1 calls.
package bridge

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/v1"
)

const (
	self  = "spiffe://oiam.local/oiam"
	cloud = "spiffe://oiam.local/ai-cloud-auth"
	yaji  = "spiffe://oiam.local/yaji"
)

type Config struct {
	ListenAddr, CloudOrigin, DelegationOrigin string
	TLS                                       *tls.Config
	Client                                    *Client
}

var errIdentity = errors.New("invalid internal service certificate")

// Load enables the integration as one unit. Never substitute public PKI roots,
// the public HTTPS key pair or proxy-derived service identities.
func Load() (*Config, error) {
	addr := os.Getenv("OIAM_INTERNAL_LISTEN_ADDR")
	ca := os.Getenv("OIAM_INTERNAL_CA_FILE")
	cert := os.Getenv("OIAM_INTERNAL_CERT_FILE")
	key := os.Getenv("OIAM_INTERNAL_KEY_FILE")
	web := os.Getenv("OIAM_AI_CLOUD_ORIGIN")
	auth := os.Getenv("OIAM_AI_CLOUD_INTERNAL_ORIGIN")
	rp := os.Getenv("OIAM_YAJI_INTERNAL_ORIGIN")
	origin := os.Getenv("OIAM_DELEGATION_ORIGIN")
	if origin != "" && (!config.ValidIssuer(origin) || origin == auth || origin == web || origin == rp || origin == os.Getenv("OIAM_ISSUER")) {
		return nil, errors.New("invalid OIAM_DELEGATION_ORIGIN")
	}
	if origin == "" && addr == "" && ca == "" && cert == "" && key == "" && web == "" && auth == "" && rp == "" {
		return nil, nil
	}
	_, port, err := net.SplitHostPort(addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || ca == "" || cert == "" || key == "" ||
		!config.ValidIssuer(web) || !config.ValidIssuer(auth) || !config.ValidIssuer(rp) ||
		web == auth || web == rp || auth == rp {
		return nil, errors.New("incomplete or invalid internal identity configuration")
	}

	roots := x509.NewCertPool()
	pem, err := os.ReadFile(ca)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("cannot load internal CA")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil || identity(pair.Leaf) != self {
		return nil, errIdentity
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		issuer, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errIdentity
		}
		intermediates.AddCert(issuer)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := pair.Leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage},
		}); err != nil {
			return nil, errIdentity
		}
	}

	peers := []string{cloud, yaji}
	if origin != "" {
		peers = append(peers, v1.Gateway)
	}
	server := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
		ClientCAs:    roots, ClientAuth: tls.RequireAndVerifyClientCert,
		VerifyConnection:       verifyPeer(peers...),
		SessionTicketsDisabled: true,
	}
	return &Config{
		ListenAddr: addr, CloudOrigin: web, DelegationOrigin: origin, TLS: server,
		Client: &Client{
			auth: newPeer(auth, cloud, roots, pair),
			rp:   newPeer(rp, yaji, roots, pair),
		},
	}, nil
}

func identity(cert *x509.Certificate) string {
	if cert == nil || cert.IsCA || len(cert.URIs) != 1 ||
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return ""
	}
	return cert.URIs[0].String()
}

// VerifyConnection runs in addition to Go's normal chain and hostname checks.
// Recheck expiry on requests arriving over a persistent connection.
func caller(state *tls.ConnectionState) string {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return ""
	}
	now := time.Now()
	for _, cert := range state.VerifiedChains[0] {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return ""
		}
	}
	return identity(state.VerifiedChains[0][0])
}

func verifyPeer(allowed ...string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if !slices.Contains(allowed, caller(&state)) {
			return errIdentity
		}
		return nil
	}
}
