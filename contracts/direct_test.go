// Synthetic peers for the bilateral profile. This package has no production code.
package contracts_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type object = map[string]any

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal("fixture error", reflect.TypeOf(err))
	}
}

func vectors(t *testing.T) map[string]object {
	b, err := os.ReadFile("m3.5.json")
	must(t, err)
	var doc map[string]json.RawMessage
	must(t, jsonv2.Unmarshal(b, &doc))
	out := map[string]object{}
	for k, v := range doc {
		if v[0] == '{' {
			var entry object
			must(t, jsonv2.Unmarshal(v, &entry))
			out[k] = entry
		}
	}
	return out
}

func key(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	return k
}

func sign(t *testing.T, k *rsa.PrivateKey, kid string, claims object) string {
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, opts)
	must(t, err)
	b, err := json.Marshal(claims)
	must(t, err)
	jws, err := signer.Sign(b)
	must(t, err)
	raw, err := jws.CompactSerialize()
	must(t, err)
	return raw
}

func verifies(raw string, k *rsa.PublicKey, kid string, expected object) bool {
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || jws.Signatures[0].Protected.KeyID != kid || jws.Signatures[0].Protected.ExtraHeaders["typ"] != "JWT" {
		return false
	}
	data, err := jws.Verify(k)
	var claims object
	return err == nil && jsonv2.Unmarshal(data, &claims) == nil && reflect.DeepEqual(claims, expected)
}

func TestDirectSignatures(t *testing.T) {
	v := vectors(t)
	a, b := key(t), key(t)
	userID, clientID := v["cloud"]["user_kid"].(string), v["cloud"]["client_kid"].(string)
	form := url.Values{}
	for name, value := range v["form"] {
		form.Set(name, value.(string))
	}
	form.Set("assertion", sign(t, a, userID, v["user"]))
	form.Set("client_assertion", sign(t, b, clientID, v["client"]))
	body, err := url.ParseQuery(form.Encode())
	must(t, err)
	verify := func() bool {
		return len(body) == 7 && verifies(body.Get("assertion"), &a.PublicKey, userID, v["user"]) &&
			verifies(body.Get("client_assertion"), &b.PublicKey, clientID, v["client"])
	}
	if !verify() {
		t.Fatal("paired proof verification")
	}
	body.Set("client_assertion", sign(t, a, clientID, v["client"]))
	if verify() {
		t.Fatal("user signer accepted as client")
	}
	body.Set("client_assertion", sign(t, b, clientID, v["client"]))
	for _, wrong := range []string{sign(t, b, userID, v["user"]), sign(t, a, "retired", v["user"]), sign(t, a, userID, v["web"])} {
		body.Set("assertion", wrong)
		if verify() {
			t.Fatal("unregistered user signer or wrong claims")
		}
	}
}

// The CA and leaves exist only for this invocation. No platform trust store.
func pair(t *testing.T, names ...string) (*x509.CertPool, []tls.Certificate) {
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test pair"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, signer.Public(), signer)
	must(t, err)
	root, err := x509.ParseCertificate(der)
	must(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	var leaves []tls.Certificate
	for i, name := range names {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{name},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, root, k.Public(), signer)
		must(t, err)
		leaves = append(leaves, tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: k})
	}
	return pool, leaves
}

func TestDirectMutualTLS(t *testing.T) {
	v := vectors(t)
	dns := []string{v["cloud"]["source_dns"].(string), v["cloud"]["receiver_dns"].(string)}
	roots, certs := pair(t, dns...)
	for _, step := range []struct {
		route, request, reply string
		to                    int
	}{
		{"status", "exchange", "positive", 0},
		{"status", "use", "negative", 0},
		{"reconcile", "reconcile", "watermark", 0},
		{"events", "event", "receipt", 1},
	} {
		t.Run(step.request, func(t *testing.T) {
			target, err := url.Parse(v["yaji"][step.route].(string))
			must(t, err)
			to, from := step.to, 1-step.to
			if target.Hostname() != dns[to] || target.Scheme != "https" {
				t.Fatal("unregistered destination")
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req object
				b, err := io.ReadAll(io.LimitReader(r.Body, 16385))
				if r.Method != "POST" || r.URL.RequestURI() != target.Path || r.Host != target.Host ||
					r.Header.Get("X-Request-ID") == "" || r.Header.Get("Content-Type") != "application/json" ||
					err != nil || len(b) > 16384 || jsonv2.Unmarshal(b, &req) != nil || !reflect.DeepEqual(req, v[step.request]) {
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(v[step.reply])
			}))
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{certs[to]}, ClientCAs: roots,
				ClientAuth: tls.RequireAndVerifyClientCert, VerifyConnection: func(s tls.ConnectionState) error {
					if !reflect.DeepEqual(s.PeerCertificates[0].DNSNames, []string{dns[from]}) {
						return x509.CertificateInvalidError{Cert: s.PeerCertificates[0], Reason: x509.IncompatibleUsage}
					}
					return nil
				}}
			srv.StartTLS()
			defer srv.Close()
			for _, caller := range []int{to, from} {
				tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: dns[to], Certificates: []tls.Certificate{certs[caller]}}}
				client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
				defer client.CloseIdleConnections()
				b, err := json.Marshal(v[step.request])
				must(t, err)
				req, err := http.NewRequestWithContext(t.Context(), "POST", srv.URL+target.Path, bytes.NewReader(b))
				must(t, err)
				req.Host = target.Host
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Request-ID", rand.Text())
				resp, err := client.Do(req)
				if caller != from {
					if err == nil {
						resp.Body.Close()
						t.Fatal("wrong service accepted")
					}
					continue
				}
				must(t, err)
				var got object
				err = json.NewDecoder(resp.Body).Decode(&got)
				resp.Body.Close()
				must(t, err)
				if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" || !reflect.DeepEqual(got, v[step.reply]) {
					t.Fatal("unexpected response")
				}
			}
		})
	}
}
