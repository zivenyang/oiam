package bridge

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/v1"
)

const testSub = "11111111-1111-4111-8111-111111111111"
const sessionRequest = `{"mode":"session","application_id":"yaji","iss":"https://issuer.example.test","sub":"` + testSub + `","platform_sid":"ref"}`
const confirmRequest = `{"transaction_id":"transaction","login_sid":"login"}`
const revokeRequest = `{"event_id":"id","type":"login.revoked","occurred_at":100,"iss":"https://issuer.example.test","sub":"` + testSub + `","subject_version":2,"login_sid":"login","reason":"switch"}`

type stub struct{ DelegationAPI }

func (stub) Confirm(_ context.Context, id, ref, key string) (v1.Completion, error) {
	if id != "transaction" || ref != "login" || key == "" {
		return v1.Completion{}, errors.New("private diagnostic")
	}
	return v1.Completion{CompletionCode: "complete", ExpiresAt: time.Now().Add(time.Minute).Unix()}, nil
}

func (stub) Access(_ context.Context, in v1.AccessRequest) (v1.AccessResponse, error) {
	return v1.AccessResponse{CheckedAt: time.Now().Unix()}, nil
}

func (stub) Receive(_ context.Context, in v1.Event) (v1.Receipt, error) {
	return v1.Receipt{EventID: in.EventID, Result: "applied"}, nil
}

func certificates(t *testing.T) (*Config, func(string) tls.Certificate) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "certs")
	if err := exec.Command("../../scripts/m2-certs.sh", dir).Run(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OIAM_INTERNAL_LISTEN_ADDR", "127.0.0.1:18443")
	t.Setenv("OIAM_INTERNAL_CA_FILE", filepath.Join(dir, "ca.pem"))
	t.Setenv("OIAM_INTERNAL_CERT_FILE", filepath.Join(dir, "oiam.pem"))
	t.Setenv("OIAM_INTERNAL_KEY_FILE", filepath.Join(dir, "oiam-key.pem"))
	t.Setenv("OIAM_AI_CLOUD_ORIGIN", "https://cloud.example.test")
	t.Setenv("OIAM_AI_CLOUD_INTERNAL_ORIGIN", "https://auth.example.test")
	t.Setenv("OIAM_YAJI_INTERNAL_ORIGIN", "https://rp.example.test")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg, func(s string) tls.Certificate {
		t.Helper()
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, s+".pem"), filepath.Join(dir, s+"-key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
}

func secureServer(t *testing.T, conf *tls.Config, handler http.Handler) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = conf
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL
}

func TestConfiguration(t *testing.T) {
	t.Setenv("OIAM_DELEGATION_ORIGIN", "")
	for _, name := range []string{"INTERNAL_LISTEN_ADDR", "INTERNAL_CA_FILE", "INTERNAL_CERT_FILE", "INTERNAL_KEY_FILE",
		"AI_CLOUD_ORIGIN", "AI_CLOUD_INTERNAL_ORIGIN", "YAJI_INTERNAL_ORIGIN"} {
		t.Setenv("OIAM_"+name, "")
	}
	if c, err := Load(); err != nil || c != nil {
		t.Fatal("unconfigured integration enabled")
	}
	t.Setenv("OIAM_INTERNAL_LISTEN_ADDR", "127.0.0.1:18443")
	if _, err := Load(); err == nil {
		t.Fatal("partial configuration accepted")
	}
	cfg, _ := certificates(t)
	for _, value := range []string{"http://example.test", cfg.CloudOrigin, "https://rp.example.test/path", "https://rp.example.test#fragment"} {
		t.Setenv("OIAM_YAJI_INTERNAL_ORIGIN", value)
		if _, err := Load(); err == nil {
			t.Fatal("invalid RP host accepted")
		}
	}
	t.Setenv("OIAM_YAJI_INTERNAL_ORIGIN", "https://rp.example.test")
	for _, origin := range []string{"http://rp.example.test", "https://rp.example.test/mcp", "https://rp.example.test", cfg.CloudOrigin} {
		t.Setenv("OIAM_DELEGATION_ORIGIN", origin)
		if _, err := Load(); err == nil {
			t.Fatal("invalid or shared delegation origin accepted")
		}
	}
	t.Setenv("OIAM_DELEGATION_ORIGIN", "")
	t.Setenv("OIAM_INTERNAL_CA_FILE", "private-path")
	if _, err := Load(); err == nil || strings.Contains(err.Error(), "private-path") {
		t.Fatal("bad internal CA accepted or path disclosed")
	}
}

func TestMutualTLS(t *testing.T) {
	cfg, cert := certificates(t)
	roots := cfg.TLS.ClientCAs
	server := secureServer(t, cfg.TLS, Handler(stub{}))
	auth, rp := cert("ai-cloud-auth"), cert("yaji")
	for _, tc := range []struct {
		cert       tls.Certificate
		path, body string
		status     int
	}{
		{auth, confirmPath, confirmRequest, 200},
		{rp, accessPath, sessionRequest, 200},
		{auth, eventPath, revokeRequest, 200},
		{auth, accessPath, sessionRequest, 403},
		{rp, confirmPath, confirmRequest, 403},
		{rp, eventPath, revokeRequest, 403},
		{rp, "/authorize", sessionRequest, 403},
		{cert("oiam"), confirmPath, confirmRequest, 0},
		{cert("oiam-public"), confirmPath, confirmRequest, 0},
		{tls.Certificate{}, confirmPath, confirmRequest, 0},
	} {
		client := newPeer(server, self, roots, tc.cert).client
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Request-ID", rand.Text())
		req.Header.Set("X-Service-Name", "ai-cloud-auth")
		req.Header.Set("Idempotency-Key", rand.Text())
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			if tc.status != 0 {
				t.Error(err)
			}
			continue
		}
		res.Body.Close()
		if res.StatusCode != tc.status || res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s status %d want %d", tc.path, res.StatusCode, tc.status)
		}
	}
	if _, err := newPeer(server, cloud, roots, rp).client.Get(server); err == nil {
		t.Fatal("authenticated wrong target service")
	}
}

func TestStrictRequests(t *testing.T) {
	_, cert := certificates(t)
	cloudCert, rpCert := cert("ai-cloud-auth").Leaf, cert("yaji").Leaf
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{confirmPath, confirmRequest + " {}", 400},
		{confirmPath, confirmRequest[:len(confirmRequest)-1] + `,"lo\u0067in_sid":"other"}`, 400},
		{confirmPath, confirmRequest[:len(confirmRequest)-1] + `,"LOGIN_SID":"other"}`, 400},
		{confirmPath, confirmRequest[:len(confirmRequest)-1] + `,"meta":{"k":1,"k":2}}`, 400},
		{confirmPath, confirmRequest[:len(confirmRequest)-1] + `,"meta":{"optional":true}}`, 200},
		{confirmPath, confirmRequest[:len(confirmRequest)-1] + `,"sub":"override"}`, 400},
		{confirmPath, strings.Replace(confirmRequest, "login\"", "login\xff\"", 1), 400},
		{confirmPath, strings.Replace(confirmRequest, "login\"", "other\"", 1), 503},
		{confirmPath + "?a=1", confirmRequest, 400},
		{accessPath, strings.Replace(sessionRequest, "session", "subject", 1), 400},
		{accessPath, strings.Replace(sessionRequest, "yaji", "other", 1), 403},
		{accessPath, strings.Replace(sessionRequest, "session", "unknown", 1), 400},
		{accessPath, sessionRequest[:len(sessionRequest)-1] + `,"policy_version":0}`, 400},
		{accessPath, sessionRequest[:len(sessionRequest)-1] + `,"policy_version":null}`, 400},
		{accessPath, sessionRequest[:len(sessionRequest)-1] + `,"subject_version":1.0}`, 400},
		{accessPath, sessionRequest[:len(sessionRequest)-1] + `,"constraints":{}}`, 400},
		{accessPath, strings.Repeat(" ", 16<<10) + sessionRequest, 400},
		{eventPath, revokeRequest[:len(revokeRequest)-1] + `,"status":""}`, 400},
		{eventPath, strings.Replace(revokeRequest, "switch", "suspended", 1), 400},
	} {
		req := httptest.NewRequest(http.MethodPost, "https://localhost"+tc.path, strings.NewReader(tc.body))
		leaf := cloudCert
		if tc.path == accessPath {
			leaf = rpCert
		}
		req.TLS.VerifiedChains = [][]*x509.Certificate{{leaf}}
		req.Header.Set("X-Request-ID", "trace")
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("Idempotency-Key", rand.Text())
		out := httptest.NewRecorder()
		Handler(stub{}).ServeHTTP(out, req)
		if out.Code != tc.status || strings.Contains(out.Body.String(), "private diagnostic") {
			t.Errorf("%s %s got %d want %d", tc.path, tc.body[:min(len(tc.body), 128)], out.Code, tc.status)
		}
	}
}
