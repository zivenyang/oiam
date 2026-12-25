package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/zivenyang/oiam/internal/v1"
	"golang.org/x/oauth2"
)

// Optional browser acceptance. Only the generated loopback leaf keys are
// trusted for this temporary profile. No system trust changes or user cookies.
func TestM2Browser(t *testing.T) {
	chrome := os.Getenv("OIAM_TEST_CHROME")
	if chrome == "" {
		t.Skip("set OIAM_TEST_CHROME to a local Chromium executable")
	}
	if !filepath.IsAbs(chrome) {
		t.Fatal("OIAM_TEST_CHROME must be an absolute executable path")
	}
	cloud, rp := httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil)
	defer cloud.Close()
	defer rp.Close()
	address := func(s *httptest.Server, name string) string {
		_, port, err := net.SplitHostPort(s.Listener.Addr().String())
		mustM2(t, err)
		return "https://" + name + ".localhost:" + port
	}
	relay, site := address(cloud, "ai-cloud-auth"), address(rp, "yaji")
	f := newM2Stack(t, relay, site+"/api/auth/oidc/callback")
	login := v1.Session{Active: true, LoginSID: rand.Text(), Sub: pilot, AuthTime: time.Now().Unix() - 60, Method: "local", ExpiresAt: time.Now().Unix() + 600, SubjectVersion: 7}
	f.sessions.Store(login.LoginSID, login)
	a := browserFlow{state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier()}
	result := make(chan string, 1)
	rp.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/oidc/start":
			http.Redirect(w, r, f.auth.AuthCodeURL(a.state, oidc.Nonce(a.nonce), oauth2.S256ChallengeOption(a.verifier)), 302)
		case "/api/auth/oidc/callback":
			if r.URL.Query().Get("state") != a.state || r.Header.Get("Referer") != "" || r.Header.Get("Cookie") != "" {
				t.Error("callback state mismatch or cross-origin disclosure")
			}
			select {
			case result <- r.URL.Query().Get("code"):
			default:
				t.Error("unexpected second callback")
			}
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
	cloud.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		switch r.URL.Path {
		case "/auth/oiam":
			if r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" {
				t.Error("issuer sent cookies or referrer to relay")
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<!doctype html><script>
const transaction_id=new URLSearchParams(location.search).get("transaction_id");
fetch("/api/v1/auth/oiam/confirm",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({transaction_id})})
 .then(r=>r.json()).then(({completion_code})=>location.replace("`+f.issuer+`/login/resume#"+new URLSearchParams({transaction_id, completion_code})));
</script>`)
		case "/api/v1/auth/oiam/confirm":
			var body map[string]string
			if r.Method != "POST" || r.Header.Get("Origin") != relay || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["transaction_id"] == "" {
				t.Error("expected same-origin transaction")
				w.WriteHeader(400)
				return
			}
			body["login_sid"] = login.LoginSID
			data, _ := json.Marshal(body)
			req, _ := http.NewRequestWithContext(r.Context(), "POST", f.internal+confirmPath, bytes.NewReader(data))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Request-ID", rand.Text())
			req.Header.Set("Idempotency-Key", rand.Text())
			res, err := f.cloud.Do(req)
			if err != nil {
				t.Error("mTLS confirmation request failed")
				w.WriteHeader(503)
				return
			}
			defer res.Body.Close()
			if res.StatusCode != 200 {
				t.Errorf("mTLS confirmation returned HTTP %d", res.StatusCode)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(res.StatusCode)
			io.Copy(w, res.Body)
		default:
			w.WriteHeader(404)
		}
	})
	var keys []string
	for name, server := range map[string]*httptest.Server{"oiam": nil, "ai-cloud-auth": cloud, "yaji": rp} {
		prefix := filepath.Join(filepath.Dir(os.Getenv("OIAM_TLS_CERT_FILE")), name+"-public")
		pair, err := tls.LoadX509KeyPair(prefix+".pem", prefix+"-key.pem")
		mustM2(t, err)
		spki := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
		keys = append(keys, base64.StdEncoding.EncodeToString(spki[:]))
		if server != nil {
			server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
			server.StartTLS()
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	dir := t.TempDir()
	cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-gpu", "--use-mock-keychain", "--password-store=basic",
		"--no-first-run", "--no-default-browser-check", "--disable-background-networking",
		"--disable-sync", "--disable-extensions", "--disable-component-update", "--no-proxy-server", "--user-data-dir="+filepath.Join(dir, "profile"),
		"--host-resolver-rules=MAP ai-cloud-auth.localhost 127.0.0.1, MAP yaji.localhost 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
		"--ignore-certificate-errors-spki-list="+strings.Join(keys, ","), site+"/api/auth/oidc/start")
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "PATH=/usr/bin:/bin"}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Second
	mustM2(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	select {
	case <-ctx.Done():
		t.Fatal("browser did not finish the cross-site login")
	case <-done:
		t.Fatal("browser exited before RP callback")
	case code := <-result:
		if code == "" {
			t.Fatal("missing authorization code")
		}
		f.sensitive = append(f.sensitive, code, login.LoginSID, a.verifier)
		f.access(t, f.exchange(t, a, login, code), true)
	}
}
