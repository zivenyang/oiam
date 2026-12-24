package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/internal/platform"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
	"golang.org/x/oauth2"
)

const (
	pilot        = "00000000-0000-4000-8000-000000000001"
	testRelay    = "https://cloud.example.test"
	testCallback = "https://rp.example.test/api/auth/oidc/callback"
	confirmPath  = "/internal/v1/login-transactions/confirm"
	accessPath   = "/internal/v1/access-status"
	eventsPath   = "/internal/v1/identity-events"
)

// Test-only peers. The real daemon starts both listeners, migrates the
// isolated schema, loads its keys and runs its background workers.
type m2Stack struct {
	store                        platform.Store
	issuer, internal             string
	public, browser, cloud, yaji *http.Client
	ctx                          context.Context
	provider                     *oidc.Provider
	auth                         oauth2.Config
	sessions                     sync.Map // login_sid -> v1.Session
	unavailable                  atomic.Bool
	delivered                    chan v1.Event
	sensitive                    []string
	gateway                      *http.Client
	capability                   atomic.Bool
	writes                       atomic.Pointer[writePeers]
	beforeReply                  atomic.Pointer[func()]
	stop                         func()
}

func mustM2(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		// Never include an HTTP request URL, database URL or OAuth body.
		t.Fatalf("unexpected failure (%T)", err)
	}
}

func (f *m2Stack) status(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	if f.unavailable.Load() {
		w.WriteHeader(503)
		json.NewEncoder(w).Encode(map[string]string{"error": "temporarily_unavailable", "request_id": r.Header.Get("X-Request-ID")})
		return
	}
	if p := f.writes.Load(); p != nil && p.auth(w, r) {
		return
	}
	var q map[string]string
	if json.NewDecoder(r.Body).Decode(&q) != nil || len(q) != 1 {
		w.WriteHeader(400)
		return
	}
	switch r.URL.Path {
	case "/internal/v1/session-status":
		value, _ := f.sessions.Load(q["login_sid"])
		s, _ := value.(v1.Session)
		if s.ExpiresAt <= now {
			s = v1.Session{}
		}
		s.CheckedAt = now
		if fn := f.beforeReply.Swap(nil); fn != nil {
			(*fn)()
		}
		json.NewEncoder(w).Encode(s)
	case "/internal/v1/subject-status":
		s := v1.Subject{CheckedAt: now}
		if q["sub"] == pilot {
			s.Active, s.Sub, s.Status, s.SubjectVersion = true, pilot, "active", 7
		}
		json.NewEncoder(w).Encode(s)
	default:
		w.WriteHeader(404)
	}
}

func (f *m2Stack) receive(w http.ResponseWriter, r *http.Request) {
	if p := f.writes.Load(); p != nil && p.rp(w, r) {
		return
	}
	if r.URL.Path == v2.CapabilityPath && f.capability.Load() {
		var in v2.Capability
		if json.NewDecoder(r.Body).Decode(&in) != nil || in != (v2.Capability{Iss: f.issuer, ClientID: v1.DelegationClient, Resource: rpOrigin + "/mcp", Profile: v2.Profile}) {
			w.WriteHeader(403)
			return
		}
		json.NewEncoder(w).Encode(in)
		return
	}
	var event v1.Event
	if r.URL.Path != eventsPath || json.NewDecoder(r.Body).Decode(&event) != nil || !event.Valid(false) {
		w.WriteHeader(400)
		return
	}
	select {
	case f.delivered <- event:
		json.NewEncoder(w).Encode(v1.Receipt{EventID: event.EventID, Result: "applied"})
	default:
		w.WriteHeader(503)
	}
}

func newM2Stack(t *testing.T, relayOrigin, rpCallback string) *m2Stack {
	t.Helper()
	return newStack(t, relayOrigin, rpCallback, "")
}

func newStack(t *testing.T, relayOrigin, rpCallback, origin string) *m2Stack {
	t.Helper()
	t.Setenv("OIAM_DELEGATION_ORIGIN", origin)
	pool := dbtest.Empty(t)
	f := &m2Stack{store: platform.Store{Pool: pool}, delivered: make(chan v1.Event, 16)}
	dsn, err := url.Parse(os.Getenv("OIAM_TEST_DATABASE_URL"))
	mustM2(t, err)
	q := dsn.Query()
	q.Set("search_path", pool.Config().ConnConfig.RuntimeParams["search_path"])
	if origin != "" {
		q.Set("application_name", "oiam_m3_fixture")
	}
	dsn.RawQuery = q.Encode()
	t.Setenv("OIAM_DATABASE_URL", dsn.String())

	dir := filepath.Join(t.TempDir(), "certs")
	mustM2(t, exec.Command("../../scripts/m2-certs.sh", dir).Run())
	file := func(name string) string { return filepath.Join(dir, name) }
	read := func(name string) []byte {
		data, err := os.ReadFile(file(name))
		mustM2(t, err)
		return data
	}
	roots := func(name string) *x509.CertPool {
		ca := x509.NewCertPool()
		if !ca.AppendCertsFromPEM(read(name)) {
			t.Fatal("missing test CA")
		}
		return ca
	}
	ca := roots("ca.pem")
	peer := func(name string, handler http.HandlerFunc) (*http.Client, string) {
		cert, err := tls.LoadX509KeyPair(file(name+".pem"), file(name+"-key.pem"))
		mustM2(t, err)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uris := r.TLS.VerifiedChains[0][0].URIs
			if len(uris) != 1 || uris[0].String() != "spiffe://oiam.local/oiam" || r.Method != "POST" || r.Header.Get("X-Request-ID") == "" ||
				r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Error("invalid service authentication or request metadata")
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			handler(w, r)
		}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert}
		server.StartTLS()
		t.Cleanup(server.Close)
		return m2Client(t, &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: ca}), server.URL
	}
	var cloudURL, yajiURL string
	f.cloud, cloudURL = peer("ai-cloud-auth", f.status)
	f.yaji, yajiURL = peer("yaji", f.receive)
	if origin != "" {
		cert, err := tls.LoadX509KeyPair(file("ai-cloud-yaji.pem"), file("ai-cloud-yaji-key.pem"))
		mustM2(t, err)
		f.gateway = m2Client(t, &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: ca})
	}
	f.public = m2Client(t, &tls.Config{RootCAs: roots("public-ca.pem")})
	jar, err := cookiejar.New(nil)
	mustM2(t, err)
	f.browser = &http.Client{Transport: f.public.Transport, Jar: jar, CheckRedirect: f.public.CheckRedirect, Timeout: f.public.Timeout}

	addr := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		mustM2(t, err)
		t.Cleanup(func() { l.Close() })
		return l
	}
	public, internal := addr(), addr()
	f.issuer = "https://" + public.Addr().String()
	f.capability.Store(origin != "")
	f.internal = "https://" + internal.Addr().String()
	for key, val := range map[string]string{
		"ISSUER": f.issuer, "LISTEN_ADDR": public.Addr().String(),
		"MASTER_KEY_FILE": file("master-key"), "TLS_CERT_FILE": file("oiam-public.pem"), "TLS_KEY_FILE": file("oiam-public-key.pem"),
		"INTERNAL_LISTEN_ADDR": internal.Addr().String(), "INTERNAL_CA_FILE": file("ca.pem"),
		"INTERNAL_CERT_FILE": file("oiam.pem"), "INTERNAL_KEY_FILE": file("oiam-key.pem"),
		"AI_CLOUD_ORIGIN": relayOrigin, "AI_CLOUD_INTERNAL_ORIGIN": cloudURL, "YAJI_INTERNAL_ORIGIN": yajiURL,
	} {
		t.Setenv("OIAM_"+key, val)
	}

	var logs bytes.Buffer
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() {
		slog.SetDefault(logger)
		if !t.Failed() {
			f.checkPrivacy(t, logs.String())
		}
	})
	mustM2(t, public.Close())
	mustM2(t, internal.Close())
	f.start(t)
	f.ctx = oidc.ClientContext(t.Context(), f.public)
	f.provider, err = oidc.NewProvider(f.ctx, f.issuer)
	mustM2(t, err)
	secret := strings.TrimSpace(string(read("client-secret")))
	f.sensitive = []string{secret, strings.TrimSpace(string(read("master-key"))), rpCallback}
	mustM2(t, f.store.Register(f.ctx, "yaji", "yaji-web", rpCallback, secret))
	mustM2(t, f.store.Grant(f.ctx, "yaji", pilot))
	f.auth = oauth2.Config{ClientID: "yaji-web", ClientSecret: secret, RedirectURL: rpCallback, Endpoint: f.provider.Endpoint(), Scopes: []string{"openid"}}
	f.auth.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	return f
}

func (f *m2Stack) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx); close(done) }()
	f.stop = func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon failed (%T)", err)
		}
	}
	t.Cleanup(f.stop)
	deadline := time.After(15 * time.Second)
ready:
	for {
		select {
		case <-deadline:
			t.Fatal("daemon readiness timed out")
		case err := <-done:
			t.Fatalf("early daemon exit (%T)", err)
		case <-time.After(20 * time.Millisecond):
			if resp, err := f.public.Get(f.issuer + "/readyz"); err == nil {
				resp.Body.Close()
				if resp.StatusCode == 204 {
					break ready
				}
			}
		}
	}
}

func (f *m2Stack) checkPrivacy(t *testing.T, logs string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var audit string
	mustM2(t, f.store.Pool.QueryRow(ctx, "SELECT json_agg(e)::text FROM audit_events e").Scan(&audit))
	if f.gateway == nil && !strings.Contains(audit, "token.issued") {
		t.Fatal("missing issuance audit")
	}
	for _, s := range f.sensitive {
		if s != "" && (strings.Contains(logs, s) || strings.Contains(audit, s)) {
			t.Error("sensitive data in daemon logs or audit")
		}
	}
	if strings.Contains(logs, pilot) {
		t.Error("subject logged by daemon")
	}
}

func m2Client(t *testing.T, cfg *tls.Config) *http.Client {
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func m2Request(t *testing.T, client *http.Client, req *http.Request, want ...int) (*http.Response, []byte) {
	t.Helper()
	res, err := client.Do(req)
	mustM2(t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	mustM2(t, err)
	if !slices.Contains(want, res.StatusCode) {
		t.Fatalf("%s %s returned HTTP %d, expected %v", req.Method, req.URL.Path, res.StatusCode, want)
	}
	return res, data
}

func (f *m2Stack) post(t *testing.T, client *http.Client, path, key string, in, out any, want int) {
	t.Helper()
	body, err := json.Marshal(in)
	mustM2(t, err)
	req, err := http.NewRequest("POST", f.internal+path, bytes.NewReader(body))
	mustM2(t, err)
	requestID := rand.Text()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-ID", requestID)
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	res, data := m2Request(t, client, req, want)
	if len(res.Cookies()) != 0 {
		t.Fatal("internal endpoint set a cookie")
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("internal response cacheable")
	}
	if want != 200 {
		var problem map[string]string
		mustM2(t, json.Unmarshal(data, &problem))
		if out != nil {
			mustM2(t, json.Unmarshal(data, out))
		}
		if len(problem) != 2 || problem["request_id"] != requestID || problem["error"] == "" {
			t.Fatal("invalid internal error envelope")
		}
	} else if out != nil {
		mustM2(t, json.Unmarshal(data, out))
	}
}
