package platform

import (
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/bridge"
)

// Exercise the delivery classification through the real bridge, including
// the distinction between the one-second read budget and durable retries.
func TestReconcileHTTPFailures(t *testing.T) {
	e, _ := eventSetup(t)
	dir := filepath.Join(t.TempDir(), "certs")
	if err := exec.Command("../../scripts/m2-certs.sh", dir).Run(); err != nil {
		t.Fatal(err)
	}
	cloud, err := tls.LoadX509KeyPair(filepath.Join(dir, "ai-cloud-auth.pem"), filepath.Join(dir, "ai-cloud-auth-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris := r.TLS.VerifiedChains[0][0].URIs
		if r.Method != http.MethodPost || r.URL.Path != "/internal/v1/subject-status" ||
			len(uris) != 1 || uris[0].String() != "spiffe://oiam.local/oiam" {
			t.Error("unexpected reconciliation request")
			w.WriteHeader(400)
			return
		}
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(403)
	}))
	defer server.Close()
	t.Setenv("OIAM_INTERNAL_LISTEN_ADDR", "127.0.0.1:18443")
	t.Setenv("OIAM_INTERNAL_CA_FILE", filepath.Join(dir, "ca.pem"))
	t.Setenv("OIAM_INTERNAL_CERT_FILE", filepath.Join(dir, "oiam.pem"))
	t.Setenv("OIAM_INTERNAL_KEY_FILE", filepath.Join(dir, "oiam-key.pem"))
	t.Setenv("OIAM_AI_CLOUD_ORIGIN", "https://cloud.example.test")
	t.Setenv("OIAM_AI_CLOUD_INTERNAL_ORIGIN", "https://"+server.Listener.Addr().String())
	t.Setenv("OIAM_YAJI_INTERNAL_ORIGIN", "https://rp.example.test")
	cfg, err := bridge.Load()
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cloud}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cfg.TLS.ClientCAs}
	server.StartTLS()
	e.Peer = cfg.Client
	receive(t, e, incoming(10, "active"), "applied")
	runJob(t, e, true, true)
	eventCheck(t, e, `SELECT attempts=1 AND quarantined_at IS NULL
		AND available_at >= created_at + interval '120 seconds'
		FROM identity_jobs WHERE kind='reconcile'`)
	var id string
	var next time.Time
	if err := e.Store.Pool.QueryRow(t.Context(), "SELECT id::text,available_at FROM identity_jobs WHERE kind='reconcile'").Scan(&id, &next); err != nil {
		t.Fatal(err)
	}
	// Later events must not bypass either the rate limit or quarantine.
	revocation := loginRevoked(rand.Text())
	revocation.SubjectVersion = 12
	receive(t, e, revocation, "applied")
	eventCheck(t, e, `SELECT attempts=1 AND subject_version=12 AND available_at=$2
		FROM identity_jobs WHERE id=$1`, id, next)
	runJob(t, e, true, false)
	eventExec(t, e, "UPDATE identity_jobs SET available_at=now() WHERE kind='reconcile'")
	runJob(t, e, true, true)
	receive(t, e, incoming(13, "active"), "applied")
	eventCheck(t, e, `SELECT attempts=2 AND quarantined_at IS NOT NULL AND (SELECT blocked FROM subjects)
		AND subject_version=13 FROM identity_jobs WHERE id=$1`, id)
	runJob(t, e, true, false)
	if calls.Load() != 2 {
		t.Fatal("unexpected number of reconciliation requests")
	}
}
