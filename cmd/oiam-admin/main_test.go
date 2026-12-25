package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/platform"
)

func TestRejectMalformedCommandsBeforeInitialization(t *testing.T) {
	t.Setenv("OIAM_DATABASE_URL", "")
	for _, args := range [][]string{
		{"rotate-delegation", "extra"}, {"revoke-delegation"}, {"restore-delegation"}, nil, {"unknown"}, {"register", "app", "client"}, {"migrate", "extra"},
		{"grant", "app"}, {"enable"}, {"revoke-session"}, {"rotate", "extra"},
	} {
		if !errors.Is(run(t.Context(), args), usage) {
			t.Fatal("malformed command reached initialization")
		}
	}
}

func TestM3Administration(t *testing.T) {
	pool := dbtest.Empty(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dsn, err := url.Parse(os.Getenv("OIAM_TEST_DATABASE_URL"))
	must(err)
	q := dsn.Query()
	q.Set("search_path", pool.Config().ConnConfig.RuntimeParams["search_path"])
	dsn.RawQuery = q.Encode()
	t.Setenv("OIAM_DATABASE_URL", dsn.String())
	t.Setenv("OIAM_ISSUER", dbtest.Issuer)
	master := filepath.Join(t.TempDir(), "master")
	var b [32]byte
	rand.Read(b[:])
	must(os.WriteFile(master, []byte(hex.EncodeToString(b[:])), 0600))
	t.Setenv("OIAM_MASTER_KEY_FILE", master)
	secret := filepath.Join(t.TempDir(), "client-secret")
	must(os.WriteFile(secret, []byte(rand.Text()+rand.Text()), 0600))
	t.Setenv("OIAM_CLIENT_SECRET_FILE", secret)
	const sub = "00000000-0000-4000-8000-000000000022"
	const origin = "https://rp.example.test"
	t.Setenv("OIAM_DELEGATION_ORIGIN", origin)
	must(run(ctx, []string{"migrate"}))
	must(run(ctx, []string{"register", "yaji", "yaji-web", origin + "/api/auth/oidc/callback"}))
	if run(ctx, []string{"register", "yaji", "ai-cloud-yaji", origin + "/callback"}) == nil {
		t.Fatal("delegation client registered for Web")
	}
	must(run(ctx, []string{"grant", "yaji", sub}))
	cfg, err := config.Load(false)
	must(err)
	store := platform.Store{Pool: pool}
	reject := func(args ...string) {
		t.Helper()
		if !errors.Is(run(ctx, args), platform.ErrDelegationRegistration) {
			t.Fatal("expected registration mismatch")
		}
	}
	// Neither a fresh database nor a typo in a CLI environment can create a
	// policy binding. Only the daemon is allowed to perform initial setup.
	reject("revoke-delegation", sub)
	must(store.BindDelegation(ctx, origin, cfg.DelegationAdminCheck))
	ring := keyring.NewDelegation(pool, cfg.DelegationWrapKey)
	must(ring.Ensure(ctx))
	t.Setenv("OIAM_DELEGATION_ORIGIN", "https://127.0.0.1:18445")
	reject("revoke-delegation", sub)
	reject("restore-delegation", sub)
	reject("rotate-delegation")
	t.Setenv("OIAM_DELEGATION_ORIGIN", origin)
	wrong := filepath.Join(t.TempDir(), "another-master")
	rand.Read(b[:])
	must(os.WriteFile(wrong, []byte(hex.EncodeToString(b[:])), 0600))
	t.Setenv("OIAM_MASTER_KEY_FILE", wrong)
	reject("revoke-delegation", sub)
	t.Setenv("OIAM_MASTER_KEY_FILE", master)
	var untouched bool
	must(pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM delegation_policies)
 AND NOT EXISTS(SELECT FROM audit_events WHERE kind IN ('delegation.revoked','delegation.restored','delegation.key.rotated'))`).Scan(&untouched))
	if !untouched {
		t.Fatal("a rejected admin operation changed durable state")
	}
	must(run(ctx, []string{"cleanup"}))
	// A damaged OIDC signer must not block emergency delegation operations.
	_, err = pool.Exec(ctx, `UPDATE signing_keys SET private_box='damaged' WHERE purpose='oidc'`)
	must(err)
	if run(ctx, []string{"rotate"}) == nil {
		t.Fatal("OIDC signer should be unavailable")
	}
	for _, cmd := range []string{"revoke-delegation", "revoke-delegation", "restore-delegation"} {
		must(run(ctx, []string{cmd, sub}))
	}
	must(run(ctx, []string{"rotate-delegation"}))
	var ok bool
	must(pool.QueryRow(ctx, `SELECT enabled AND generation=3
 AND (SELECT count(*) FROM signing_keys WHERE purpose='oidc')=1
 AND (SELECT count(*) FROM signing_keys WHERE purpose='delegation')=2
 AND (SELECT count(*) FROM audit_events WHERE kind IN ('delegation.revoked','delegation.restored','delegation.key.rotated'))=3
 FROM delegation_policies WHERE subject=$1 AND resource=$2`, sub, origin+"/mcp").Scan(&ok))
	if !ok {
		t.Fatal("unexpected policy, audit or signing state")
	}
}
