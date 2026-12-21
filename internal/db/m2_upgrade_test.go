package db_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/platform"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/migrations"
)

func TestM2UpgradeFrom005(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Empty(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, sql, args...)
		must(err)
	}
	// Recreate exactly the M1 release, including its migration checksums.
	exec(`CREATE TABLE schema_migrations (name text PRIMARY KEY, checksum text NOT NULL,
        applied_at timestamptz NOT NULL DEFAULT now())`)
	for _, name := range []string{"001_core.sql", "002_keys.sql", "003_audit_key.sql", "004_login_references.sql", "005_signing_state.sql"} {
		sql, err := migrations.Files.ReadFile(name)
		must(err)
		exec(string(sql))
		exec("INSERT INTO schema_migrations(name,checksum) VALUES ($1,$2)", name, fmt.Sprintf("%x", sha256.Sum256(sql)))
	}
	exec("INSERT INTO issuer_config(issuer) VALUES ($1)", dbtest.Issuer)
	var wrap [32]byte
	rand.Read(wrap[:])
	keys := keyring.New(pool, wrap)
	must(keys.Ensure(ctx))
	kid, signer, err := keys.Signing(ctx)
	must(err)

	const sub = "00000000-0000-4000-8000-000000000042"
	const callback = "https://rp.example.test/api/auth/oidc/callback"
	secret, oldRef := rand.Text()+rand.Text(), rand.Text()
	hash := sha256.Sum256([]byte(oldRef))
	store := platform.Store{Pool: pool}
	must(store.Register(ctx, "yaji", "yaji-web", callback, secret))
	must(store.Grant(ctx, "yaji", sub))
	exec("INSERT INTO login_references(source_hash) VALUES ($1)", hash[:])
	exec(`INSERT INTO platform_sessions(subject,security_version,source_hash,logout_hash,auth_time,expires_at)
        VALUES ($1,1,$2,sha256('logout'),now()-interval '1 minute',now()+interval '1 hour')`, sub, hash[:])
	exec(`INSERT INTO auth_requests(id,client_id,redirect_uri,state,nonce,challenge,browser_hash,session_id,grant_id,code_hash)
        SELECT gen_random_uuid()::text,'yaji-web',$1,'state','nonce',repeat('A',43),sha256('browser'),s.id,g.id,sha256('code')
        FROM platform_sessions s JOIN app_grants g USING(subject)`, callback)
	exec(`INSERT INTO access_tokens(token_hash,client_id,session_id,grant_id,expires_at)
        SELECT sha256('token'),client_id,session_id,grant_id,expires_at FROM auth_requests`)

	must(db.Migrate(ctx, pool, dbtest.Issuer))
	var upgraded bool
	must(pool.QueryRow(ctx, `SELECT
        NOT EXISTS (SELECT FROM auth_requests) AND NOT EXISTS (SELECT FROM access_tokens)
        AND EXISTS (SELECT FROM platform_sessions WHERE source_hash=$1 AND revoked_at IS NOT NULL AND login_sid IS NULL)
        AND EXISTS (SELECT FROM app_grants WHERE subject=$2 AND app_id='yaji' AND policy_version>0)
        AND EXISTS (SELECT FROM audit_events WHERE kind='oidc.key.created' AND key_id=$3)`, hash[:], sub, kid).Scan(&upgraded))
	if !upgraded {
		t.Fatal("upgrade lost persistent state or retained live M1 credentials")
	}
	exec("UPDATE platform_sessions SET expires_at=now()")
	must(store.Cleanup(ctx))
	// A new session must survive the next startup. Try the tombstoned
	// reference against the same transaction before using a fresh login.
	now := time.Now().Unix()
	sso := platform.SSO{Events: platform.Events{Store: store, Issuer: dbtest.Issuer}, LogoutKey: []byte(rand.Text()),
		Session: func(_ context.Context, ref string) (v1.Session, error) {
			return v1.Session{Active: true, LoginSID: ref, Sub: sub, AuthTime: now - 60, ExpiresAt: now + 600,
				Method: "local", CheckedAt: now, SubjectVersion: 7}, nil
		},
	}
	request := platform.Authorization{ID: rand.Text(), ClientID: "yaji-web", RedirectURI: callback, State: rand.Text(), Nonce: rand.Text(), Challenge: strings.Repeat("A", 43)}
	browser := rand.Text()
	must(store.Begin(ctx, request, browser))
	if _, err := sso.Confirm(ctx, request.ID, oldRef, rand.Text()); !errors.Is(err, v1.ErrLogin) {
		t.Fatal("M1 reference was not permanently retired")
	}
	freshRef := rand.Text()
	code, err := sso.Confirm(ctx, request.ID, freshRef, rand.Text())
	must(err)
	cfg := pool.Config()
	pool.Close()
	restarted, err := pgxpool.NewWithConfig(ctx, cfg)
	must(err)
	defer restarted.Close()
	must(db.Migrate(ctx, restarted, dbtest.Issuer))
	keys = keyring.New(restarted, wrap)
	must(keys.Ensure(ctx))
	nextKid, nextSigner, err := keys.Signing(ctx)
	must(err)
	if kid != nextKid || !signer.Equal(nextSigner) {
		t.Fatal("M1 signing key changed")
	}
	client, err := platform.LoadClient(ctx, restarted, "yaji-web")
	must(err)
	if !client.Authenticate(secret) || len(client.Callbacks) != 1 || client.Callbacks[0] != callback {
		t.Fatal("M1 client registration changed")
	}
	sso.Store.Pool = restarted
	identity, err := sso.Redeem(ctx, request.ID, browser, code.CompletionCode)
	must(err)
	if identity.Subject != sub || identity.SessionRef != freshRef {
		t.Fatal("M2 transaction changed across restart")
	}
}
