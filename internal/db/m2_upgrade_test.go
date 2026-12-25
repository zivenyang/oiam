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

// Recreate an existing installation with the original migration checksums.
func installThrough(t *testing.T, pool *pgxpool.Pool, last string) {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE schema_migrations (name text PRIMARY KEY, checksum text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now())`)
	files, err := migrations.Files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		sql, err := migrations.Files.ReadFile(file.Name())
		if err != nil {
			t.Fatal(err)
		}
		exec(string(sql))
		exec("INSERT INTO schema_migrations(name,checksum) VALUES ($1,$2)", file.Name(), fmt.Sprintf("%x", sha256.Sum256(sql)))
		if file.Name() == last {
			exec("INSERT INTO issuer_config(issuer) VALUES ($1)", dbtest.Issuer)
			return
		}
	}
	t.Fatalf("missing migration %s", last)
}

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
	installThrough(t, pool, "005_signing_state.sql")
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

func TestM2UpgradeFrom007(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Empty(t)
	installThrough(t, pool, "007_events.sql")
	const queued = "00000000-0000-4000-8000-000000000043"
	const baseline = "00000000-0000-4000-8000-000000000044"
	const job = "00000000-0000-4000-8000-000000000045"
	if _, err := pool.Exec(ctx, `INSERT INTO subjects (id, version_known, security_version)
		VALUES ($1,true,7),($2,true,7)`, queued, baseline); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO identity_jobs
		(id,kind,issuer,subject,subject_version,status,reason,occurred_at,attempts,quarantined_at)
		VALUES ($1,'subject.changed',$2,$3,7,'active','password_reset',1800000000,3,now())`,
		job, dbtest.Issuer, queued); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool, dbtest.Issuer); err != nil {
		t.Fatal(err)
	}
	e := platform.Events{Store: platform.Store{Pool: pool}, Issuer: dbtest.Issuer}
	for _, sub := range []string{queued, baseline} {
		in := v1.Event{EventID: rand.Text(), Type: "subject.changed", Iss: e.Issuer, Sub: sub,
			SubjectVersion: 7, Status: "active", Reason: "password_reset", OccurredAt: 1800000000}
		if receipt, err := e.Receive(ctx, in); err != nil || receipt.Result != "applied" {
			t.Fatal("event not acknowledged after upgrade")
		}
	}
	var ok bool
	err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM identity_jobs)=2
		AND EXISTS (SELECT FROM identity_jobs WHERE id=$1 AND subject=$2
			AND attempts=3 AND revision=0 AND quarantined_at IS NOT NULL)
		AND EXISTS (SELECT FROM identity_jobs WHERE subject=$3 AND kind='subject.changed'
			AND attempts=0 AND quarantined_at IS NULL)
		AND (SELECT bool_and(snapshot_queued) FROM subjects)`, job, queued, baseline).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("migration lost quarantine, duplicated a job or skipped the first relay")
	}
}

func TestM3UpgradePreserves008(t *testing.T) {
	pool := dbtest.Empty(t)
	installThrough(t, pool, "008_subject_relay.sql")
	ctx := t.Context()
	var wrap [32]byte
	rand.Read(wrap[:])
	ring := keyring.New(pool, wrap)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(ring.Ensure(ctx))
	kid, _, err := ring.Signing(ctx)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO applications(id) VALUES ('yaji');
 INSERT INTO subjects(id,security_version,version_known) VALUES (gen_random_uuid(),7,true);
 INSERT INTO app_grants(subject,app_id,policy_version) SELECT id,'yaji',42 FROM subjects;
 INSERT INTO login_references VALUES(sha256('login'));
 INSERT INTO platform_sessions(subject,security_version,source_hash,logout_hash,auth_time,expires_at,login_sid,admission_id)
 SELECT subject,7,sha256('login'),sha256('logout'),now(),now()+interval '1 hour','login',id FROM app_grants;
 INSERT INTO identity_jobs(kind,issuer,subject,subject_version,occurred_at,revision)
 SELECT 'reconcile',issuer,id,7,1,3 FROM issuer_config,subjects;
 INSERT INTO confirmation_keys(key_hash,request_hash,issued) VALUES(sha256('key'),sha256('req'),true)`)
	must(err)
	must(db.Migrate(ctx, pool, dbtest.Issuer))
	var ok bool
	must(pool.QueryRow(ctx, `SELECT NOT delegation_initialized AND oidc_initialized
 AND EXISTS(SELECT FROM signing_keys WHERE purpose='oidc' AND kid=$1)
 AND EXISTS(SELECT FROM identity_jobs WHERE revision=3)
 AND EXISTS(SELECT FROM confirmation_keys WHERE issued)
 AND EXISTS(SELECT FROM platform_sessions s JOIN app_grants g ON g.id=s.admission_id
 WHERE s.login_sid='login' AND s.revoked_at IS NULL AND g.policy_version=42 AND s.security_version=7)
 AND NOT EXISTS(SELECT FROM delegation_requests) FROM issuer_config`, kid).Scan(&ok))
	if !ok {
		t.Fatal("M2 state changed during delegation migration")
	}
}

func TestM3UpgradeRegistrationFrom009(t *testing.T) {
	const first = "https://rp.example.test"
	const second = "https://other.example.test"
	for _, tc := range []struct {
		name    string
		origins []string
	}{
		{"empty", nil}, {"one", []string{first}}, {"ambiguous", []string{first, second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := dbtest.Empty(t)
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			installThrough(t, pool, "009_delegations.sql")
			var check [32]byte
			rand.Read(check[:])
			for _, origin := range tc.origins {
				_, err := pool.Exec(ctx, `WITH u AS (INSERT INTO subjects(id) VALUES(gen_random_uuid()) RETURNING id)
 INSERT INTO delegation_policies(subject,resource,enabled,generation) SELECT id,$1,false,4 FROM u`, origin+"/mcp")
				must(err)
			}
			must(db.Migrate(ctx, pool, dbtest.Issuer))
			store := platform.Store{Pool: pool}
			if len(tc.origins) > 0 && !errors.Is(store.BindDelegation(ctx, second, check), platform.ErrDelegationRegistration) {
				t.Fatal("accepted conflicting historical resource")
			}
			err := store.BindDelegation(ctx, first, check)
			if len(tc.origins) == 2 {
				if !errors.Is(err, platform.ErrDelegationRegistration) {
					t.Fatal("silently picked an ambiguous resource")
				}
			} else {
				must(err)
				must(store.BindDelegation(ctx, first, check))
				if !errors.Is(store.BindDelegation(ctx, second, check), platform.ErrDelegationRegistration) {
					t.Fatal("overwrote a permanent registration")
				}
			}
			var count int
			must(pool.QueryRow(ctx, "SELECT count(*) FROM delegation_policies WHERE NOT enabled AND generation=4").Scan(&count))
			if count != len(tc.origins) {
				t.Fatal("migration changed a denial")
			}
		})
	}
}

func TestM3ConcurrentResourceRegistration(t *testing.T) {
	pool := dbtest.Open(t)
	store := platform.Store{Pool: pool}
	var check [32]byte
	rand.Read(check[:])
	origins := []string{"https://rp.example.test", "https://other.example.test"}
	type result struct {
		origin string
		err    error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for _, origin := range origins {
		go func() { <-start; results <- result{origin, store.BindDelegation(t.Context(), origin, check)} }()
	}
	close(start)
	var winner string
	for range origins {
		r := <-results
		if r.err == nil && winner == "" {
			winner = r.origin
		} else if !errors.Is(r.err, platform.ErrDelegationRegistration) {
			t.Errorf("unexpected registration result %v", r.err)
		}
	}
	if winner == "" || store.CheckDelegationRegistration(t.Context(), winner, check) != nil {
		t.Fatal("no persistent winner")
	}
}
