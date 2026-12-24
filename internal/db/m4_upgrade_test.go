package db_test

import (
	"crypto/rand"
	"testing"

	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/platform"
)

func TestM4UpgradeFrom010(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Empty(t)
	installThrough(t, pool, "010_delegation_registration.sql")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const sub = "00000000-0000-4000-8000-000000000022"
	const origin = "https://rp.example.test"
	store := platform.Store{Pool: pool}
	var wrap, delegation, check [32]byte
	rand.Read(wrap[:])
	rand.Read(delegation[:])
	rand.Read(check[:])
	oidc := keyring.New(pool, wrap)
	ring := keyring.NewDelegation(pool, delegation)
	must(oidc.Ensure(ctx))
	must(ring.Ensure(ctx))
	kid, _, err := oidc.Signing(ctx)
	must(err)
	dkid, _, err := ring.Signing(ctx)
	must(err)
	must(store.BindDelegation(ctx, origin, check))
	must(store.Register(ctx, "yaji", "yaji-web", origin+"/api/auth/oidc/callback", rand.Text()+rand.Text()))
	must(store.Grant(ctx, "yaji", sub))
	must(store.SetDelegation(ctx, sub, origin, false))
	_, err = pool.Exec(ctx, `INSERT INTO identity_jobs(kind,issuer,subject,subject_version,occurred_at,revision)
 SELECT 'reconcile',issuer,id,7,1,3 FROM issuer_config,subjects;
 INSERT INTO identity_inbox(source,event_hash,payload_hash) VALUES ('ai-cloud-auth',sha256('e'),sha256('p'));
 INSERT INTO login_references VALUES(sha256('old-session'));
 INSERT INTO delegation_requests(caller,path,key_hash,request_hash) VALUES('spiffe://oiam.local/ai-cloud-yaji','/internal/v1/delegations',sha256('k'),sha256('b'))`)
	must(err)
	var policy int64
	must(pool.QueryRow(ctx, `SELECT policy_version FROM app_grants WHERE subject=$1`, sub).Scan(&policy))
	must(db.Migrate(ctx, pool, dbtest.Issuer))
	must(db.Migrate(ctx, pool, dbtest.Issuer))
	must(store.CheckDelegationRegistration(ctx, origin, check))
	if store.SetWrite(ctx, sub, origin, "draft", true) == nil {
		t.Fatal("upgraded denial granted writes")
	}
	must(store.StartWriteEpoch(ctx))
	var ok bool
	must(pool.QueryRow(ctx, `SELECT write_epoch=1 AND oidc_initialized AND delegation_initialized
 AND (SELECT count(*) FROM schema_migrations)=11
 AND EXISTS(SELECT FROM signing_keys WHERE purpose='oidc' AND kid=$1)
 AND EXISTS(SELECT FROM signing_keys WHERE purpose='delegation' AND kid=$2)
 AND EXISTS(SELECT FROM app_grants WHERE policy_version=$3 AND subject=$4)
 AND EXISTS(SELECT FROM delegation_policies WHERE subject=$4 AND generation=2 AND NOT enabled)
 AND EXISTS(SELECT FROM login_references WHERE source_hash=sha256('old-session'))
 AND EXISTS(SELECT FROM identity_jobs WHERE revision=3)
 AND EXISTS(SELECT FROM identity_inbox WHERE event_hash=sha256('e'))
 AND EXISTS(SELECT FROM delegation_requests WHERE key_hash=sha256('k') AND decision_hash IS NULL)
 AND EXISTS(SELECT FROM audit_events WHERE subject=$4 AND kind='delegation.revoked')
 AND NOT EXISTS(SELECT FROM write_policies) FROM issuer_config`, kid, dkid, policy, sub).Scan(&ok))
	if !ok {
		t.Fatal("010 state or default denial changed")
	}
	must(store.SetDelegation(ctx, sub, origin, true))
	must(pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM write_policies WHERE enabled)`).Scan(&ok))
	if !ok {
		t.Fatal("parent restore created write grants")
	}
	must(keyring.New(pool, wrap).Ensure(ctx))
	must(keyring.NewDelegation(pool, delegation).Ensure(ctx))
}
