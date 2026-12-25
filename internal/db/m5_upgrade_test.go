package db_test

import (
	"testing"

	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/dbtest"
)

func TestM5UpgradeFrom011(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Empty(t)
	installThrough(t, p, "011_reviewed_writes.sql")
	_, err := p.Exec(ctx, `
 UPDATE issuer_config SET delegation_resource='https://art.test/mcp',delegation_admin_check=sha256('admin'),write_epoch=8;
 INSERT INTO subjects(id) VALUES('00000000-0000-4000-8000-000000000001');
 INSERT INTO delegation_policies SELECT id,delegation_resource,false,7 FROM subjects,issuer_config;
 INSERT INTO write_policies SELECT subject,resource,'share',false,5 FROM delegation_policies;
 INSERT INTO write_reviews SELECT sha256('decision'),repeat('a',64),'{}',subject,resource,family,gen_random_uuid(),1,3,7,5,8,now()+interval '1 minute' FROM write_policies;
 INSERT INTO write_steps VALUES(sha256('decision'),'share.start',repeat('a',64),repeat('b',64));
 INSERT INTO delegation_requests(caller,path,key_hash,request_hash,issued,jti_hash,assertion_expiry,session_id,subject,resource,generation,subject_version,policy_version,decision_hash,constraints_hash,write_generation,write_epoch)
 SELECT 'spiffe://oiam.local/ai-cloud-yaji','/internal/v3/delegations',sha256('request'),sha256('payload'),true,sha256('proof'),deadline,session_id,subject,resource,7,1,3,decision_hash,repeat('a',64),5,8 FROM write_reviews;
 INSERT INTO audit_events(kind,subject) SELECT 'delegation.revoked',id FROM subjects;
 INSERT INTO login_references VALUES(sha256('revoked'));
 INSERT INTO identity_jobs(kind,issuer,subject,subject_version,occurred_at,revision) SELECT 'reconcile',issuer,id,7,1,3 FROM issuer_config,subjects`)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Migrate(ctx, p, dbtest.Issuer); err != nil {
		t.Fatal(err)
	}
	var ok bool
	err = p.QueryRow(ctx, `SELECT (SELECT max(name) FROM schema_migrations)='012_multi_delegation.sql'
 AND EXISTS(SELECT FROM m5_legacy_edges e JOIN delegation_policies p USING(resource)
 JOIN write_policies w USING(subject,resource) JOIN write_reviews r USING(subject,resource,family)
 JOIN write_steps s USING(decision_hash) JOIN delegation_requests d ON d.decision_hash=s.decision_hash
 WHERE e.verified AND e.client_id='ai-cloud-yaji' AND e.app_id='yaji' AND NOT p.enabled AND p.generation=7
 AND NOT w.enabled AND w.generation=5 AND r.write_epoch=8 AND d.key_hash=sha256('request') AND d.issued AND d.jti_hash=sha256('proof'))
 AND EXISTS(SELECT FROM audit_events WHERE kind='delegation.revoked')
 AND EXISTS(SELECT FROM login_references WHERE source_hash=sha256('revoked'))
 AND EXISTS(SELECT FROM identity_jobs WHERE revision=3)
 AND NOT EXISTS(SELECT FROM m5_edges) AND NOT EXISTS(SELECT FROM m5_grants)`).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("011 history not preserved: %v", err)
	}
}
