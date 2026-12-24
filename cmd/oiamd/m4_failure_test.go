package main

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
	"github.com/zivenyang/oiam/internal/v3"
)

func TestM4ConcurrentAndLostResponse(t *testing.T) {
	f := newWrite(t, "unigate")
	f.policy(t, "draft", true)
	review, steps := f.beginWrite(t, "draft")
	q := steps[0]
	f.confirmWrite(review, q)
	key := rand.Text()
	var replies []<-chan *http.Response
	for range 8 {
		replies = append(replies, f.asyncPost(t, f.gateway, v3.DelegationPath, key, q))
	}
	issued := 0
	for _, reply := range replies {
		res := <-reply
		if res == nil {
			t.Fatal("no response")
		}
		if res.StatusCode == 200 {
			issued++
		} else if res.StatusCode != 409 {
			t.Fatal("wrong concurrent outcome")
		}
		res.Body.Close() // Deliberately lose every response, including the winner.
	}
	if issued != 1 {
		t.Fatal("not exactly one successful issuance")
	}
	changed := q
	changed.Constraints.Snapshot.Payload = strings.Repeat("e", 64)
	// Even an inconsistent authority cannot authorize two payloads for one step.
	f.confirmWrite(review, changed)
	short := f.login
	short.ExpiresAt = time.Now().Unix() + 45
	f.sessions.Store(short.LoginSID, short)
	f.post(t, f.gateway, v3.DelegationPath, rand.Text(), changed, nil, 403)
	f.sessions.Store(f.login.LoginSID, f.login)
	f.checkDB(t, "SELECT expires_at=$1 FROM platform_sessions WHERE id=$2", time.Unix(short.ExpiresAt, 0), review.PlatformSID)
	f.stop()
	f.start(t)
	var conflict map[string]string
	f.post(t, f.gateway, v3.DelegationPath, key, q, &conflict, 409)
	if conflict["error"] != "already_used" {
		t.Fatal("recovered spent response")
	}
	f.post(t, f.gateway, v3.DelegationPath, key, changed, &conflict, 409)
	if conflict["error"] != "idempotency_conflict" {
		t.Fatal("changed same-key request")
	}
	f.checkDB(t, `SELECT (SELECT count(*) FROM delegation_requests WHERE issued)=1 AND (SELECT count(*) FROM write_steps)=1 AND (SELECT count(*) FROM audit_events WHERE kind='delegation.write.issued')=1`)
}

func TestM4IsolationAndOutages(t *testing.T) {
	f := newWrite(t, "local")
	f.policy(t, "draft", true)
	review, steps := f.beginWrite(t, "draft")
	q := steps[0]
	f.confirmWrite(review, q)
	lookup := v3.ReviewRequest{DecisionID: review.DecisionID, Selection: q.Constraints.Selection}
	f.post(t, f.gateway, v3.ReviewPath, "", lookup, nil, 403)
	f.post(t, f.cloud, v3.ReviewPath, "", lookup, nil, 403)
	wrong := lookup
	wrong.Target.Intent = strings.Repeat("b", 64)
	var facts v3.ReviewResponse
	f.post(t, f.yaji, v3.ReviewPath, "", wrong, &facts, 200)
	if facts.Active || facts.Review != nil {
		t.Fatal("preview allowed target substitution")
	}
	f.post(t, f.cloud, v3.DelegationPath, rand.Text(), q, nil, 403)
	f.post(t, f.yaji, v3.DelegationPath, rand.Text(), q, nil, 403)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), q, nil, 400)
	f.post(t, f.gateway, v3.DelegationPath, rand.Text(), f.read, nil, 400)
	for _, change := range []func(*v3.Request){
		func(x *v3.Request) { x.TurnID = rand.Text() }, func(x *v3.Request) { x.LoginSID = rand.Text() }, func(x *v3.Request) { x.WorkspaceID = rand.Text() }, func(x *v3.Request) { x.ConversationID = rand.Text() },
		func(x *v3.Request) { x.Resource += "/" }, func(x *v3.Request) { x.ClientID = "yaji-web" }, func(x *v3.Request) { x.Scope = "yaji:read" }, func(x *v3.Request) { x.Purpose = "read" },
		func(x *v3.Request) { x.Constraints.Target.Intent = strings.Repeat("f", 64) }, func(x *v3.Request) { x.Constraints.Snapshot.Basis = strings.Repeat("e", 64) },
		func(x *v3.Request) { x.Generation++ }, func(x *v3.Request) { x.WriteGeneration++ }, func(x *v3.Request) { x.Epoch++ }, func(x *v3.Request) { x.Deadline++ },
	} {
		bad := q
		change(&bad)
		f.post(t, f.gateway, v3.DelegationPath, rand.Text(), bad, nil, 403)
	}
	for _, switcher := range []func(bool){f.peers.legacy.Store, f.peers.down.Store, f.peers.badHash.Store, f.peers.cacheable.Store, f.unavailable.Store, f.peers.slow.Store} {
		switcher(true)
		key := rand.Text()
		f.post(t, f.gateway, v3.DelegationPath, key, q, nil, 503)
		switcher(false)
		f.post(t, f.gateway, v3.DelegationPath, key, q, nil, 409)
	}
	f.checkDB(t, `SELECT NOT EXISTS(SELECT FROM delegation_requests WHERE issued)`)
	proof := f.sign(t, q)
	a, _ := f.verify(t, q, proof)
	f.post(t, f.gateway, v3.AccessPath, "", a, nil, 403)
	f.post(t, f.yaji, v2.AccessPath, "", a, nil, 400)
	f.post(t, f.yaji, v3.AccessPath, "", a.AccessRequest, nil, 400)
	f.peers.legacy.Store(true)
	f.post(t, f.yaji, v3.AccessPath, "", a, nil, 503)
	f.peers.legacy.Store(false)
	a.Stage = "use"
	f.unavailable.Store(true)
	f.post(t, f.yaji, v3.AccessPath, "", a, nil, 503)
	f.unavailable.Store(false)
	read, _ := f.proof(t, f.issue(t, f.read))
	bad := a
	bad.AssertionJTI = read.AssertionJTI
	f.accessWrite(t, bad, false)
	f.policy(t, "community", true)
	f.policy(t, "community", false)
	f.accessWrite(t, a, true)
	f.policy(t, "draft", false)
	f.accessWrite(t, a, false)
	f.post(t, f.yaji, v3.ReviewPath, "", lookup, &facts, 200)
	if facts.Active || facts.Review != nil {
		t.Fatal("preview survived stop")
	}
	f.checkProof(t, read, true)
	web := read.AccessRequest
	web.Mode = "session"
	f.access(t, web, true)
	web.Mode = "subject"
	web.PlatformSID = ""
	f.access(t, web, true)
}

func TestM4Expiry(t *testing.T) {
	f := newWrite(t, "ldap")
	f.policy(t, "draft", true)
	r, steps := f.beginWrite(t, "draft")
	q := steps[0]
	f.confirmWrite(r, q)
	// Move the durable decision deadline near the present, without modifying
	// the login. Exercise a real clock boundary at issue, exchange and use.
	q.Deadline = time.Now().Unix() + 3
	_, err := f.store.Pool.Exec(f.ctx, `UPDATE write_reviews SET deadline=$1`, time.Unix(q.Deadline, 0))
	mustM2(t, err)
	f.confirmWrite(r, q)
	out := f.sign(t, q)
	if out.ExpiresAt != q.Deadline {
		t.Fatal("proof outlives decision")
	}
	a, _ := f.verify(t, q, out)
	f.accessWrite(t, a, true)
	time.Sleep(time.Until(time.Unix(q.Deadline, 0)))
	f.accessWrite(t, a, false)
	a.Stage = "use"
	f.accessWrite(t, a, false)
	f.post(t, f.gateway, v3.DelegationPath, rand.Text(), q, nil, 410)
	// Now shrink the source after preview, before signing.
	r, steps = f.beginWrite(t, "draft")
	q = steps[0]
	f.confirmWrite(r, q)
	login := f.login
	login.ExpiresAt = time.Now().Unix() + 20
	f.sessions.Store(login.LoginSID, login)
	if f.sign(t, q).ExpiresAt != login.ExpiresAt {
		t.Fatal("proof outlives session")
	}
}

func TestM4RevocationRacesAndRedelivery(t *testing.T) {
	f := newWrite(t, "unigate")
	f.policy(t, "draft", true)
	for _, action := range []string{"cycle", "grant", "logout", "password_changed"} {
		r, steps := f.beginWrite(t, "draft")
		q := steps[0]
		f.confirmWrite(r, q)
		a, _ := f.verify(t, q, f.sign(t, q))
		a.Stage = "use"
		res := f.interleave(t, f.gateway, v3.DelegationPath, q, func() {
			switch action {
			case "cycle":
				f.policy(t, "draft", false)
				f.policy(t, "draft", true)
			case "grant":
				mustM2(t, f.store.RemoveGrant(f.ctx, "yaji", pilot))
				mustM2(t, f.store.Grant(f.ctx, "yaji", pilot))
			default:
				event := v1.Event{EventID: rand.Text(), Type: "login.revoked", Reason: action, LoginSID: f.login.LoginSID, Sub: pilot, SubjectVersion: 7, Iss: f.issuer, OccurredAt: time.Now().Unix()}
				if action == "password_changed" {
					event.LoginSID = ""
					event.Type = "subject.changed"
					event.Status = "active"
					event.SubjectVersion = 8
				}
				f.peers.down.Store(true)
				f.post(t, f.cloud, eventsPath, "", event, nil, 200)
			}
		})
		if res.StatusCode != 403 {
			t.Fatalf("stale issue survived %s (%d)", action, res.StatusCode)
		}
		if action == "logout" {
			f.login, f.read = f.interaction("local")
			f.open.LoginSID = f.login.LoginSID
			deadline := time.Now().Add(5 * time.Second)
			var id string
			for id == "" && time.Now().Before(deadline) {
				mustM2(t, f.store.Pool.QueryRow(f.ctx, `SELECT coalesce(min(id::text),'') FROM identity_jobs WHERE kind='session.revoked' AND attempts>0 AND available_at<now()+interval '10 seconds' AND quarantined_at IS NULL`).Scan(&id))
				time.Sleep(30 * time.Millisecond)
			}
			if id == "" {
				t.Fatal("failed event not retained")
			}
			f.stop()
			f.peers.down.Store(false)
			f.start(t)
			select {
			case event := <-f.delivered:
				if event.EventID != id || event.PlatformSID != r.PlatformSID {
					t.Fatal("wrong retry")
				}
			case <-time.After(8 * time.Second):
				t.Fatal("no redelivery")
			}
		}
		f.peers.down.Store(false)
		f.accessWrite(t, a, false)
	}
	f.checkDB(t, `SELECT count(*)=4 FROM delegation_requests WHERE issued`)
}

func TestM4StopDuringUse(t *testing.T) {
	f := newWrite(t, "local")
	f.policy(t, "community", true)
	r, steps := f.beginWrite(t, "comment")
	q := steps[0]
	f.confirmWrite(r, q)
	a, _ := f.verify(t, q, f.sign(t, q))
	a.Stage = "use"
	res := f.interleave(t, f.yaji, v3.AccessPath, a, func() { f.policy(t, "community", false); f.policy(t, "community", true) })
	var out v3.AccessResponse
	mustM2(t, json.NewDecoder(res.Body).Decode(&out))
	if res.StatusCode != 200 || out.Active || out.AccessRequest != nil {
		t.Fatal("stale write survived policy cycle")
	}
}

func TestM4DecisionBoundary(t *testing.T) {
	f := newWrite(t, "local")
	f.stop()
	t.Setenv("OIAM_DATABASE_URL", os.Getenv("OIAM_DATABASE_URL")+"&pool_max_conns=1")
	f.start(t)
	f.policy(t, "draft", true)
	review, steps := f.beginWrite(t, "draft")
	q := steps[0]
	key := rand.Text()
	for _, field := range []string{"client_id", "resource", "purpose", "scope"} {
		b, err := json.Marshal(q)
		mustM2(t, err)
		var bad map[string]any
		mustM2(t, json.Unmarshal(b, &bad))
		bad[field] = ""
		f.post(t, f.gateway, v3.DelegationPath, key, bad, nil, 400)
	}
	f.post(t, f.gateway, v3.DelegationPath, q.Constraints.Key, q, nil, 400)
	f.checkDB(t, "SELECT NOT EXISTS(SELECT FROM delegation_requests)")
	f.confirmWrite(review, q)

	// Readiness requires the sole daemon connection while decision-status
	// is in flight. An idle transaction check alone misses a borrowed pool slot.
	check := func() {
		resp, err := f.public.Get(f.issuer + "/readyz")
		if err != nil {
			t.Error("readiness blocked by decision lookup")
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Error("pool exhausted during decision lookup")
		}
	}
	f.peers.beforeDecision.Store(&check)
	var out v3.Delegation
	f.post(t, f.gateway, v3.DelegationPath, key, q, &out, 200)
	if f.peers.beforeDecision.Load() != nil {
		t.Fatal("decision not checked")
	}
	a, _ := f.verify(t, q, out)
	f.peers.clockOffset.Store(-10)
	f.post(t, f.yaji, v3.AccessPath, "", a, nil, 503)
	f.peers.clockOffset.Store(2)
	// A positive response inside clock tolerance cannot extend a proof.
	_, err := f.store.Pool.Exec(f.ctx, "UPDATE delegation_requests SET assertion_expiry=$1 WHERE issued", time.Unix(time.Now().Unix()+2, 0))
	mustM2(t, err)
	f.accessWrite(t, a, false)
}
