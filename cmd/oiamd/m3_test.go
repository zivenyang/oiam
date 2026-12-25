package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"net/http"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
)

const rpOrigin = "https://rp.example.test"

func (f *m2Stack) interaction(method string) (v1.Session, v1.DelegationRequest) {
	now := time.Now().Unix()
	login := v1.Session{Active: true, Sub: pilot, LoginSID: rand.Text(), AuthTime: now - 120, Method: method, ExpiresAt: now + 600, SubjectVersion: 7}
	f.sessions.Store(login.LoginSID, login)
	req := v1.DelegationRequest{LoginSID: login.LoginSID, WorkspaceID: rand.Text(), ConversationID: rand.Text(), TurnID: rand.Text(), Target: v1.ReadTarget(rpOrigin)}
	f.sensitive = append(f.sensitive, req.LoginSID, req.WorkspaceID, req.ConversationID, req.TurnID)
	return login, req
}

func (f *m2Stack) issue(t *testing.T, req v1.DelegationRequest) v1.Delegation {
	t.Helper()
	var out v1.Delegation
	key := rand.Text()
	f.post(t, f.gateway, v1.DelegationPath, key, req, &out, 200)
	f.sensitive = append(f.sensitive, out.Assertion, key)
	return out
}

// Model the RP's exact claim checks against the real mTLS JWKS, with no
// access to the daemon's private signing key or its OIDC discovery metadata.
func (f *m2Stack) proof(t *testing.T, out v1.Delegation) (v2.AccessRequest, string) {
	t.Helper()
	var set jose.JSONWebKeySet
	f.post(t, f.yaji, v2.KeysPath, "", struct{}{}, &set, 200)
	sig, err := jose.ParseSignedCompact(out.Assertion, []jose.SignatureAlgorithm{jose.RS256})
	mustM2(t, err)
	h := sig.Signatures[0].Protected
	keys := set.Key(h.KeyID)
	if h.KeyID == "" || len(keys) != 1 || h.ExtraHeaders["typ"] != "JWT" || !keys[0].IsPublic() || keys[0].Algorithm != "RS256" || keys[0].Use != "sig" {
		t.Fatal("wrong key, purpose or header")
	}
	raw, err := sig.Verify(keys[0])
	mustM2(t, err)
	var c v1.AssertionClaims
	mustM2(t, jsonv2.Unmarshal(raw, &c, jsonv2.RejectUnknownMembers(true)))
	now := time.Now().Unix()
	if c.Sub != pilot || c.Iss != f.issuer || c.Aud != rpOrigin+"/oauth/token" || c.Target != v1.ReadTarget(rpOrigin) || !v1.ValidUUID(c.PlatformSID) || c.PlatformSID != out.PlatformSID || c.SubjectVersion != 7 || c.SubjectVersion != out.SubjectVersion || c.PolicyVersion < 1 || c.PolicyVersion != out.PolicyVersion || !v1.ValidJWTID(c.JTI) || c.Exp != out.ExpiresAt || c.Exp <= now || c.Iat > now || c.Exp-c.Iat > 60 {
		t.Fatal("invalid assertion or response binding")
	}
	return v2.AccessRequest{AccessRequest: v1.AccessRequest{Iss: c.Iss, Sub: c.Sub, Mode: "delegation", ApplicationID: "yaji", PlatformSID: c.PlatformSID, SubjectVersion: c.SubjectVersion, PolicyVersion: c.PolicyVersion}, Target: c.Target, Stage: "exchange", AssertionJTI: c.JTI}, h.KeyID
}

func (f *m2Stack) checkProof(t *testing.T, q v2.AccessRequest, active bool) int64 {
	t.Helper()
	var out v2.AccessResponse
	f.post(t, f.yaji, v2.AccessPath, "", q, &out, 200)
	if out.Active != active || out.CheckedAt < time.Now().Unix()-3 || out.CheckedAt > time.Now().Unix() {
		t.Fatal("wrong delegation status or freshness")
	}
	if active {
		if out.AccessRequest == nil || *out.AccessRequest != q || out.ExpiresAt <= out.CheckedAt {
			t.Fatal("missing delegation status bindings")
		}
	} else if out.AccessRequest != nil || out.ExpiresAt != 0 {
		t.Fatal("inactive status disclosed bindings")
	}
	return out.ExpiresAt
}

func (f *m2Stack) checkDB(t *testing.T, sql string, args ...any) {
	t.Helper()
	var ok bool
	mustM2(t, f.store.Pool.QueryRow(f.ctx, sql, args...).Scan(&ok))
	if !ok {
		t.Fatal("unexpected persisted authorization state")
	}
}

func TestM3DelegationLifecycle(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	login, in := f.interaction("ldap")
	first := f.issue(t, in)
	f.checkDB(t, `SELECT NOT EXISTS(SELECT FROM auth_requests) AND NOT EXISTS(SELECT FROM access_tokens)
 AND (SELECT count(*) FROM platform_sessions)=1 AND (SELECT count(*) FROM delegation_requests WHERE issued)=1`)
	exchange, kid := f.proof(t, first)
	if f.checkProof(t, exchange, true) != login.ExpiresAt {
		t.Fatal("unexpected login lifetime")
	}
	use := exchange
	use.Stage = "use"
	f.checkProof(t, use, true)
	// The RP must not be able to substitute a different issuer, session, jti
	// or newer version during an exchange or token use.
	for _, change := range []func(*v2.AccessRequest){
		func(q *v2.AccessRequest) { q.Iss = rpOrigin }, func(q *v2.AccessRequest) { q.PlatformSID = pilot },
		func(q *v2.AccessRequest) { q.AssertionJTI = rand.Text() }, func(q *v2.AccessRequest) { q.PolicyVersion++ }, func(q *v2.AccessRequest) { q.SubjectVersion++ },
	} {
		q := exchange
		change(&q)
		f.checkProof(t, q, false)
	}
	web := f.signIn(t, f.confirm(t, f.begin(t), login, rand.Text()), login)
	if web.PlatformSID != first.PlatformSID || web.PolicyVersion != first.PolicyVersion {
		t.Fatal("Web did not reuse the MCP login")
	}
	third := web
	third.Mode, third.PlatformSID = "subject", ""
	f.access(t, third, true)
	cfg, err := config.Load(false)
	mustM2(t, err)
	ring := keyring.NewDelegation(f.store.Pool, cfg.DelegationWrapKey)
	mustM2(t, ring.Rotate(f.ctx))
	next, newKid := f.proof(t, f.issue(t, in))
	if next.AssertionJTI == exchange.AssertionJTI || newKid == kid || next.PlatformSID != web.PlatformSID {
		t.Fatal("rotation changed session or reused proof")
	}
	f.proof(t, first)
	// The public OIDC key set never includes delegation keys.
	req, err := http.NewRequest("GET", f.issuer+"/keys", nil)
	mustM2(t, err)
	_, raw := m2Request(t, f.public, req, 200)
	var oidcKeys jose.JSONWebKeySet
	mustM2(t, json.Unmarshal(raw, &oidcKeys))
	if len(oidcKeys.Keys) != 1 || len(oidcKeys.Key(kid)) != 0 || len(oidcKeys.Key(newKid)) != 0 {
		t.Fatal("key families mixed")
	}
	// One unexchanged proof and one previously exchanged proof are invalidated.
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
	f.checkProof(t, next, false)
	f.checkProof(t, use, false)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	f.access(t, web, true)
	f.access(t, third, true)
	f.stop()
	f.start(t)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, true))
	f.checkProof(t, next, false)
	f.checkProof(t, use, false)
	fresh, current := f.proof(t, f.issue(t, in))
	if current != newKid || fresh.PlatformSID != web.PlatformSID || fresh.PolicyVersion != web.PolicyVersion {
		t.Fatal("restart or restore changed unrelated state")
	}
	f.checkProof(t, fresh, true)
	f.access(t, web, true)
	f.access(t, third, true)
	f.checkDB(t, `SELECT count(*)=2 AND count(DISTINCT kind)=2 AND NOT EXISTS(SELECT FROM identity_jobs)
 FROM audit_events WHERE kind IN ('delegation.revoked','delegation.restored') AND resource=$1 AND client_id='ai-cloud-yaji'`, in.Resource)
	// Token checks can outlive the assertion, never the token window.
	_, err = f.store.Pool.Exec(f.ctx, `UPDATE delegation_requests SET assertion_expiry=now()-interval '1 second' WHERE issued`)
	mustM2(t, err)
	f.checkProof(t, fresh, false)
	fresh.Stage = "use"
	f.checkProof(t, fresh, true)
	_, err = f.store.Pool.Exec(f.ctx, `UPDATE delegation_requests SET assertion_expiry=now()-interval '301 seconds' WHERE issued`)
	mustM2(t, err)
	f.checkProof(t, fresh, false)
	// Admission changes independently supersede old proofs. Removing a grant
	// must not erase a separate delegation ban.
	prior, _ := f.proof(t, f.issue(t, in))
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
	mustM2(t, f.store.RemoveGrant(f.ctx, "yaji", pilot))
	mustM2(t, f.store.Grant(f.ctx, "yaji", pilot))
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, true))
	after, _ := f.proof(t, f.issue(t, in))
	if after.PolicyVersion == prior.PolicyVersion {
		t.Fatal("stale admission version")
	}
	f.checkProof(t, prior, false)
	f.access(t, web, false)
	f.access(t, third, false)
}

func TestM3RoutesAndExpiry(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	login, in := f.interaction("local")
	req, err := http.NewRequest("POST", f.issuer+v1.DelegationPath, nil)
	mustM2(t, err)
	m2Request(t, f.public, req, 404)
	for _, c := range []*http.Client{f.cloud, f.yaji} {
		f.post(t, c, v1.DelegationPath, rand.Text(), in, nil, 403)
	}
	for _, path := range []string{confirmPath, accessPath, eventsPath, v2.KeysPath, v2.AccessPath} {
		f.post(t, f.gateway, path, rand.Text(), in, nil, 403)
	}
	f.post(t, f.cloud, v2.KeysPath, "", struct{}{}, nil, 403)
	f.post(t, f.gateway, v1.DelegationPath, "", in, nil, 400)
	data, _ := json.Marshal(in)
	for _, field := range []string{`"sub":"fake"`, `"login_sid":"duplicate"`, `"constraints":{}`, `"platform_sid":null`, `"Login_Sid":"duplicate"`, `"unknown":1`} {
		f.post(t, f.gateway, v1.DelegationPath, rand.Text(), json.RawMessage(`{`+field+`,`+string(data[1:])), nil, 400)
	}
	for _, change := range []func(*v1.DelegationRequest){
		func(q *v1.DelegationRequest) { q.Purpose = "reviewed_write" }, func(q *v1.DelegationRequest) { q.ClientID = "yaji-web" },
		func(q *v1.DelegationRequest) { q.Scope += " yaji:publish" }, func(q *v1.DelegationRequest) { q.Resource += "/" },
		func(q *v1.DelegationRequest) { q.Resource = "https://other.example.test/mcp" },
	} {
		q := in
		change(&q)
		f.post(t, f.gateway, v1.DelegationPath, rand.Text(), q, nil, 403)
	}
	other := login
	other.Sub = "00000000-0000-4000-8000-000000000022"
	other.LoginSID = rand.Text()
	f.sessions.Store(other.LoginSID, other)
	denied := in
	denied.LoginSID = other.LoginSID
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), denied, nil, 403)
	f.capability.Store(false)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 503)
	// M2 works while the RP lacks v2 capabilities. Web goes first here.
	web := f.signIn(t, f.confirm(t, f.begin(t), login, rand.Text()), login)
	f.capability.Store(true)
	f.unavailable.Store(true)
	key := rand.Text()
	f.post(t, f.gateway, v1.DelegationPath, key, in, nil, 503)
	f.unavailable.Store(false)
	f.post(t, f.gateway, v1.DelegationPath, key, in, nil, 409)
	login.ExpiresAt = time.Now().Unix() + 30
	f.sessions.Store(login.LoginSID, login)
	short := f.issue(t, in)
	if short.PlatformSID != web.PlatformSID || short.ExpiresAt != login.ExpiresAt {
		t.Fatal("Web-first lifetime or binding mismatch")
	}
	login.ExpiresAt += 300
	f.sessions.Store(login.LoginSID, login)
	if f.issue(t, in).ExpiresAt != short.ExpiresAt || f.access(t, web, true).ExpiresAt != short.ExpiresAt {
		t.Fatal("extended a shortened session")
	}
	q, _ := f.proof(t, short)
	f.post(t, f.yaji, accessPath, "", q, nil, 400)
	f.post(t, f.yaji, v2.AccessPath, "", web, nil, 400)
	f.unavailable.Store(true)
	f.post(t, f.yaji, v2.AccessPath, "", q, nil, 503)
	f.unavailable.Store(false)
	login.SubjectVersion++
	f.sessions.Store(login.LoginSID, login)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	f.checkProof(t, q, false)
	f.access(t, web, false)
}

func (f *m2Stack) asyncPost(t *testing.T, c *http.Client, path, key string, body any) <-chan *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	mustM2(t, err)
	req, err := http.NewRequest("POST", f.internal+path, bytes.NewReader(raw))
	mustM2(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-ID", rand.Text())
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	done := make(chan *http.Response, 1)
	go func() { res, _ := c.Do(req); done <- res }()
	return done
}

func TestM3ConcurrentFirstUse(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	login, in := f.interaction("unigate")
	a := f.begin(t)
	key := rand.Text()
	var pending []<-chan *http.Response
	for range 8 {
		pending = append(pending, f.asyncPost(t, f.gateway, v1.DelegationPath, key, in))
	}
	web := f.signIn(t, f.confirm(t, a, login, key), login) // same key, different caller and path
	issued := 0
	for _, wait := range pending {
		res := <-wait
		if res == nil {
			t.Fatal("concurrent request failed")
		}
		var result struct {
			v1.Delegation
			Error string `json:"error"`
		}
		mustM2(t, json.NewDecoder(res.Body).Decode(&result))
		res.Body.Close()
		if res.StatusCode == 200 && result.Assertion != "" && result.PlatformSID == web.PlatformSID {
			issued++
		} else if res.StatusCode != 409 || result.Error != "already_used" || result.Assertion != "" {
			t.Fatal("wrong concurrent outcome")
		}
	}
	if issued != 1 {
		t.Fatal("expected exactly one issuance")
	}
	f.checkDB(t, `SELECT (SELECT count(*) FROM platform_sessions)=1 AND (SELECT count(*) FROM login_references)=1
 AND (SELECT count(*) FROM delegation_requests WHERE issued)=1 AND (SELECT count(*) FROM audit_events WHERE kind='delegation.issued')=1`)
	// Deliberately discard the successful response body, then restart oiam.
	lost := rand.Text()
	res := <-f.asyncPost(t, f.gateway, v1.DelegationPath, lost, in)
	if res == nil || res.StatusCode != 200 {
		t.Fatal("missing response to discard")
	}
	res.Body.Close()
	f.stop()
	f.start(t)
	var problem map[string]string
	f.post(t, f.gateway, v1.DelegationPath, lost, in, &problem, 409)
	if problem["error"] != "already_used" {
		t.Fatal("retrieved lost response")
	}
	in.TurnID = rand.Text()
	f.post(t, f.gateway, v1.DelegationPath, lost, in, &problem, 409)
	if problem["error"] != "idempotency_conflict" {
		t.Fatal("did not reject changed request")
	}
	f.checkDB(t, `SELECT count(*)=2 AND bool_and(issued) FROM delegation_requests`)
	// Reuse of an expired and cleaned up source reference is impossible.
	_, err := f.store.Pool.Exec(f.ctx, `UPDATE platform_sessions SET expires_at=now()-interval '1 second'`)
	mustM2(t, err)
	mustM2(t, f.store.Cleanup(f.ctx))
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
}

// Park a real mTLS directory response after it has captured the old snapshot.
// A concurrent event must be able to commit while the request is in flight.
func (f *m2Stack) interleave(t *testing.T, client *http.Client, path string, in any, action func()) *http.Response {
	t.Helper()
	ready, release := make(chan struct{}), make(chan struct{})
	pause := func() {
		close(ready)
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	}
	f.beforeReply.Store(&pause)
	done := f.asyncPost(t, client, path, rand.Text(), in)
	select {
	case <-ready:
		func() {
			defer close(release)
			f.checkDB(t, `SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE application_name='oiam_m3_fixture' AND state='idle in transaction')`)
			action()
		}()
	case <-time.After(2 * time.Second):
		t.Fatal("status check did not reach directory")
	}
	res := <-done
	if res == nil {
		t.Fatal("interleaved request did not complete")
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func TestM3RevocationDuringLookup(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	_, base := f.interaction("local")
	proof, _ := f.proof(t, f.issue(t, base))
	proof.Stage = "use"
	// Revoke and restore *while* checking an old token. The live generation
	// check must run again even though the policy is enabled on return.
	res := f.interleave(t, f.yaji, v2.AccessPath, proof, func() {
		mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
		mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, true))
	})
	var out v2.AccessResponse
	mustM2(t, json.NewDecoder(res.Body).Decode(&out))
	if res.StatusCode != 200 || out.Active || out.CheckedAt == 0 {
		t.Fatal("stale token survived concurrent restore")
	}
	// A previously unseen login, a mapped login, a policy denial and a subject
	// suspension must each beat a stale, successful directory response.
	for _, kind := range []string{"unmapped", "mapped", "delegation", "subject"} {
		_, in := f.interaction("local")
		if kind == "mapped" || kind == "subject" {
			in = base
		}
		res := f.interleave(t, f.gateway, v1.DelegationPath, in, func() {
			if kind == "delegation" {
				mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
				return
			}
			event := v1.Event{EventID: rand.Text(), Iss: f.issuer, Sub: pilot, SubjectVersion: 7, OccurredAt: time.Now().Unix(), Type: "login.revoked", Reason: "logout", LoginSID: in.LoginSID}
			if kind == "subject" {
				event.Type, event.Reason, event.Status, event.SubjectVersion, event.LoginSID = "subject.changed", "suspended", "suspended", 8, ""
			}
			f.post(t, f.cloud, eventsPath, "", event, nil, 200)
		})
		var problem map[string]string
		mustM2(t, json.NewDecoder(res.Body).Decode(&problem))
		if res.StatusCode != 403 || len(problem) != 2 || (problem["error"] != "login_required" && problem["error"] != "access_denied") {
			t.Fatalf("stale lookup after %s revocation", kind)
		}
		if kind == "delegation" {
			mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, true))
		}
		if kind == "mapped" || kind == "delegation" {
			f.checkProof(t, proof, false)
			if kind == "delegation" {
				_, base = f.interaction("ldap")
				proof, _ = f.proof(t, f.issue(t, base))
			}
		}
	}
	f.checkProof(t, proof, false)
	f.checkDB(t, `SELECT count(*)=2 AND NOT EXISTS(SELECT FROM platform_sessions WHERE revoked_at IS NULL) FROM delegation_requests WHERE issued`)
}

func TestM3SigningFailureAndDisable(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	login, in := f.interaction("local")
	_, err := f.store.Pool.Exec(f.ctx, `UPDATE signing_keys SET private_box='damaged' WHERE purpose='delegation'`)
	mustM2(t, err)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 503)
	f.checkDB(t, `SELECT NOT EXISTS(SELECT FROM delegation_requests WHERE issued) AND NOT EXISTS(SELECT FROM platform_sessions)
 AND NOT EXISTS(SELECT FROM audit_events WHERE kind='delegation.issued')`)
	f.stop()
	f.start(t)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	f.post(t, f.yaji, v2.KeysPath, "", struct{}{}, nil, 403)
	web := f.signIn(t, f.confirm(t, f.begin(t), login, rand.Text()), login)
	f.stop()
	t.Setenv("OIAM_DELEGATION_ORIGIN", "")
	f.start(t)
	f.post(t, f.yaji, v2.KeysPath, "", struct{}{}, nil, 403)
	f.access(t, web, true)
	f.checkDB(t, `SELECT count(*)=1 FROM audit_events WHERE kind='delegation.key.created'`)
}

func TestM3DeviceAndPolicyIsolation(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	_, one := f.interaction("ldap")
	_, two := f.interaction("unigate")
	// A denial may precede any Web login, assertion or binding.
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), one, nil, 403)
	f.checkDB(t, "SELECT NOT EXISTS(SELECT FROM platform_sessions)")
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, true))
	a, _ := f.proof(t, f.issue(t, one))
	b, _ := f.proof(t, f.issue(t, two))
	if a.PlatformSID == b.PlatformSID {
		t.Fatal("distinct logins share a platform session")
	}
	swapped := a
	swapped.PlatformSID = b.PlatformSID
	f.checkProof(t, swapped, false)
	wrong := a
	wrong.Resource += "/"
	f.post(t, f.yaji, v2.AccessPath, "", wrong, nil, 403)
	wrong = a
	wrong.Stage = "session"
	f.post(t, f.yaji, v2.AccessPath, "", wrong, nil, 400)
	mustM2(t, f.store.RevokeSession(f.ctx, a.PlatformSID))
	f.checkProof(t, a, false)
	f.checkProof(t, b, true)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), one, nil, 403)
	mustM2(t, f.store.RemoveGrant(f.ctx, "yaji", pilot))
	mustM2(t, f.store.Grant(f.ctx, "yaji", pilot))
	fresh, _ := f.proof(t, f.issue(t, two))
	f.checkProof(t, b, false)
	f.checkProof(t, fresh, true)
	if fresh.PlatformSID != b.PlatformSID || fresh.PolicyVersion == b.PolicyVersion {
		t.Fatal("regrant lost login binding or reused policy")
	}
	_, three := f.interaction("local")
	c, _ := f.proof(t, f.issue(t, three))
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
	f.checkProof(t, fresh, false)
	f.checkProof(t, c, false)
	_, other := f.interaction("local")
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), other, nil, 403)
	mustM2(t, f.store.Cleanup(f.ctx))
	f.checkDB(t, "SELECT count(*)=7 AND count(jti_hash)=4 FROM delegation_requests")
}

func TestM3DeadlineDuringAdmissionGap(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	login, in := f.interaction("ldap")
	original, _ := f.proof(t, f.issue(t, in))
	// The first short snapshot arrives while an access check is in flight.
	login.ExpiresAt = time.Now().Unix() + 45
	f.sessions.Store(login.LoginSID, login)
	res := f.interleave(t, f.yaji, v2.AccessPath, original, func() {
		mustM2(t, f.store.RemoveGrant(f.ctx, "yaji", pilot))
	})
	var status v2.AccessResponse
	mustM2(t, json.NewDecoder(res.Body).Decode(&status))
	if res.StatusCode != 200 || status.Active || status.CheckedAt <= 0 {
		t.Fatal("removed grant authorized during lookup")
	}
	f.checkDB(t, "SELECT expires_at=$1 FROM platform_sessions WHERE id=$2", time.Unix(login.ExpiresAt, 0), original.PlatformSID)
	// The next two snapshots arrive with no admission. The existing session
	// must shrink for both rejected MCP and Web requests, with no new session.
	login.ExpiresAt -= 10
	f.sessions.Store(login.LoginSID, login)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	f.checkDB(t, "SELECT expires_at=$1 FROM platform_sessions WHERE id=$2", time.Unix(login.ExpiresAt, 0), original.PlatformSID)
	login.ExpiresAt -= 10
	f.sessions.Store(login.LoginSID, login)
	pending := f.begin(t)
	f.post(t, f.cloud, confirmPath, rand.Text(), pending.confirmation(login.LoginSID), nil, 403)
	_, other := f.interaction("local")
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), other, nil, 403)
	f.checkDB(t, "SELECT (SELECT count(*) FROM platform_sessions)=1 AND (SELECT count(*) FROM login_references)=1")
	deadline := login.ExpiresAt
	login.ExpiresAt += 600
	f.sessions.Store(login.LoginSID, login)
	mustM2(t, f.store.Grant(f.ctx, "yaji", pilot))
	fresh := f.issue(t, in)
	if fresh.PlatformSID != original.PlatformSID || fresh.ExpiresAt != deadline || fresh.PolicyVersion == original.PolicyVersion {
		t.Fatal("regrant extended an observed deadline or reused policy")
	}
	f.checkProof(t, original, false)
	q, _ := f.proof(t, fresh)
	if f.checkProof(t, q, true) != deadline {
		t.Fatal("status extended a shortened session")
	}
}

func TestM3RegisteredOriginRestart(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	login, in := f.interaction("unigate")
	q, _ := f.proof(t, f.issue(t, in))
	web := f.signIn(t, f.confirm(t, f.begin(t), login, rand.Text()), login)
	const other = "https://other.example.test"
	if f.store.SetDelegation(f.ctx, pilot, other, false) == nil {
		t.Fatal("wrong instance accepted by policy store")
	}
	f.stop()
	t.Setenv("OIAM_DELEGATION_ORIGIN", other)
	f.start(t)
	f.post(t, f.yaji, v2.KeysPath, "", struct{}{}, nil, 403)
	f.post(t, f.yaji, v2.AccessPath, "", q, nil, 403)
	in.Target = v1.ReadTarget(other)
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	f.access(t, web, true)
	f.checkDB(t, `SELECT delegation_resource=$1 AND NOT EXISTS(SELECT FROM delegation_policies WHERE resource<>$1)
 AND NOT EXISTS(SELECT FROM audit_events WHERE kind='delegation.revoked') FROM issuer_config`, q.Resource)
	f.stop()
	t.Setenv("OIAM_DELEGATION_ORIGIN", rpOrigin)
	f.start(t)
	f.checkProof(t, q, true)
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
	f.checkProof(t, q, false)
}
