package main

import (
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
	"github.com/zivenyang/oiam/internal/v3"
)

// Synthetic authorities with separately recorded decisions and receipts.
// An unknown request never receives a positive echo.
type writePeers struct {
	issuer                      string
	decisions, receipts         sync.Map
	legacy, badHash, slow, down atomic.Bool
	cacheable                   atomic.Bool
	clockOffset                 atomic.Int64
	beforeDecision              atomic.Pointer[func()]
}

func (p *writePeers) answer(w http.ResponseWriter, in any, active bool) {
	out := map[string]any{"active": active, "checked_at": time.Now().Unix() + p.clockOffset.Load()}
	if p.cacheable.Load() {
		w.Header().Set("Cache-Control", "public")
	}
	if active {
		out["request_hash"] = v3.Hash(in)
	}
	if p.badHash.Load() {
		out["request_hash"] = strings.Repeat("0", 64)
	}
	json.NewEncoder(w).Encode(out)
}

func (p *writePeers) auth(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != v3.DecisionPath {
		return false
	}
	if p.slow.Load() {
		select {
		case <-r.Context().Done():
		case <-time.After(1500 * time.Millisecond):
		}
		return true
	}
	var q v3.Decision
	if json.NewDecoder(r.Body).Decode(&q) != nil {
		w.WriteHeader(400)
		return true
	}
	stage := q.Stage
	q.Stage = ""
	_, ok := p.decisions.Load(q)
	q.Stage = stage
	if fn := p.beforeDecision.Swap(nil); fn != nil {
		(*fn)()
	}
	p.answer(w, q, ok && (stage == "issue" || stage == "exchange" || stage == "use") && q.Deadline > time.Now().Unix())
	return true
}

func (p *writePeers) rp(w http.ResponseWriter, r *http.Request) bool {
	if p.down.Load() {
		w.WriteHeader(503)
		return true
	}
	switch r.URL.Path {
	case v3.CapabilityPath:
		var q v3.Capability
		if json.NewDecoder(r.Body).Decode(&q) != nil || q.Iss != p.issuer || q.ClientID != v1.DelegationClient || q.Resource != rpOrigin+"/mcp" || q.Profile != v3.Profile || q.Scope != (v3.Selection{Operation: q.Operation}).Scope() {
			w.WriteHeader(403)
			return true
		}
		if p.legacy.Load() {
			q.Profile = v2.Profile
		}
		json.NewEncoder(w).Encode(q)
	case v3.ReceiptPath:
		var q v3.Receipt
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			w.WriteHeader(400)
			return true
		}
		_, ok := p.receipts.Load(q)
		p.answer(w, q, ok)
	default:
		return false
	}
	return true
}

type writeFixture struct {
	*m2Stack
	peers *writePeers
	login v1.Session
	read  v1.DelegationRequest
	open  v3.ContextRequest
	flows map[string][]v3.Constraints
	order []string
}

func newWrite(t *testing.T, method string) *writeFixture {
	t.Helper()
	f := &writeFixture{m2Stack: newStack(t, testRelay, testCallback, rpOrigin), flows: map[string][]v3.Constraints{}}
	f.peers = &writePeers{issuer: f.issuer}
	f.writes.Store(f.peers)
	raw, err := os.ReadFile("../../contracts/m4.json")
	mustM2(t, err)
	var examples struct {
		Open  struct{ Request v3.ContextRequest } `json:"review-context"`
		Flows []struct {
			Name  string
			Steps []struct{ Constraints v3.Constraints }
		}
	}
	mustM2(t, json.Unmarshal(raw, &examples))
	for _, flow := range examples.Flows {
		f.order = append(f.order, flow.Name)
		for _, step := range flow.Steps {
			f.flows[flow.Name] = append(f.flows[flow.Name], step.Constraints)
		}
	}
	f.login, f.read = f.interaction(method)
	f.open = examples.Open.Request
	f.open.Interaction = v3.Interaction{LoginSID: f.read.LoginSID, WorkspaceID: f.read.WorkspaceID, ConversationID: f.read.ConversationID, TurnID: f.read.TurnID}
	return f
}

func (f *writeFixture) policy(t *testing.T, family string, on bool) {
	t.Helper()
	mustM2(t, f.store.SetWrite(f.ctx, pilot, rpOrigin, family, on))
}

func (f *writeFixture) beginWrite(t *testing.T, flow string) (v3.Review, []v3.Request) {
	t.Helper()
	open := f.open
	open.Selection = f.flows[flow][0].Selection
	var review v3.Review
	f.post(t, f.gateway, v3.ContextPath, "", open, &review, 200)
	if review.Iss != f.issuer || review.Sub != pilot || !review.Versions.Valid() || !v1.ValidJWTID(review.DecisionID) || review.Deadline > time.Now().Unix()+300 || review.Deadline > f.login.ExpiresAt {
		t.Fatal("invalid context")
	}
	f.sensitive = append(f.sensitive, review.DecisionID)
	var facts v3.ReviewResponse
	f.post(t, f.yaji, v3.ReviewPath, "", v3.ReviewRequest{DecisionID: review.DecisionID, Selection: open.Selection}, &facts, 200)
	if !facts.Active || facts.Review == nil || *facts.Review != review {
		t.Fatal("preview binding mismatch")
	}
	var requests []v3.Request
	for _, c := range f.flows[flow] {
		c.DecisionID = review.DecisionID
		c.Key = v3.Key(review.DecisionID, c.Operation)
		target := v1.Target{ClientID: open.ClientID, Resource: open.Resource, Purpose: v3.Purpose, Scope: c.Scope()}
		requests = append(requests, v3.Request{Interaction: open.Interaction, Target: target, Binding: v3.Binding{Versions: review.Versions, Constraints: c}})
	}
	return review, requests
}

func (f *writeFixture) confirmWrite(review v3.Review, q v3.Request) v3.Decision {
	d := v3.Decision{Actor: review.Actor, Target: q.Target, Binding: q.Binding, InteractionHash: q.Interaction.Hash()}
	f.peers.decisions.Store(d, true)
	return d
}

func (f *writeFixture) sign(t *testing.T, q v3.Request) v3.Delegation {
	t.Helper()
	key := rand.Text()
	var out v3.Delegation
	f.post(t, f.gateway, v3.DelegationPath, key, q, &out, 200)
	f.sensitive = append(f.sensitive, key, out.Assertion, q.Constraints.Key)
	return out
}

func (f *writeFixture) verify(t *testing.T, q v3.Request, out v3.Delegation) (v3.AccessRequest, string) {
	t.Helper()
	var set jose.JSONWebKeySet
	f.post(t, f.yaji, v2.KeysPath, "", struct{}{}, &set, 200)
	proof, err := jose.ParseSignedCompact(out.Assertion, []jose.SignatureAlgorithm{jose.RS256})
	mustM2(t, err)
	header := proof.Signatures[0].Protected
	keys := set.Key(header.KeyID)
	if len(keys) != 1 || !keys[0].IsPublic() || header.ExtraHeaders["typ"] != "JWT" {
		t.Fatal("unexpected signing key")
	}
	b, err := proof.Verify(keys[0])
	mustM2(t, err)
	var c v3.Claims
	mustM2(t, jsonv2.Unmarshal(b, &c, jsonv2.RejectUnknownMembers(true)))
	if c.Iss != f.issuer || c.Sub != pilot || c.Aud != rpOrigin+"/oauth/token" || c.Profile != v3.Profile || c.Target != q.Target || c.Binding != q.Binding || c.Versions != out.Versions || c.SubjectVersion != out.SubjectVersion || c.PolicyVersion != out.PolicyVersion || c.PlatformSID != out.PlatformSID || c.Exp != out.ExpiresAt || c.Exp <= time.Now().Unix() || c.Exp > c.Deadline || c.Exp > c.Iat+60 || !v1.ValidJWTID(c.JTI) {
		t.Fatal("invalid reviewed proof")
	}
	return v3.AccessRequest{AccessRequest: v2.AccessRequest{AccessRequest: v1.AccessRequest{Iss: c.Iss, Sub: c.Sub, PlatformSID: c.PlatformSID, SubjectVersion: c.SubjectVersion, PolicyVersion: c.PolicyVersion, ApplicationID: "yaji", Mode: "delegation"}, Target: c.Target, AssertionJTI: c.JTI, Stage: "exchange"}, Binding: c.Binding}, header.KeyID
}

func (f *writeFixture) accessWrite(t *testing.T, q v3.AccessRequest, active bool) {
	t.Helper()
	var out v3.AccessResponse
	f.post(t, f.yaji, v3.AccessPath, "", q, &out, 200)
	if out.Active != active || out.CheckedAt < time.Now().Unix()-3 {
		t.Fatal("wrong write status")
	}
	if active {
		if out.AccessRequest == nil || *out.AccessRequest != q || out.ExpiresAt <= out.CheckedAt || out.ExpiresAt > q.Deadline || out.ExpiresAt > time.Now().Unix()+60 {
			t.Fatal("invalid status binding")
		}
	} else if out.AccessRequest != nil || out.ExpiresAt != 0 {
		t.Fatal("inactive binding disclosed")
	}
}

func TestM4ReviewedFlows(t *testing.T) {
	f := newWrite(t, "local")
	f.post(t, f.gateway, v3.ContextPath, "", f.open, nil, 403)
	f.policy(t, "draft", true)
	f.post(t, f.cloud, v3.ContextPath, "", f.open, nil, 403)
	var sid string
	count := 0
	for _, flow := range f.order {
		family := f.flows[flow][0].Family()
		f.policy(t, family, true)
		review, steps := f.beginWrite(t, flow)
		if sid == "" {
			sid = review.PlatformSID
			f.checkDB(t, `SELECT NOT EXISTS(SELECT FROM delegation_requests WHERE issued) AND NOT EXISTS(SELECT FROM auth_requests)`)
		}
		if review.PlatformSID != sid {
			t.Fatal("platform session split")
		}
		if len(steps) > 1 {
			f.post(t, f.gateway, v3.DelegationPath, rand.Text(), steps[1], nil, 403)
		}
		for i, step := range steps {
			count++
			f.post(t, f.gateway, v3.DelegationPath, rand.Text(), step, nil, 403)
			decision := f.confirmWrite(review, step)
			if i > 0 {
				f.post(t, f.gateway, v3.DelegationPath, rand.Text(), step, nil, 403)
				receipt := v3.Receipt{Iss: f.issuer, Sub: pilot, ClientID: step.ClientID, Resource: step.Resource, PreviousKey: steps[0].Constraints.Key, Constraints: step.Constraints}
				f.peers.receipts.Store(receipt, true)
				wrong := step
				wrong.Constraints.Target.OperationID = "op_unrelated"
				f.confirmWrite(review, wrong)
				f.post(t, f.gateway, v3.DelegationPath, rand.Text(), wrong, nil, 403)
			}
			access, _ := f.verify(t, step, f.sign(t, step))
			f.accessWrite(t, access, true)
			access.Stage = "use"
			f.accessWrite(t, access, true)
			wrong := access
			wrong.Constraints.Snapshot.Payload = strings.Repeat("f", 64)
			f.accessWrite(t, wrong, false)
			wrong = access
			wrong.WriteGeneration++
			f.accessWrite(t, wrong, false)
			read := access.AccessRequest
			read.Target = v1.ReadTarget(rpOrigin)
			f.checkProof(t, read, false)
			f.peers.decisions.Delete(decision)
			f.accessWrite(t, access, false)
		}
	}
	web := f.signIn(t, f.confirm(t, f.begin(t), f.login, rand.Text()), f.login)
	if web.PlatformSID != sid || f.issue(t, f.read).PlatformSID != sid {
		t.Fatal("M2/M3/M4 split")
	}
	f.checkDB(t, `SELECT (SELECT count(*) FROM write_steps)=$1 AND (SELECT count(*) FROM audit_events WHERE kind='delegation.write.issued' AND constraints_hash IS NOT NULL)=$1`, count)
}

func TestM4AdminAndRestart(t *testing.T) {
	f := newWrite(t, "ldap")
	cli := filepath.Join(t.TempDir(), "oiam-admin")
	mustM2(t, exec.Command("go", "build", "-mod=readonly", "-o", cli, "../oiam-admin").Run())
	admin := func(ok bool, args ...string) {
		t.Helper()
		err := exec.Command(cli, args...).Run()
		if (err == nil) != ok {
			t.Fatalf("unexpected CLI result for %s", args[0])
		}
	}
	admin(false, "enable-write", pilot, "all")
	admin(true, "enable-write", pilot, "draft")
	admin(true, "enable-write", pilot, "draft")
	review, steps := f.beginWrite(t, "draft")
	q := steps[0]
	f.confirmWrite(review, q)
	first := f.sign(t, q)
	admin(true, "rotate-delegation")
	access, kid := f.verify(t, q, first)
	other, kid2 := f.verify(t, q, f.sign(t, q))
	if kid == kid2 || access.AssertionJTI == other.AssertionJTI {
		t.Fatal("rotation failed")
	}
	f.accessWrite(t, access, true)
	access.Stage = "use"
	read, _ := f.proof(t, f.issue(t, f.read))
	admin(true, "revoke-write", pilot, "draft")
	f.accessWrite(t, access, false)
	f.checkProof(t, read, true)
	f.post(t, f.gateway, v3.ContextPath, "", f.open, nil, 403)
	f.stop()
	f.start(t)
	f.post(t, f.gateway, v3.ContextPath, "", f.open, nil, 403)
	admin(true, "enable-write", pilot, "draft")
	f.accessWrite(t, access, false)
	f.accessWrite(t, other, false)
	f.post(t, f.gateway, v3.DelegationPath, rand.Text(), q, nil, 403)
	f.checkDB(t, `SELECT generation=4 AND enabled FROM write_policies WHERE family='draft'`)
	for _, action := range []string{"revoke-write", "revoke-delegation", "remove-grant", "restart"} {
		r, req := f.beginWrite(t, "draft")
		f.confirmWrite(r, req[0])
		a, _ := f.verify(t, req[0], f.sign(t, req[0]))
		switch action {
		case "revoke-write":
			admin(true, action, pilot, "draft")
			admin(true, "enable-write", pilot, "draft")
		case "revoke-delegation":
			admin(true, action, pilot)
			admin(false, "enable-write", pilot, "community")
			f.checkProof(t, read, false)
			admin(true, "restore-delegation", pilot)
		case "remove-grant":
			admin(true, action, "yaji", pilot)
			admin(true, "grant", "yaji", pilot)
		case "restart":
			f.stop()
			f.start(t)
		}
		f.accessWrite(t, a, false)
		a.Stage = "use"
		f.accessWrite(t, a, false)
		f.post(t, f.gateway, v3.DelegationPath, rand.Text(), req[0], nil, 403)
	}
}
