package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v3"
)

// Only the issuer, signatures, JWKS and status calls are real. The two
// narrow draft handlers model the required checks on the RP side.
func TestM4DraftExchangePeer(t *testing.T) {
	f := newWrite(t, "local")
	f.policy(t, "draft", true)
	raw, err := os.ReadFile("../../contracts/m4.json")
	mustM2(t, err)
	var vectors struct {
		Exchange struct{ Request map[string]string }
		Flows    []struct {
			Steps []struct {
				Call struct {
					Name      string
					Arguments map[string]any
				}
				Receipt map[string]any
			}
		}
	}
	mustM2(t, json.Unmarshal(raw, &vectors))
	draft := vectors.Flows[0]
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	mustM2(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "gateway-example").WithType("JWT"))
	mustM2(t, err)
	type clientClaims struct {
		Iss     string `json:"iss"`
		Sub     string `json:"sub"`
		Aud     string `json:"aud"`
		Iat     int64  `json:"iat"`
		Exp     int64  `json:"exp"`
		JTI     string `json:"jti"`
		Profile string `json:"profile"`
		UserJTI string `json:"user_jti"`
	}
	clientProof := func(userJTI string, exp int64) string {
		data, err := json.Marshal(clientClaims{v1.DelegationClient, v1.DelegationClient, rpOrigin + "/oauth/token", time.Now().Unix(), exp, rand.Text(), v3.Profile, userJTI})
		mustM2(t, err)
		signed, err := signer.Sign(data)
		mustM2(t, err)
		compact, err := signed.CompactSerialize()
		mustM2(t, err)
		f.sensitive = append(f.sensitive, compact)
		return compact
	}
	type grant struct {
		access v3.AccessRequest
		until  int64
	}
	usedClients, usedUsers := map[string]bool{}, map[string]bool{}
	tokens := map[string]grant{}
	exchange := func(q v3.Request, out v3.Delegation, client string) string {
		form := url.Values{}
		for k, v := range vectors.Exchange.Request {
			form.Set(k, v)
		}
		form.Set("assertion", out.Assertion)
		form.Set("client_assertion", client)
		posted, err := url.ParseQuery(form.Encode())
		mustM2(t, err)
		if posted.Get("scope") != q.Scope || posted.Get("resource") != q.Resource || posted.Get("client_id") != q.ClientID {
			return ""
		}
		out.Assertion = posted.Get("assertion")
		access, _ := f.verify(t, q, out)
		sig, err := jose.ParseSignedCompact(posted.Get("client_assertion"), []jose.SignatureAlgorithm{jose.RS256})
		if err != nil || sig.Signatures[0].Protected.KeyID != "gateway-example" {
			return ""
		}
		data, err := sig.Verify(&key.PublicKey)
		if err != nil {
			return ""
		}
		var c clientClaims
		now := time.Now().Unix()
		if json.Unmarshal(data, &c) != nil || c.Iss != q.ClientID || c.Sub != c.Iss || c.Profile != v3.Profile || c.Aud != rpOrigin+"/oauth/token" || c.Iat > now+2 || c.Exp <= now || c.Exp <= c.Iat || c.Exp > out.ExpiresAt || c.Exp > c.Iat+60 || !v1.ValidJWTID(c.JTI) || c.UserJTI != access.AssertionJTI || c.JTI == c.UserJTI || usedClients[c.JTI] || usedUsers[c.UserJTI] {
			return ""
		}
		var status v3.AccessResponse
		f.post(t, f.yaji, v3.AccessPath, "", access, &status, 200)
		if !status.Active || status.AccessRequest == nil || *status.AccessRequest != access || status.ExpiresAt <= now {
			return ""
		}
		usedClients[c.JTI], usedUsers[c.UserJTI] = true, true
		access.Stage = "use"
		token := rand.Text()
		tokens[token] = grant{access, min(now+60, c.Exp, status.ExpiresAt)}
		f.sensitive = append(f.sensitive, token)
		return token
	}
	receipts := map[string]map[string]any{}
	var work map[string]any
	call := func(token, name string, args map[string]any) bool {
		g, ok := tokens[token]
		if !ok || g.until <= time.Now().Unix() {
			return false
		}
		var status v3.AccessResponse
		f.post(t, f.yaji, v3.AccessPath, "", g.access, &status, 200)
		if !status.Active || status.AccessRequest == nil || *status.AccessRequest != g.access {
			return false
		}
		c := g.access.Constraints
		if args["idempotency_key"] != c.Key {
			return false
		}
		payload := map[string]any{}
		for k, v := range args {
			if k != "idempotency_key" {
				payload[k] = v
			}
		}
		switch c.Operation {
		case "draft.create":
			if name != "yaji_create_work" || payload["kind"] != "doc" || payload["allowFork"] != false || v3.Hash(payload) != c.Target.Intent || v3.Hash(map[string]any{"intent": c.Target.Intent, "visibility": "private"}) != c.Snapshot.Basis {
				return false
			}
			work = payload
			receipts[c.Key] = draft.Steps[0].Receipt
		case "draft.version":
			parent := receipts[v3.Key(c.DecisionID, "draft.create")]
			if name != "yaji_create_version" || parent["operationId"] != c.Target.OperationID || parent["work_id"] != c.Target.WorkID || args["workId"] != c.Target.WorkID || payload["publish"] != false {
				return false
			}
			delete(payload, "workId")
			if v3.Hash(map[string]any{"work": work, "version": payload}) != c.Snapshot.Payload {
				return false
			}
			receipts[c.Key] = draft.Steps[1].Receipt
		default:
			return false
		}
		return true
	}
	review, steps := f.beginWrite(t, "draft")
	if len(tokens) != 0 || len(receipts) != 0 {
		t.Fatal("preview had a side effect")
	}
	for i, step := range steps {
		f.confirmWrite(review, step)
		out := f.sign(t, step)
		access, _ := f.verify(t, step, out)
		proof := clientProof(access.AssertionJTI, out.ExpiresAt)
		if exchange(step, out, clientProof(rand.Text(), out.ExpiresAt)) != "" {
			t.Fatal("substitution")
		}
		token := exchange(step, out, proof)
		if token == "" || exchange(step, out, proof) != "" || exchange(step, out, clientProof(access.AssertionJTI, out.ExpiresAt)) != "" {
			t.Fatal("proof reuse")
		}
		tool := draft.Steps[i].Call
		tool.Arguments["idempotency_key"] = step.Constraints.Key
		tool.Arguments["publish"] = true
		if call(token, tool.Name, tool.Arguments) || call(token, "yaji_publish_version", tool.Arguments) {
			t.Fatal("unreviewed release")
		}
		if i == 0 {
			delete(tool.Arguments, "publish")
		} else {
			tool.Arguments["publish"] = false
		}
		if !call(token, tool.Name, tool.Arguments) {
			t.Fatal("draft failed")
		}
		// Lose the result and look up its original business key, never resubmit.
		if receipts[step.Constraints.Key]["operationId"] == nil || len(receipts) != i+1 {
			t.Fatal("ambiguous draft receipt")
		}
		if i == 0 {
			f.peers.receipts.Store(v3.Receipt{Iss: f.issuer, Sub: pilot, ClientID: step.ClientID, Resource: step.Resource, PreviousKey: step.Constraints.Key, Constraints: steps[1].Constraints}, true)
		}
		if i == 1 {
			f.policy(t, "draft", false)
			if call(token, tool.Name, tool.Arguments) {
				t.Fatal("revoked write token accepted")
			}
		}
	}
}
