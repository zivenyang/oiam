package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
)

// A narrow, in-memory gateway and RP substitute. Only oiam, its mTLS calls,
// signatures, Web exchange and PostgreSQL state are under test here.
func TestM3ExchangePeer(t *testing.T) {
	f := newStack(t, testRelay, testCallback, rpOrigin)
	raw, err := os.ReadFile("../../contracts/m3.json")
	mustM2(t, err)
	var example struct {
		Delegations struct{ Request v1.DelegationRequest }
		Exchange    struct{ Request map[string]string }
		Tools       []struct {
			Name      string
			Arguments map[string]any
		}
	}
	mustM2(t, json.Unmarshal(raw, &example))
	login, _ := f.interaction("unigate")
	in := example.Delegations.Request
	in.LoginSID = login.LoginSID
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	mustM2(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: clientKey}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "gateway-example"))
	mustM2(t, err)
	clientProof := func() string {
		now := time.Now().Unix()
		payload, err := json.Marshal(map[string]any{"iss": in.ClientID, "sub": in.ClientID, "aud": rpOrigin + "/oauth/token", "iat": now, "exp": now + 60, "jti": rand.Text()})
		mustM2(t, err)
		signed, err := signer.Sign(payload)
		mustM2(t, err)
		compact, err := signed.CompactSerialize()
		mustM2(t, err)
		f.sensitive = append(f.sensitive, compact)
		return compact
	}
	type identity struct{ issuer, sub string }
	members := map[identity]string{}
	resolve := func(id identity) string {
		if members[id] == "" {
			members[id] = rand.Text()
		}
		return members[id]
	}
	type grant struct {
		check  v2.AccessRequest
		member string
		until  int64
	}
	tokens := map[string]grant{}
	usedClient, usedUser := map[string]bool{}, map[string]bool{}
	exchange := func(assertion v1.Delegation, proof string) string {
		form := url.Values{}
		for name, value := range example.Exchange.Request {
			form.Set(name, value)
		}
		form.Set("assertion", assertion.Assertion)
		form.Set("client_assertion", proof)
		posted, err := url.ParseQuery(form.Encode())
		mustM2(t, err)
		if posted.Get("client_id") != in.ClientID || posted.Get("resource") != in.Resource || posted.Get("scope") != in.Scope {
			return ""
		}
		sig, err := jose.ParseSignedCompact(posted.Get("client_assertion"), []jose.SignatureAlgorithm{jose.RS256})
		if err != nil || sig.Signatures[0].Protected.KeyID != "gateway-example" {
			return ""
		}
		data, err := sig.Verify(&clientKey.PublicKey)
		if err != nil {
			return ""
		}
		var c struct {
			Iss, Sub, Aud, JTI string
			Iat, Exp           int64
		}
		now := time.Now().Unix()
		if json.Unmarshal(data, &c) != nil || c.Iss != in.ClientID || c.Sub != c.Iss || c.Aud != rpOrigin+"/oauth/token" || c.Exp <= now || c.Iat > now+2 || c.Exp-c.Iat > 60 || !v1.ValidJWTID(c.JTI) || usedClient[c.JTI] {
			return ""
		}
		assertion.Assertion = posted.Get("assertion")
		q, _ := f.proof(t, assertion)
		if usedUser[q.AssertionJTI] || q.AssertionJTI == c.JTI {
			return ""
		}
		var status v2.AccessResponse
		f.post(t, f.yaji, v2.AccessPath, "", q, &status, 200)
		if !status.Active || status.AccessRequest == nil || *status.AccessRequest != q || status.ExpiresAt <= now {
			return ""
		}
		usedClient[c.JTI], usedUser[q.AssertionJTI] = true, true
		q.Stage = "use"
		token := rand.Text()
		tokens[token] = grant{q, resolve(identity{q.Iss, q.Sub}), min(now+300, status.ExpiresAt)}
		f.sensitive = append(f.sensitive, token)
		return token
	}
	// Synthetic data include a different member's private work. Only the two
	// allowlisted calls enter this fixture, with no business initialization.
	works := map[string][]string{"other-member": {"private"}}
	cursor := regexp.MustCompile("^[A-Za-z0-9_-]+$")
	call := func(token, name string, args map[string]any) []string {
		g, ok := tokens[token]
		if !ok || g.until <= time.Now().Unix() {
			return nil
		}
		var status v2.AccessResponse
		f.post(t, f.yaji, v2.AccessPath, "", g.check, &status, 200)
		if !status.Active || status.AccessRequest == nil || *status.AccessRequest != g.check || args == nil {
			return nil
		}
		switch name {
		case "yaji_whoami":
			if len(args) == 0 {
				return []string{g.member}
			}
		case "yaji_list_my_works":
			limit := 50
			for key, v := range args {
				switch key {
				case "limit":
					n, ok := v.(float64)
					if !ok || math.Trunc(n) != n || n < 1 || n > 100 {
						return nil
					}
					limit = int(n)
				case "cursor":
					value, ok := v.(string)
					if !ok || len(value) > 1024 || !cursor.MatchString(value) {
						return nil
					}
				default:
					return nil
				}
			}
			rows := works[g.member]
			return append([]string{}, rows[:min(limit, len(rows))]...)
		}
		return nil
	}
	if len(example.Tools) != 2 {
		t.Fatal("wrong tool set")
	}
	who, list := example.Tools[0].Name, example.Tools[1].Name
	empty := map[string]any{}
	first, client := f.issue(t, in), clientProof()
	token := exchange(first, client)
	pending := f.issue(t, in)
	if token == "" || exchange(first, clientProof()) != "" || exchange(pending, client) != "" {
		t.Fatal("exchange or replay decision failed")
	}
	me := call(token, who, empty)
	if len(me) != 1 || me[0] != tokens[token].member {
		t.Fatal("member mismatch")
	}
	if got := call(token, list, example.Tools[1].Arguments); got == nil || len(got) != 0 {
		t.Fatal("fixture page failed")
	}
	if got := call(token, list, empty); got == nil || len(got) != 0 {
		t.Fatal("new member must receive an empty list")
	}
	works[me[0]] = []string{"synthetic-work"}
	if !slices.Equal(call(token, list, empty), works[me[0]]) || call(token, list, map[string]any{"author": "other-member"}) != nil || call(token, "yaji_mark_notification_read", empty) != nil {
		t.Fatal("unexpected fixture tool access")
	}
	web := f.signIn(t, f.confirm(t, f.begin(t), login, rand.Text()), login)
	if resolve(identity{web.Iss, web.Sub}) != me[0] || len(members) != 1 || web.PlatformSID != first.PlatformSID {
		t.Fatal("Web and MCP identities differ")
	}
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, false))
	if exchange(pending, clientProof()) != "" || call(token, list, empty) != nil {
		t.Fatal("revoked proof or token accepted")
	}
	mustM2(t, f.store.SetDelegation(f.ctx, pilot, rpOrigin, true))
	restored := exchange(f.issue(t, in), clientProof())
	if exchange(pending, clientProof()) != "" || call(token, who, empty) != nil || restored == "" {
		t.Fatal("restore did not isolate old credentials")
	}
	// A later browser logout must find the binding created before any cookie.
	req, err := http.NewRequest("POST", f.issuer+"/logout", nil)
	mustM2(t, err)
	req.Header.Set("Origin", f.issuer)
	m2Request(t, f.browser, req, 204)
	if call(restored, who, empty) != nil {
		t.Fatal("browser logout did not revoke MCP session")
	}
	f.post(t, f.gateway, v1.DelegationPath, rand.Text(), in, nil, 403)
	third := web
	third.Mode, third.PlatformSID = "subject", ""
	f.access(t, third, true)
}
