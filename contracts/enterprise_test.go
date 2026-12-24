package contracts_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

// Independent, web-only test OP. Two synthetic relying parties share a browser
// cookie, but receive different pairwise subjects and no platform claims.
func TestEnterpriseOIDC(t *testing.T) {
	v := vectors(t)
	enterprise := v["enterprise"]
	subjects := map[string]any{"cloud": enterprise["cloud_sub"], "works": enterprise["yaji_sub"]}
	k := key(t)
	secret, session := rand.Text(), rand.Text()
	const base = "/org/blue"
	var issuer string
	type pending struct{ client, redirect, nonce, challenge string }
	var mu sync.Mutex
	codes := map[string]pending{}
	signins := 0
	op := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case base + "/.well-known/openid-configuration":
			enc.Encode(object{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"response_types_supported":              []string{"code"}, "subject_types_supported": []string{"pairwise"},
				"code_challenge_methods_supported": []string{"S256"}})
		case base + "/keys":
			enc.Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, Use: "sig", Algorithm: "RS256", KeyID: "web"}}})
		case base + "/authorize":
			q := r.URL.Query()
			p := pending{q.Get("client_id"), q.Get("redirect_uri"), q.Get("nonce"), q.Get("code_challenge")}
			if r.Method != "GET" || subjects[p.client] == nil || p.redirect != "https://"+p.client+".example.test/cb" ||
				p.nonce == "" || q.Get("state") == "" || q.Get("response_type") != "code" || q.Get("scope") != "openid" ||
				p.challenge == "" || q.Get("code_challenge_method") != "S256" {
				w.WriteHeader(400)
				return
			}
			if c, err := r.Cookie("session"); err != nil || c.Value != session {
				signins++
				http.SetCookie(w, &http.Cookie{Name: "session", Value: session, Path: base, HttpOnly: true, Secure: true})
			}
			code := rand.Text()
			codes[code] = p
			cb, _ := url.Parse(p.redirect)
			cb.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
			http.Redirect(w, r, cb.String(), 302)
		case base + "/token":
			code := r.PostFormValue("code")
			p, ok := codes[code]
			delete(codes, code)
			id, auth, basic := r.BasicAuth()
			if !ok || r.Method != "POST" || !basic || auth != secret || id != p.client ||
				r.PostFormValue("grant_type") != "authorization_code" || p.redirect != r.PostFormValue("redirect_uri") ||
				oauth2.S256ChallengeFromVerifier(r.PostFormValue("code_verifier")) != p.challenge {
				w.WriteHeader(400)
				enc.Encode(object{"error": "invalid_grant"})
				return
			}
			now := time.Now().Unix()
			token := sign(t, k, "web", object{"iss": issuer, "aud": id, "sub": subjects[id],
				"iat": now, "exp": now + 60, "nonce": p.nonce})
			enc.Encode(object{"id_token": token, "access_token": rand.Text(), "token_type": "Bearer", "expires_in": 60})
		default:
			w.WriteHeader(404)
		}
	}))
	op.StartTLS()
	defer op.Close()
	issuer = op.URL + base
	client := op.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx := oidc.ClientContext(t.Context(), client)
	provider, err := oidc.NewProvider(ctx, issuer)
	must(t, err)
	browser := *client
	browser.Jar, err = cookiejar.New(nil)
	must(t, err)
	for _, id := range []string{"cloud", "works"} {
		cfg := oauth2.Config{ClientID: id, ClientSecret: secret, Endpoint: provider.Endpoint(),
			Scopes: []string{"openid"}, RedirectURL: "https://" + id + ".example.test/cb"}
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
		start := func(redirect string, want int) (string, string, string) {
			cfg := cfg
			cfg.RedirectURL = redirect
			state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
			resp, err := browser.Get(cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
			must(t, err)
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatal("unexpected authorization result")
			}
			if want != 302 {
				return "", "", ""
			}
			cb, err := resp.Location()
			must(t, err)
			q := cb.Query()
			cb.RawQuery = ""
			if cb.String() != redirect || len(q["state"]) != 1 || q.Get("state") != state || len(q["code"]) != 1 {
				t.Fatal("callback binding")
			}
			return q.Get("code"), nonce, verifier
		}
		start(cfg.RedirectURL+"/", 400)
		bad, _, _ := start(cfg.RedirectURL, 302)
		if _, err := cfg.Exchange(ctx, bad, oauth2.VerifierOption(oauth2.GenerateVerifier())); err == nil {
			t.Fatal("wrong PKCE accepted")
		}
		code, nonce, verifier := start(cfg.RedirectURL, 302)
		tokens, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
		must(t, err)
		if _, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier)); err == nil {
			t.Fatal("code not consumed")
		}
		raw, _ := tokens.Extra("id_token").(string)
		check := provider.Verifier(&oidc.Config{ClientID: id, SupportedSigningAlgs: []string{oidc.RS256}})
		token, err := check.Verify(ctx, raw)
		must(t, err)
		if token.Subject != subjects[id] || token.Nonce != nonce || token.Issuer != issuer || token.IssuedAt.After(time.Now()) {
			t.Fatal("OIDC binding")
		}
		if _, err := provider.Verifier(&oidc.Config{ClientID: "other"}).Verify(ctx, raw); err == nil {
			t.Fatal("foreign audience accepted")
		}
		if verifies(raw, &k.PublicKey, "web", v["user"]) {
			t.Fatal("unexpected grant claims")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if signins != 1 || subjects["cloud"] == subjects["works"] || enterprise["delegation"] != false {
		t.Fatal("expected one web login, distinct subjects and no delegation")
	}
}

// A web session cannot authorize MCP. An administrator may separately register
// a bilateral client, in which case both external identities need verified links.
func TestEnterpriseTrust(t *testing.T) {
	v := vectors(t)
	op, grant := v["enterprise"], v["user"]
	type identity struct{ issuer, sub any }
	cloud := identity{op["issuer"], op["cloud_sub"]}
	web := identity{op["issuer"], op["yaji_sub"]}
	source := identity{grant["iss"], grant["sub"]}
	links := map[identity]string{web: "member"}
	allowed := func(trusted bool, credentials identity) bool {
		return trusted && credentials == source && links[source] != "" && links[source] == links[web]
	}
	if allowed(true, source) || links[cloud] != "" {
		t.Fatal("pairwise subjects silently linked")
	}
	links[source] = "other"
	if allowed(true, source) {
		t.Fatal("conflicting member accepted")
	}
	links[source] = "member" // simulate a verified link
	if allowed(false, source) || allowed(true, web) || allowed(true, cloud) || !allowed(true, source) {
		t.Fatal("incorrect explicit trust boundary")
	}
}
