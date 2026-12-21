package oidcop_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestDiscoveryAndRoutes(t *testing.T) {
	f := setup(t)
	var metadata map[string]json.RawMessage
	check(t, f.rp.Claims(&metadata))
	for field, path := range map[string]string{"jwks_uri": "/keys", "revocation_endpoint": "/revoke"} {
		var got string
		if json.Unmarshal(metadata[field], &got) != nil || got != f.server.URL+path {
			t.Errorf("incorrect discovery value for %s", field)
		}
	}
	for field, only := range map[string]string{
		"response_types_supported":              "code",
		"grant_types_supported":                 "authorization_code",
		"scopes_supported":                      "openid",
		"token_endpoint_auth_methods_supported": "client_secret_basic",
		"code_challenge_methods_supported":      "S256",
		"id_token_signing_alg_values_supported": "RS256",
	} {
		var got []string
		if json.Unmarshal(metadata[field], &got) != nil || !slices.Equal(got, []string{only}) {
			t.Errorf("incorrect discovery value for %s", field)
		}
	}
	for _, field := range []string{"registration_endpoint", "introspection_endpoint", "device_authorization_endpoint"} {
		if _, exists := metadata[field]; exists {
			t.Errorf("unsupported endpoint advertised in %s", field)
		}
	}
	for _, path := range []string{"/register", "/oauth/introspect", "/device_authorization", "/end_session", "/internal/v1/login-transactions/confirm"} {
		resp, err := f.browser.Post(f.server.URL+path, "application/x-www-form-urlencoded", nil)
		check(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s unexpectedly mounted (HTTP %d)", path, resp.StatusCode)
		}
	}
}

func expectBadRequest(t *testing.T, resp *http.Response, want string) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("expected HTTP 400 without a redirect, received HTTP %d", resp.StatusCode)
	}
	var problem struct{ Error string }
	check(t, json.NewDecoder(resp.Body).Decode(&problem))
	if problem.Error != want {
		t.Fatalf("expected OAuth error %s", want)
	}
}

func TestTokenGrantType(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct{ name, body, want string }{
		{"missing", "", "invalid_request"},
		{"empty", "grant_type=", "invalid_request"},
		{"duplicate", "grant_type=authorization_code&grant_type=password", "invalid_request"},
		{"password", "grant_type=password", "unsupported_grant_type"},
		{"client_credentials", "grant_type=client_credentials", "unsupported_grant_type"},
		{"refresh_token", "grant_type=refresh_token", "unsupported_grant_type"},
		{"device_code", "grant_type=urn:ietf:params:oauth:grant-type:device_code", "unsupported_grant_type"},
		{"unknown", "grant_type=unknown", "unsupported_grant_type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("POST", f.auth.Endpoint.TokenURL, strings.NewReader(tc.body))
			check(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(clientID, f.auth.ClientSecret)
			resp, err := f.server.Client().Do(req)
			check(t, err)
			expectBadRequest(t, resp, tc.want)
		})
	}
}

func TestAuthorizePostInterop(t *testing.T) {
	f := setup(t)
	a := flow{state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier()}
	start, err := url.Parse(f.auth.AuthCodeURL(a.state, oidc.Nonce(a.nonce), oauth2.S256ChallengeOption(a.verifier)))
	check(t, err)
	resp, err := f.browser.PostForm(f.auth.Endpoint.AuthURL, start.Query())
	check(t, err)
	resp.Body.Close()
	next, err := resp.Location()
	check(t, err)
	if resp.StatusCode != http.StatusFound || next.Path != "/login" || next.Query().Get("id") == "" {
		t.Fatal("expected a 302 redirect to the login transaction")
	}
	// A browser follows the 302 with a GET, without replaying the form.
	a.loginURL = next.String()
	a = f.finish(t, a)
	wrong := a
	wrong.verifier = oauth2.GenerateVerifier()
	f.rejectExchange(t, f.auth, wrong)
	f.verify(t, f.exchange(t, a), a.nonce)
}

func TestAuthorizePostForm(t *testing.T) {
	f := setup(t)
	start, err := url.Parse(f.auth.AuthCodeURL(rand.Text(), oidc.Nonce(rand.Text()), oauth2.S256ChallengeOption(oauth2.GenerateVerifier())))
	check(t, err)
	const form = "application/x-www-form-urlencoded"
	for _, tc := range []struct {
		name        string
		types       []string
		query, body string
	}{
		{"missing type", nil, "", start.RawQuery},
		{"JSON", []string{"application/json"}, "", start.RawQuery},
		{"multipart", []string{"multipart/form-data"}, "", start.RawQuery},
		{"ambiguous type", []string{form, "application/json"}, "", start.RawQuery},
		{"query only", []string{form}, "?" + start.RawQuery, ""},
		{"mixed", []string{form}, "?response_mode=query", start.RawQuery},
		{"duplicate", []string{form}, "", start.RawQuery + "&state=extra"},
		{"malformed", []string{form}, "", start.RawQuery + "&response_mode=%"},
		{"unexpected", []string{form}, "", start.RawQuery + "&prompt=login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("POST", f.auth.Endpoint.AuthURL+tc.query, strings.NewReader(tc.body))
			check(t, err)
			for _, media := range tc.types {
				req.Header.Add("Content-Type", media)
			}
			resp, err := f.browser.Do(req)
			check(t, err)
			expectBadRequest(t, resp, "invalid_request")
		})
	}
}

func TestAuthorizeRequirements(t *testing.T) {
	f := setup(t)
	base := f.auth.AuthCodeURL(rand.Text(), oidc.Nonce(rand.Text()), oauth2.S256ChallengeOption(oauth2.GenerateVerifier()))
	u, err := url.Parse(base)
	check(t, err)
	for _, change := range []struct{ field, value string }{
		{"state", ""}, {"nonce", ""}, {"code_challenge", ""},
		{"code_challenge", "short"}, {"code_challenge_method", "plain"},
		{"code_challenge_method", ""}, {"response_type", "id_token"},
		{"scope", "openid offline_access"}, {"client_id", "unknown"},
		{"redirect_uri", callback + "/extra"},
	} {
		q := u.Query()
		q.Set(change.field, change.value)
		for _, method := range []string{"GET", "POST"} {
			t.Run(method+"/"+change.field, func(t *testing.T) {
				var resp *http.Response
				var err error
				if method == "GET" {
					resp, err = f.browser.Get(f.auth.Endpoint.AuthURL + "?" + q.Encode())
				} else {
					resp, err = f.browser.PostForm(f.auth.Endpoint.AuthURL, q)
				}
				check(t, err)
				if change.field == "redirect_uri" || change.field == "client_id" {
					expectBadRequest(t, resp, "invalid_request")
					return
				}
				resp.Body.Close()
				dest, err := resp.Location()
				check(t, err)
				values := dest.Query()
				dest.RawQuery = ""
				want := "invalid_request"
				if change.field == "scope" {
					want = "invalid_scope"
				}
				if resp.StatusCode != http.StatusFound || dest.String() != callback || values.Get("error") != want ||
					values.Get("state") != q.Get("state") || values.Has("code") {
					t.Fatalf("expected %s at the registered callback with matching state", want)
				}
			})
		}
	}
}

func TestLoginBoundary(t *testing.T) {
	f := setup(t)
	a := f.begin(t)
	// A second browser with no cookies cannot complete either redirect.
	statusGET(t, f.server.Client(), a.loginURL, 400, 403)
	next := f.redirect(t, a.loginURL)
	statusGET(t, f.server.Client(), next.String(), 400, 403)
	if f.redirect(t, next.String()).Query().Get("code") == "" {
		t.Fatal("original browser could not finish login")
	}

	f.start(t, nil)
	statusGET(t, f.browser, f.begin(t).loginURL, http.StatusServiceUnavailable)

	missing := f.source
	missing.Subject = ""
	f.start(t, missing)
	f.denied(t)
}

func TestCodeBindingsAndExpiry(t *testing.T) {
	f := setup(t)
	a := f.authorize(t)
	wrong := a
	wrong.verifier = oauth2.GenerateVerifier()
	f.rejectExchange(t, f.auth, wrong)
	wrong.verifier = ""
	f.rejectExchange(t, f.auth, wrong)
	other := f.auth
	other.RedirectURL += "/different"
	f.rejectExchange(t, other, a)
	other = f.auth
	other.ClientSecret = rand.Text() + rand.Text()
	f.rejectExchange(t, other, a)
	other.ClientID = "other-web"
	check(t, f.store.Register(f.ctx, app, other.ClientID, callback, other.ClientSecret))
	f.rejectExchange(t, other, a)
	// Failed validation cannot consume the real client's grant.
	f.exchange(t, a)

	b := f.authorize(t)
	_, err := f.store.Pool.Exec(f.ctx, "UPDATE auth_requests SET expires_at = now() WHERE state = $1", b.state)
	check(t, err)
	f.rejectExchange(t, f.auth, b)
}

func TestConcurrentCodeExchange(t *testing.T) {
	f := setup(t)
	a := f.authorize(t)
	const workers = 8
	start := make(chan struct{})
	results := make(chan error, workers)
	for range workers {
		go func() {
			<-start
			_, err := f.auth.Exchange(f.ctx, a.code, oauth2.VerifierOption(a.verifier))
			results <- err
		}()
	}
	close(start)
	var issued int
	for range workers {
		if err := <-results; err == nil {
			issued++
		} else if !isRejected(err) {
			t.Errorf("unexpected concurrent exchange error (%T)", err)
		}
	}
	var persisted int
	check(t, f.store.Pool.QueryRow(f.ctx, "SELECT count(*) FROM access_tokens").Scan(&persisted))
	if issued != 1 || persisted != 1 {
		t.Fatalf("issued %d successful responses and persisted %d tokens for one code", issued, persisted)
	}
}

func (f *fixture) rejectExchange(t *testing.T, client oauth2.Config, a flow) {
	t.Helper()
	_, err := client.Exchange(f.ctx, a.code, oauth2.VerifierOption(a.verifier))
	if !isRejected(err) {
		t.Fatalf("expected OAuth rejection, got %T", err)
	}
}

func isRejected(err error) bool {
	var e *oauth2.RetrieveError
	return errors.As(err, &e) && (e.Response.StatusCode == 400 || e.Response.StatusCode == 401) && e.ErrorCode != ""
}

func statusGET(t *testing.T, client *http.Client, target string, allowed ...int) {
	t.Helper()
	req, err := http.NewRequest("GET", target, nil)
	check(t, err)
	status(t, client, req, allowed...)
}

func status(t *testing.T, client *http.Client, req *http.Request, allowed ...int) {
	t.Helper()
	resp, err := client.Do(req)
	check(t, err)
	defer resp.Body.Close()
	if !slices.Contains(allowed, resp.StatusCode) {
		t.Fatalf("%s %s returned HTTP %d, expected %v", req.Method, req.URL.Path, resp.StatusCode, allowed)
	}
}

func TestSigningFailureRollsBackExchange(t *testing.T) {
	f := setup(t)
	a := f.authorize(t)
	// A damaged wrapped key must abort the entire issuance transaction.
	var box []byte
	check(t, f.store.Pool.QueryRow(f.ctx, "SELECT private_box FROM signing_keys WHERE purpose='oidc'").Scan(&box))
	_, err := f.store.Pool.Exec(f.ctx, "UPDATE signing_keys SET private_box='invalid' WHERE purpose='oidc'")
	check(t, err)
	_, err = f.auth.Exchange(f.ctx, a.code, oauth2.VerifierOption(a.verifier))
	var e *oauth2.RetrieveError
	if !errors.As(err, &e) || e.Response.StatusCode != 500 || e.ErrorCode != "server_error" {
		t.Fatalf("expected sanitized signing error (%T)", err)
	}
	var rolledBack bool
	check(t, f.store.Pool.QueryRow(f.ctx, `SELECT NOT EXISTS(SELECT FROM access_tokens)
        AND NOT EXISTS(SELECT FROM audit_events WHERE kind='token.issued')`).Scan(&rolledBack))
	if !rolledBack {
		t.Fatal("partial issuance was committed")
	}
	_, err = f.store.Pool.Exec(f.ctx, "UPDATE signing_keys SET private_box=$1 WHERE purpose='oidc'", box)
	check(t, err)
	f.exchange(t, a)
}

func TestClientAndIssuerIsolation(t *testing.T) {
	f := setup(t)
	if f.store.CheckIssuer(f.ctx, "https://other.example.test") == nil {
		t.Fatal("changed issuer with live data")
	}
	check(t, f.store.Register(f.ctx, app, clientID, callback, f.auth.ClientSecret))
	if f.store.Register(f.ctx, app, clientID, callback, rand.Text()+rand.Text()) == nil {
		t.Fatal("overwrote client secret")
	}
	tokens := f.exchange(t, f.authorize(t))
	check(t, f.store.Register(f.ctx, app, "other", callback, f.auth.ClientSecret))
	values := url.Values{"token": {tokens.AccessToken}}
	req, err := http.NewRequest("POST", f.server.URL+"/revoke", strings.NewReader(values.Encode()))
	check(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("other", f.auth.ClientSecret)
	status(t, f.server.Client(), req, 200)
	f.userInfo(t, tokens, 200)
	raw, _ := tokens.Extra("id_token").(string)
	f.userInfo(t, &oauth2.Token{AccessToken: raw}, 401)
}

func (f *fixture) denied(t *testing.T) {
	t.Helper()
	a := f.begin(t)
	target := f.redirect(t, a.loginURL)
	q := target.Query()
	target.RawQuery = ""
	if target.String() != callback || q.Get("state") != a.state || q.Get("error") != "access_denied" || q.Has("code") {
		t.Fatal("expected a bound access_denied response")
	}
	statusGET(t, f.browser, a.loginURL, 403)
}
