package oidcop_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/login"
	"github.com/zivenyang/oiam/internal/oidcop"
	"github.com/zivenyang/oiam/internal/platform"
	"golang.org/x/oauth2"
)

const (
	app      = "yaji"
	clientID = "yaji-web"
	subject  = "fb156a9f-6251-4623-a5eb-72c557385c19"
	callback = "https://rp.example.test/api/auth/oidc/callback"
)

// Only this test binary can supply a synthetic login identity.
type testSource struct{ login.Identity }

func (s testSource) Confirm(_ *http.Request, transactionID string) (login.Identity, error) {
	if transactionID == "" {
		return login.Identity{}, errors.New("missing transaction")
	}
	return s.Identity, nil
}

type fixture struct {
	ctx         context.Context
	server      *httptest.Server
	browser     *http.Client
	handler     atomic.Pointer[http.Handler]
	store       platform.Store
	keys        *keyring.Ring
	wrap, opKey [32]byte
	source      testSource
	rp          *oidc.Provider
	auth        oauth2.Config
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{}
	f.store.Pool = dbtest.Empty(t)
	rand.Read(f.wrap[:])
	rand.Read(f.opKey[:])
	f.source = testSource{login.Identity{
		Subject: subject, SessionRef: rand.Text(), SecurityVersion: 1,
		AuthTime:  time.Now().UTC().Truncate(time.Second).Add(-time.Minute),
		ExpiresAt: time.Now().Add(time.Hour),
	}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*f.handler.Load()).ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)

	// Keep browser cookies out of back-channel requests. Never follow the RP
	// callback onto the network, even if a handler returns a bad redirect.
	client := f.server.Client()
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	jar, err := cookiejar.New(nil)
	check(t, err)
	f.browser = &http.Client{Transport: client.Transport, Timeout: client.Timeout, CheckRedirect: client.CheckRedirect, Jar: jar}
	f.ctx = oidc.ClientContext(t.Context(), client)
	check(t, db.Migrate(f.ctx, f.store.Pool, f.server.URL))

	secret := rand.Text() + rand.Text()
	check(t, f.store.Register(f.ctx, app, clientID, callback, secret))
	check(t, f.store.Grant(f.ctx, app, subject))
	f.start(t, f.source)
	f.auth = oauth2.Config{
		ClientID: clientID, ClientSecret: secret, RedirectURL: callback,
		Endpoint: f.rp.Endpoint(), Scopes: []string{oidc.ScopeOpenID},
	}
	f.auth.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	return f
}

func (f *fixture) start(t *testing.T, source login.Source) {
	t.Helper()
	f.keys = keyring.New(f.store.Pool, f.wrap)
	check(t, f.keys.Ensure(f.ctx))
	h, err := oidcop.New(f.ctx, f.store.Pool, f.keys, f.server.URL, f.opKey, source)
	check(t, err)
	f.handler.Store(&h)
	f.rp, err = oidc.NewProvider(f.ctx, f.server.URL)
	check(t, err)
	if f.rp.Endpoint().AuthURL != f.server.URL+"/authorize" ||
		f.rp.Endpoint().TokenURL != f.server.URL+"/oauth/token" ||
		f.rp.UserInfoEndpoint() != f.server.URL+"/userinfo" {
		t.Fatal("incorrect OIDC endpoints")
	}
}

// Keep only the TLS listener and the browser. Recreate the pool, all provider
// state and the relying party's JWKS cache.
func (f *fixture) restart(t *testing.T) {
	t.Helper()
	cfg := f.store.Pool.Config()
	f.store.Pool.Close()
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	check(t, err)
	t.Cleanup(pool.Close)
	f.store.Pool = pool
	f.start(t, f.source)
}

type flow struct {
	state, nonce, verifier string
	loginURL, code         string
}

func (f *fixture) begin(t *testing.T) flow {
	t.Helper()
	a := flow{state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier()}
	start := f.auth.AuthCodeURL(a.state, oidc.Nonce(a.nonce), oauth2.S256ChallengeOption(a.verifier))
	next := f.redirect(t, start)
	if next.Path != "/login" || next.Query().Get("id") == "" {
		t.Fatal("missing login transaction")
	}
	a.loginURL = next.String()
	return a
}

func (f *fixture) finish(t *testing.T, a flow) flow {
	t.Helper()
	next := f.redirect(t, a.loginURL)
	if next.Path != "/authorize/callback" || next.Query().Get("id") == "" {
		t.Fatal("missing authorization callback")
	}
	result := f.redirect(t, next.String())
	params := result.Query()
	result.RawQuery = ""
	a.code = params.Get("code")
	if result.String() != callback || params.Get("state") != a.state || a.code == "" {
		t.Fatal("unexpected RP callback, state or authorization code")
	}
	return a
}

func (f *fixture) redirect(t *testing.T, target string) *url.URL {
	t.Helper()
	u, err := url.Parse(target)
	check(t, err)
	if u.Scheme+"://"+u.Host != f.server.URL {
		t.Fatal("refusing to follow a redirect off the test issuer")
	}
	resp, err := f.browser.Get(target)
	check(t, err)
	defer resp.Body.Close()
	next, err := resp.Location()
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("expected a redirect, received HTTP %d", resp.StatusCode)
	}
	return next
}

func (f *fixture) authorize(t *testing.T) flow {
	t.Helper()
	return f.finish(t, f.begin(t))
}

func (f *fixture) exchange(t *testing.T, a flow) *oauth2.Token {
	t.Helper()
	token, err := f.auth.Exchange(f.ctx, a.code, oauth2.VerifierOption(a.verifier))
	check(t, err)
	if token.AccessToken == "" || token.RefreshToken != "" || token.Type() != "Bearer" {
		t.Fatal("expected only an ID token and a bearer access token")
	}
	return token
}

func (f *fixture) verify(t *testing.T, tokens *oauth2.Token, nonce string) string {
	t.Helper()
	raw, _ := tokens.Extra("id_token").(string)
	id, err := f.rp.Verifier(&oidc.Config{ClientID: clientID}).Verify(f.ctx, raw)
	check(t, err)
	var claims struct {
		SID      string `json:"platform_sid"`
		AuthTime int64  `json:"auth_time"`
	}
	check(t, id.Claims(&claims))
	// Regression: ZITADEL's SetUserInfo replaces Subject while applying
	// custom claims. Verify the original UUID alongside the platform SID.
	if id.Subject != subject || id.Nonce != nonce || claims.SID == "" || claims.AuthTime != f.source.AuthTime.Unix() {
		t.Fatal("ID token lost subject, nonce, platform session or login time")
	}
	var sid string
	check(t, f.store.Pool.QueryRow(f.ctx, "SELECT id::text FROM platform_sessions WHERE subject = $1", subject).Scan(&sid))
	if claims.SID != sid {
		t.Fatal("ID token does not identify the verified platform session")
	}
	return sid
}

func TestAuthorizationCodeInterop(t *testing.T) {
	f := setup(t)
	a := f.begin(t)
	f.restart(t)
	a = f.finish(t, a)
	f.restart(t)
	old := f.exchange(t, a)
	sid := f.verify(t, old, a.nonce)

	check(t, f.keys.Rotate(f.ctx))
	b := f.authorize(t)
	fresh := f.exchange(t, b)
	if signingID(t, old) == signingID(t, fresh) {
		t.Fatal("issued another ID token with the retired signing key")
	}
	if f.verify(t, fresh, b.nonce) != sid {
		t.Fatal("same source login created two platform sessions")
	}
	f.restart(t)
	f.verify(t, old, a.nonce)
	f.verify(t, fresh, b.nonce)
	info, err := f.rp.UserInfo(f.ctx, oauth2.StaticTokenSource(old))
	check(t, err)
	if info.Subject != subject {
		t.Fatal("UserInfo subject differs from ID token")
	}
	f.rejectExchange(t, f.auth, a)
}

func signingID(t *testing.T, tokens *oauth2.Token) string {
	t.Helper()
	raw, _ := tokens.Extra("id_token").(string)
	first, _, _ := strings.Cut(raw, ".")
	header, err := base64.RawURLEncoding.DecodeString(first)
	check(t, err)
	var h struct {
		KeyID string `json:"kid"`
	}
	check(t, json.Unmarshal(header, &h))
	if h.KeyID == "" {
		t.Fatal("missing ID token key ID")
	}
	return h.KeyID
}

// HTTP and OAuth errors can contain request URLs or token response bodies.
func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("operation failed (%T)", err)
	}
}
