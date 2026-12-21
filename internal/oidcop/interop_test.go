package oidcop_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/zitadel/oidc/v3/example/server/storage"
	zid "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/oauth2"
)

type interopStore struct {
	*storage.Storage
	platformSID string
}

func (s *interopStore) SetUserinfoFromRequest(_ context.Context, info *zid.UserInfo, req op.IDTokenRequest, _ []string) error {
	// SetUserInfo replaces the ID token subject, even for custom claims.
	info.Subject = req.GetSubject()
	info.AppendClaims("platform_sid", s.platformSID)
	return nil
}

func TestAuthorizationCodeInterop(t *testing.T) {
	const (
		subject  = "fb156a9f-6251-4623-a5eb-72c557385c19"
		clientID = "yaji-web"
		callback = "https://rp.example.test/api/auth/oidc/callback"
	)
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	secret, sid := rand.Text(), rand.Text()
	users := storage.NewUserStore(server.URL)
	user := users.GetUserByID("id1")
	user.ID, user.Password = subject, rand.Text()
	store := &interopStore{
		Storage: storage.NewStorageWithClients(users, map[string]*storage.Client{
			clientID: storage.WebClient(clientID, secret, callback),
		}),
		platformSID: sid,
	}
	cfg := &op.Config{CodeMethodS256: true}
	rand.Read(cfg.CryptoKey[:])
	provider, err := op.NewProvider(cfg, store, op.StaticIssuer(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", provider)

	// Inspect both redirects locally. Never follow the RP callback onto the network.
	client := server.Client()
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx := oidc.ClientContext(t.Context(), client)
	rp, err := oidc.NewProvider(ctx, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	auth := oauth2.Config{
		ClientID: clientID, ClientSecret: secret, RedirectURL: callback,
		Endpoint: rp.Endpoint(), Scopes: []string{oidc.ScopeOpenID},
	}
	auth.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	login := redirect(t, client, auth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
	id := login.Query().Get("authRequestID")
	request, err := store.AuthRequestByID(ctx, id)
	if err != nil {
		t.Fatal("missing authorization request at login")
	}
	challenge := request.GetCodeChallenge()
	if challenge == nil || challenge.Method != zid.CodeChallengeMethodS256 || challenge.Challenge != oauth2.S256ChallengeFromVerifier(verifier) {
		t.Fatal("provider did not retain the S256 challenge")
	}

	// Stand in for the login UI, then resume at the provider's own callback.
	if err := store.CheckUsernamePassword(user.Username, user.Password, id); err != nil {
		t.Fatal("fixture login failed")
	}
	result := redirect(t, client, op.AuthCallbackURL(provider)(op.ContextWithIssuer(ctx, server.URL), id))
	params := result.Query()
	result.RawQuery = ""
	if result.String() != callback || params.Get("state") != state || params.Get("code") == "" {
		t.Fatal("unexpected RP callback, state or authorization code")
	}

	tokens, err := auth.Exchange(ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("code exchange failed (%T)", err)
	}
	raw, _ := tokens.Extra("id_token").(string)
	if raw == "" || tokens.AccessToken == "" || tokens.RefreshToken != "" {
		t.Fatal("expected ID and access tokens only")
	}
	// CoreOS checks the signature against the discovered JWKS, issuer, audience and expiry.
	token, err := rp.Verifier(&oidc.Config{ClientID: clientID}).Verify(ctx, raw)
	if err != nil {
		t.Fatalf("ID token verification failed (%T)", err)
	}
	var claims struct {
		PlatformSID string `json:"platform_sid"`
	}
	if err := token.Claims(&claims); err != nil || token.Subject != subject || token.Nonce != nonce || claims.PlatformSID != sid {
		t.Fatal("ID token did not preserve subject, nonce and platform session")
	}
}

func redirect(t *testing.T, client *http.Client, target string) *url.URL {
	t.Helper()
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("redirect request failed (%T)", err)
	}
	defer resp.Body.Close()
	next, err := resp.Location()
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("expected a redirect, received HTTP %d", resp.StatusCode)
	}
	return next
}
