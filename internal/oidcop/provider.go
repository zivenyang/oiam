package oidcop

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/login"
	"github.com/zivenyang/oiam/internal/platform"
)

const logoutCookie = "__Host-oiam-logout"

type server struct {
	provider  *op.Provider
	issuer    string
	storage   storage
	source    login.Source
	cloud     *login.Cloud
	logoutKey []byte
}

// New exposes a strict subset of the upstream provider. In particular, do
// not mount its catch-all router or advertise its default optional grants.
func New(ctx context.Context, pool *pgxpool.Pool, keys *keyring.Ring, issuer string, cryptoKey [32]byte, source login.Source) (http.Handler, error) {
	if !config.ValidIssuer(issuer) || cryptoKey == [32]byte{} || pool == nil || keys == nil {
		return nil, errors.New("invalid provider configuration")
	}
	s := &server{issuer: issuer, storage: storage{store: platform.Store{Pool: pool}, keys: keys}, source: source}
	s.cloud, _ = source.(*login.Cloud)
	if err := s.storage.store.CheckIssuer(ctx, issuer); err != nil {
		return nil, err
	}
	var err error
	s.logoutKey, err = login.LogoutKey(cryptoKey)
	if err != nil {
		return nil, err
	}
	jwe, err := hkdf.Key(sha256.New, cryptoKey[:], nil, "oiam/v1/opaque-tokens", 32)
	if err != nil {
		return nil, err
	}
	provider, err := op.NewProvider(&op.Config{CodeMethodS256: true, CryptoKey: [32]byte(jwe)},
		s.storage, op.StaticIssuer(issuer), op.WithCrypto(op.NewAES256GCMCrypto([32]byte(jwe), "oidc-v1")))
	if err != nil {
		return nil, err
	}
	s.provider = provider
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+oidc.DiscoveryEndpoint, s.discover)
	mux.HandleFunc("GET "+provider.KeysEndpoint().Relative(), func(w http.ResponseWriter, r *http.Request) { op.Keys(w, r, s.storage) })
	mux.HandleFunc("GET "+provider.AuthorizationEndpoint().Relative(), s.authorize)
	mux.HandleFunc("POST "+provider.AuthorizationEndpoint().Relative(), s.authorize)
	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /login/resume", s.recoveryPage)
	mux.HandleFunc("POST /login/resume", s.resume)
	mux.HandleFunc("GET /authorize/callback", s.callback)
	mux.HandleFunc("POST "+provider.TokenEndpoint().Relative(), s.token)
	mux.HandleFunc("GET "+provider.UserinfoEndpoint().Relative(), s.userInfo)
	mux.HandleFunc("POST "+provider.UserinfoEndpoint().Relative(), s.userInfo)
	mux.HandleFunc("POST "+provider.RevocationEndpoint().Relative(), s.revoke)
	mux.HandleFunc("POST /logout", s.logout)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if r.Method == http.MethodHead || r.URL.RawPath != "" || r.Host != strings.TrimPrefix(issuer, "https://") {
			fail(w, 400, "invalid_request")
			return
		}
		ctx, cancel := context.WithTimeout(op.ContextWithIssuer(r.Context(), issuer), 8*time.Second)
		defer cancel()
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		mux.ServeHTTP(w, r.WithContext(ctx))
	}), nil
}

func (s *server) discover(w http.ResponseWriter, r *http.Request) {
	p := s.provider
	op.Discover(w, &oidc.DiscoveryConfiguration{
		Issuer:                                 s.issuer,
		AuthorizationEndpoint:                  p.AuthorizationEndpoint().Absolute(s.issuer),
		TokenEndpoint:                          p.TokenEndpoint().Absolute(s.issuer),
		UserinfoEndpoint:                       p.UserinfoEndpoint().Absolute(s.issuer),
		RevocationEndpoint:                     p.RevocationEndpoint().Absolute(s.issuer),
		JwksURI:                                p.KeysEndpoint().Absolute(s.issuer),
		ScopesSupported:                        []string{oidc.ScopeOpenID},
		ResponseTypesSupported:                 []string{string(oidc.ResponseTypeCode)},
		ResponseModesSupported:                 []string{string(oidc.ResponseModeQuery)},
		GrantTypesSupported:                    []oidc.GrantType{oidc.GrantTypeCode},
		SubjectTypesSupported:                  []string{"public"},
		IDTokenSigningAlgValuesSupported:       []string{"RS256"},
		TokenEndpointAuthMethodsSupported:      []oidc.AuthMethod{oidc.AuthMethodBasic},
		RevocationEndpointAuthMethodsSupported: []oidc.AuthMethod{oidc.AuthMethodBasic},
		CodeChallengeMethodsSupported:          []oidc.CodeChallengeMethod{oidc.CodeChallengeMethodS256},
		ClaimsSupported:                        []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "azp", "at_hash", "c_hash", "platform_sid", "subject_version", "policy_version"},
	})
}

// The response and logs deliberately exclude upstream descriptions, raw
// requests, database diagnostics, state and token values.
func fail(w http.ResponseWriter, status int, code string) {
	if status >= 500 {
		slog.Error("identity request unavailable", "status", status)
	}
	writeJSON(w, status, map[string]string{"error": code})
}
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, oidc.ErrServerError()):
		fail(w, 500, "server_error")
	case errors.Is(err, oidc.ErrInvalidClient()):
		w.Header().Set("WWW-Authenticate", `Basic realm="oiam"`)
		fail(w, 401, "invalid_client")
	case errors.Is(err, oidc.ErrInvalidGrant()):
		fail(w, 400, "invalid_grant")
	case errors.Is(err, oidc.ErrInvalidRequest()):
		fail(w, 400, "invalid_request")
	case errors.Is(err, platform.ErrDenied), errors.Is(err, pgx.ErrNoRows):
		fail(w, 403, "access_denied")
	default:
		fail(w, 500, "server_error")
	}
}

func allowed(values url.Values, names ...string) bool {
	for k, v := range values {
		if len(v) != 1 || !slices.Contains(names, k) || len(v[0]) > 4096 || strings.ContainsRune(v[0], 0) {
			return false
		}
	}
	return true
}

// ParseForm merges query and body parameters. Require a single source for POST.
func isFormPost(r *http.Request) bool {
	if r.URL.RawQuery != "" || len(r.Header.Values("Content-Type")) != 1 {
		return false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && media == "application/x-www-form-urlencoded"
}

func cookie(name, value string, age int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age}
}

func pilotCallback(client, redirect string) bool {
	u, err := url.Parse(redirect)
	return client == "yaji-web" && err == nil && redirect == "https://"+u.Host+"/api/auth/oidc/callback" && config.ValidIssuer("https://"+u.Host)
}

func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && !isFormPost(r) {
		fail(w, 400, "invalid_request")
		return
	}
	ctx := r.Context()
	in, err := op.ParseAuthorizeRequest(r, s.provider.Decoder())
	if err != nil || !allowed(r.Form, "client_id", "redirect_uri", "scope", "response_type", "response_mode", "state", "nonce", "code_challenge", "code_challenge_method") {
		fail(w, 400, "invalid_request")
		return
	}
	if s.cloud != nil && !pilotCallback(in.ClientID, in.RedirectURI) {
		fail(w, 400, "invalid_request")
		return
	}
	st := s.storage
	client, err := st.GetClientByClientID(ctx, in.ClientID)
	if err != nil {
		if errors.Is(err, oidc.ErrServerError()) {
			failure(w, err)
		} else {
			fail(w, 400, "invalid_request")
		}
		return
	}
	if !slices.Contains(client.RedirectURIs(), in.RedirectURI) {
		fail(w, 400, "invalid_request")
		return
	}
	if r.Form.Get("scope") != oidc.ScopeOpenID {
		s.authError(w, in.RedirectURI, in.State, oidc.ErrInvalidScope())
		return
	}
	if _, err = op.ValidateAuthRequestClient(ctx, in, client, s.provider.IDTokenHintVerifier(ctx)); err != nil {
		s.authError(w, in.RedirectURI, in.State, oidc.ErrInvalidRequest())
		return
	}
	st.browser = rand.Text()
	req, err := st.CreateAuthRequest(ctx, in, "")
	if err != nil {
		if errors.Is(err, oidc.ErrInvalidRequest()) {
			s.authError(w, in.RedirectURI, in.State, oidc.ErrInvalidRequest())
		} else {
			failure(w, err)
		}
		return
	}
	http.SetCookie(w, cookie("__Host-oiam-"+req.GetID(), st.browser, 300))
	op.RedirectToLogin(req.GetID(), client, w, r)
}

// Call only with the exact registered URI and a sanitized protocol error.
func (s *server) authError(w http.ResponseWriter, redirect, state string, problem *oidc.Error) {
	problem.State = state
	target, err := op.AuthResponseURLWithIssuer(redirect, oidc.ResponseTypeCode, oidc.ResponseModeQuery, problem, s.provider.Encoder(), "")
	if err != nil {
		fail(w, 500, "server_error")
		return
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

func (s *server) deny(w http.ResponseWriter, ctx context.Context, id, browser string) {
	a, err := s.storage.store.Deny(ctx, id, browser)
	if err != nil {
		failure(w, err)
		return
	}
	http.SetCookie(w, cookie("__Host-oiam-"+id, "", -1))
	s.authError(w, a.RedirectURI, a.State, oidc.ErrAccessDenied())
}

func binding(r *http.Request) (string, string) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	id := q.Get("id")
	if err != nil || id == "" || len(id) > 128 || !allowed(q, "id") {
		return "", ""
	}
	c, err := r.Cookie("__Host-oiam-" + id)
	if err != nil {
		return "", ""
	}
	return id, c.Value
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if s.source == nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	ctx := r.Context()
	id, browser := binding(r)
	if browser == "" {
		fail(w, 403, "access_denied")
		return
	}
	if err := s.storage.store.Pending(ctx, id, browser); err != nil {
		failure(w, err)
		return
	}
	if s.cloud != nil {
		w.Header().Set("Location", s.cloud.Origin+"/auth/oiam?transaction_id="+url.QueryEscape(id))
		w.WriteHeader(http.StatusFound)
		return
	}
	user, err := s.source.Confirm(r, id)
	if err != nil {
		s.deny(w, ctx, id, browser)
		return
	}
	logout := login.LogoutCookie(s.logoutKey, user.SessionRef)
	if err := s.storage.store.Confirm(ctx, id, browser, logout, user); err != nil {
		if errors.Is(err, platform.ErrDenied) || errors.Is(err, pgx.ErrNoRows) {
			s.deny(w, ctx, id, browser)
		} else {
			failure(w, err)
		}
		return
	}
	http.SetCookie(w, cookie(logoutCookie, logout, 0))
	http.Redirect(w, r, op.AuthCallbackURL(s.provider)(ctx, id), http.StatusFound)
}

// Bind op's callbacks to a request-scoped storage value without modifying the
// shared provider, including when many exchanges are executing concurrently.
type scopedProvider struct {
	*op.Provider
	storage storage
}

func (p scopedProvider) Storage() op.Storage { return p.storage }

func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, browser := binding(r)
	if browser == "" {
		fail(w, 403, "access_denied")
		return
	}
	if !s.liveRequest(w, ctx, id, browser, "") {
		return
	}
	var target string
	err := pgx.BeginFunc(ctx, s.storage.store.Pool, func(tx pgx.Tx) error {
		st := s.storage
		st.tx, st.browser = tx, browser
		a, err := st.AuthRequestByID(ctx, id)
		if err != nil {
			return err
		}
		target, err = op.BuildAuthResponseCallbackURL(ctx, a, scopedProvider{s.provider, st})
		return err
	})
	if err != nil {
		failure(w, err)
		return
	}
	http.SetCookie(w, cookie("__Host-oiam-"+id, "", -1))
	// Avoid echoing the authorization code in an HTML response body.
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(logoutCookie)
	if err != nil || r.Header.Get("Origin") != s.issuer {
		fail(w, 403, "access_denied")
		return
	}
	if err = s.storage.store.Logout(r.Context(), c.Value); err != nil {
		failure(w, err)
		return
	}
	http.SetCookie(w, cookie(logoutCookie, "", -1))
	w.WriteHeader(http.StatusNoContent)
}
