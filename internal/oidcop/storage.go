// Package oidcop adapts the platform store to a restricted ZITADEL OpenID Provider.
package oidcop

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/platform"
)

// A request-scoped copy carries the browser binding or the transaction. Never
// acquire another pool connection while holding a transaction.
type storage struct {
	store   platform.Store
	keys    *keyring.Ring
	browser string
	tx      pgx.Tx
}

var _ op.Storage = storage{}
var _ op.CanSetUserinfoFromRequest = storage{}

func (s storage) Health(ctx context.Context) error { return s.store.Pool.Ping(ctx) }

func (s storage) GetClientByClientID(ctx context.Context, id string) (op.Client, error) {
	var db platform.Queryer = s.store.Pool
	if s.tx != nil {
		db = s.tx
	}
	c, err := platform.LoadClient(ctx, db, id)
	if err != nil {
		return nil, dbError(err, oidc.ErrInvalidClient())
	}
	return webClient{Client: c}, nil
}

func (s storage) AuthorizeClientIDSecret(ctx context.Context, id, secret string) error {
	client, err := s.GetClientByClientID(ctx, id)
	if err != nil {
		return err
	}
	if !client.(webClient).Authenticate(secret) {
		return oidc.ErrInvalidClient()
	}
	return nil
}

func (s storage) CreateAuthRequest(ctx context.Context, in *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(in.CodeChallenge)
	if err != nil || len(challenge) != 32 || len(in.CodeChallenge) != 43 || in.CodeChallengeMethod != oidc.CodeChallengeMethodS256 ||
		in.ResponseType != oidc.ResponseTypeCode || (in.ResponseMode != "" && in.ResponseMode != oidc.ResponseModeQuery) ||
		strings.TrimSpace(in.State) == "" || strings.TrimSpace(in.Nonce) == "" || len(in.Scopes) != 1 || in.Scopes[0] != oidc.ScopeOpenID {
		return nil, oidc.ErrInvalidRequest()
	}
	a := platform.Authorization{ID: rand.Text(), ClientID: in.ClientID, RedirectURI: in.RedirectURI,
		State: in.State, Nonce: in.Nonce, Challenge: in.CodeChallenge}
	if err := s.store.Begin(ctx, a, s.browser); err != nil {
		return nil, oidc.ErrServerError()
	}
	return request{a}, nil
}
func (s storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	if s.tx == nil || s.browser == "" {
		return nil, oidc.ErrInvalidRequest()
	}
	a, err := platform.Callback(ctx, s.tx, id, s.browser)
	if err != nil {
		return nil, dbError(err, oidc.ErrInvalidRequest())
	}
	return request{a}, nil
}
func (s storage) SaveAuthCode(ctx context.Context, id, code string) error {
	if s.tx == nil {
		return oidc.ErrInvalidRequest()
	}
	return dbError(platform.SaveCode(ctx, s.tx, id, code), oidc.ErrInvalidRequest())
}
func (s storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	if s.tx == nil {
		return nil, oidc.ErrInvalidGrant()
	}
	a, err := platform.Exchange(ctx, s.tx, code)
	if err != nil {
		return nil, dbError(err, oidc.ErrInvalidGrant())
	}
	return request{a}, nil
}
func (s storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	a, ok := req.(request)
	if !ok || !a.Done() || s.tx == nil {
		return "", time.Time{}, oidc.ErrInvalidGrant()
	}
	id, expiry, err := platform.Issue(ctx, s.tx, a.Authorization)
	return id, expiry, dbError(err, oidc.ErrInvalidGrant())
}
func (s storage) DeleteAuthRequest(ctx context.Context, id string) error {
	if s.tx == nil {
		return oidc.ErrInvalidGrant()
	}
	return dbError(platform.Finish(ctx, s.tx, id), oidc.ErrInvalidGrant())
}
func (storage) SetUserinfoFromRequest(_ context.Context, info *oidc.UserInfo, req op.IDTokenRequest, _ []string) error {
	a, ok := req.(request)
	if !ok || !a.Done() {
		return oidc.ErrInvalidGrant()
	}
	// SetUserInfo replaces the existing ID token subject even for custom claims.
	info.Subject = a.Subject
	info.AppendClaims("platform_sid", a.SessionID)
	info.AppendClaims("subject_version", a.SubjectVersion)
	info.AppendClaims("policy_version", a.PolicyVersion)
	return nil
}
func (s storage) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, id, subject, _ string) error {
	sid, err := s.store.UserInfo(ctx, id, subject)
	if err != nil {
		return dbError(err, oidc.ErrInvalidGrant())
	}
	info.Subject = subject
	info.AppendClaims("platform_sid", sid)
	return nil
}
func (s storage) RevokeToken(ctx context.Context, id, subject, client string) *oidc.Error {
	if err := s.store.RevokeToken(ctx, id, subject, client); err != nil {
		return oidc.ErrServerError()
	}
	return nil
}

type key struct {
	id    string
	value any
}

func (k key) ID() string                                { return k.id }
func (k key) Key() any                                  { return k.value }
func (key) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (key) Algorithm() jose.SignatureAlgorithm          { return jose.RS256 }
func (key) Use() string                                 { return "sig" }
func (s storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	if s.tx == nil {
		return nil, oidc.ErrServerError()
	}
	id, private, err := s.keys.SigningTx(ctx, s.tx)
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	return key{id, private}, nil
}
func (storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}
func (s storage) KeySet(ctx context.Context) ([]op.Key, error) {
	public, err := s.keys.Public(ctx)
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	keys := make([]op.Key, 0, len(public))
	for id, k := range public {
		keys = append(keys, key{id, k})
	}
	return keys, nil
}

func dbError(err, denied error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, platform.ErrDenied):
		return denied
	default:
		return oidc.ErrServerError()
	}
}

// Required by op.Storage. Only the deprecated scopes hook is called before
// SetUserinfoFromRequest. No routes or optional interfaces enable other grants.
func (storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}
func (storage) CreateAccessAndRefreshTokens(context.Context, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, oidc.ErrUnsupportedGrantType()
}
func (storage) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}
func (storage) GetRefreshTokenInfo(context.Context, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}
func (storage) TerminateSession(context.Context, string, string) error {
	return oidc.ErrInvalidRequest()
}
func (storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return oidc.ErrInvalidRequest()
}
func (storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, oidc.ErrUnsupportedGrantType()
}
func (storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, oidc.ErrInvalidClient()
}
func (storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, oidc.ErrUnsupportedGrantType()
}
