package oidcop

import (
	"net/url"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zivenyang/oiam/internal/platform"
)

type webClient struct {
	platform.Client
	sessionExpiry time.Time
}

func (c webClient) GetID() string                     { return c.ID }
func (c webClient) RedirectURIs() []string            { return c.Callbacks }
func (webClient) PostLogoutRedirectURIs() []string    { return nil }
func (webClient) ApplicationType() op.ApplicationType { return op.ApplicationTypeWeb }
func (webClient) AuthMethod() oidc.AuthMethod         { return oidc.AuthMethodBasic }
func (webClient) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (webClient) GrantTypes() []oidc.GrantType        { return []oidc.GrantType{oidc.GrantTypeCode} }
func (webClient) LoginURL(id string) string           { return "/login?id=" + url.QueryEscape(id) }
func (webClient) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeBearer }
func (c webClient) IDTokenLifetime() time.Duration {
	if !c.sessionExpiry.IsZero() {
		return min(platform.TokenLifetime, time.Until(c.sessionExpiry))
	}
	return platform.TokenLifetime
}
func (webClient) DevMode() bool                                                { return false }
func (webClient) RestrictAdditionalIdTokenScopes() func([]string) []string     { return openIDOnly }
func (webClient) RestrictAdditionalAccessTokenScopes() func([]string) []string { return openIDOnly }
func (webClient) IsScopeAllowed(s string) bool                                 { return s == oidc.ScopeOpenID }
func (webClient) IDTokenUserinfoClaimsAssertion() bool                         { return true }
func (webClient) ClockSkew() time.Duration                                     { return 0 }
func openIDOnly([]string) []string                                             { return []string{oidc.ScopeOpenID} }

type request struct{ platform.Authorization }

func (a request) GetID() string          { return a.ID }
func (request) GetACR() string           { return "" }
func (request) GetAMR() []string         { return nil }
func (a request) GetAudience() []string  { return []string{a.ClientID} }
func (a request) GetAuthTime() time.Time { return a.AuthTime }
func (a request) GetClientID() string    { return a.ClientID }
func (a request) GetCodeChallenge() *oidc.CodeChallenge {
	return &oidc.CodeChallenge{Challenge: a.Challenge, Method: oidc.CodeChallengeMethodS256}
}
func (a request) GetNonce() string                 { return a.Nonce }
func (a request) GetRedirectURI() string           { return a.RedirectURI }
func (request) GetResponseType() oidc.ResponseType { return oidc.ResponseTypeCode }
func (request) GetResponseMode() oidc.ResponseMode { return oidc.ResponseModeQuery }
func (request) GetScopes() []string                { return []string{oidc.ScopeOpenID} }
func (a request) GetState() string                 { return a.State }
func (a request) GetSubject() string               { return a.Subject }
func (a request) Done() bool                       { return a.Subject != "" && a.SessionID != "" }
