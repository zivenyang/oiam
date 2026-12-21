package oidcop

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zivenyang/oiam/internal/platform"
)

var verifierFormat = regexp.MustCompile(`^[a-zA-Z0-9._~-]{43,128}$`)

func clientForm(w http.ResponseWriter, r *http.Request, fields ...string) bool {
	if !isFormPost(r) || r.ParseForm() != nil || !allowed(r.PostForm, fields...) {
		fail(w, 400, "invalid_request")
		return false
	}
	if _, _, ok := r.BasicAuth(); !ok || len(r.Header.Values("Authorization")) != 1 {
		failure(w, oidc.ErrInvalidClient())
		return false
	}
	return true
}

func (s *server) token(w http.ResponseWriter, r *http.Request) {
	if !clientForm(w, r, "grant_type", "code", "redirect_uri", "code_verifier") {
		return
	}
	grant := r.PostForm.Get("grant_type")
	if grant == "" {
		fail(w, 400, "invalid_request")
		return
	}
	if grant != string(oidc.GrantTypeCode) {
		fail(w, 400, "unsupported_grant_type")
		return
	}
	in, err := op.ParseAccessTokenRequest(r, s.provider.Decoder())
	if err != nil || in.Code == "" || in.RedirectURI == "" || !verifierFormat.MatchString(in.CodeVerifier) {
		fail(w, 400, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if s.cloud != nil {
		if err := s.storage.AuthorizeClientIDSecret(ctx, in.ClientID, in.ClientSecret); err != nil {
			failure(w, err)
			return
		}
	}
	if !s.liveRequest(w, ctx, "", "", in.Code) {
		return
	}
	var response *oidc.AccessTokenResponse
	err = pgx.BeginFunc(ctx, s.storage.store.Pool, func(tx pgx.Tx) error {
		st := s.storage
		st.tx = tx
		p := scopedProvider{s.provider, st}
		a, client, err := op.ValidateAccessTokenRequest(ctx, in, p)
		if err != nil {
			return err
		}
		c := client.(webClient)
		c.sessionExpiry = a.(request).SessionExpiry
		response, err = op.CreateTokenResponse(ctx, a, c, p, true, in.Code, "")
		return err
	})
	if err != nil {
		failure(w, err)
		return
	}
	writeJSON(w, 200, response)
}

// Accept only the opaque bearer format this provider issues. Do not fall
// back to treating JWTs (including our own ID tokens) as access tokens.
func (s *server) bearer(token string) (id, subject string, ok bool) {
	if token == "" || len(token) > 4096 {
		return "", "", false
	}
	value, err := s.provider.Crypto().Decrypt(token)
	if err != nil {
		return "", "", false
	}
	id, subject, ok = strings.Cut(value, ":")
	return id, subject, ok && id != "" && subject != ""
}

func (s *server) userInfo(w http.ResponseWriter, r *http.Request) {
	header, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	id, subject, ok := s.bearer(token)
	if found && strings.EqualFold(header, "Bearer") && len(r.Header.Values("Authorization")) == 1 && r.URL.RawQuery == "" && ok {
		if s.source == nil {
			fail(w, 503, "temporarily_unavailable")
			return
		}
		if s.cloud != nil {
			sid, err := s.storage.store.UserInfo(r.Context(), id, subject)
			if err == nil {
				err = s.cloud.CheckSession(r.Context(), subject, sid)
			}
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, platform.ErrDenied) {
					w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
					fail(w, 401, "invalid_token")
				} else {
					fail(w, 503, "temporarily_unavailable")
				}
				return
			}
		}
		info := new(oidc.UserInfo)
		err := s.storage.SetUserinfoFromToken(r.Context(), info, id, subject, "")
		if err == nil {
			writeJSON(w, 200, info)
			return
		}
		if errors.Is(err, oidc.ErrServerError()) {
			failure(w, err)
			return
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	fail(w, 401, "invalid_token")
}

func (s *server) revoke(w http.ResponseWriter, r *http.Request) {
	if !clientForm(w, r, "token", "token_type_hint") {
		return
	}
	token, _, client, err := op.ParseTokenRevocationRequest(r, s.provider)
	if err != nil {
		failure(w, err)
		return
	}
	if token == "" {
		fail(w, 400, "invalid_request")
		return
	}
	if id, sub, ok := s.bearer(token); ok {
		if err := s.storage.RevokeToken(r.Context(), id, sub, client); err != nil {
			failure(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}
