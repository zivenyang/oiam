package oidcop_test

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestTokenRevocation(t *testing.T) {
	f := setup(t)
	tokens := f.exchange(t, f.authorize(t))
	other := f.exchange(t, f.authorize(t))
	f.userInfo(t, tokens, http.StatusOK)
	for range 2 {
		values := url.Values{"token": {tokens.AccessToken}, "token_type_hint": {"access_token"}}
		req, err := http.NewRequest("POST", f.server.URL+"/revoke", strings.NewReader(values.Encode()))
		check(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(clientID, f.auth.ClientSecret)
		status(t, f.server.Client(), req, http.StatusOK)
	}
	f.restart(t)
	f.userInfo(t, tokens, http.StatusUnauthorized)
	f.userInfo(t, other, http.StatusOK)
	_, err := f.store.Pool.Exec(f.ctx, "UPDATE access_tokens SET expires_at = now()")
	check(t, err)
	f.userInfo(t, other, http.StatusUnauthorized)
}

func TestRevocationSurvivesRestart(t *testing.T) {
	for _, reason := range []string{"logout", "session", "subject", "admission", "expired"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t)
			a := f.authorize(t)
			tokens := f.exchange(t, a)
			sid := f.verify(t, tokens, a.nonce)
			pending := f.authorize(t)
			switch reason {
			case "logout":
				f.logout(t, "https://other.example.test", http.StatusForbidden)
				f.userInfo(t, tokens, http.StatusOK)
				f.logout(t, f.server.URL, http.StatusNoContent)
			case "session":
				check(t, f.store.RevokeSession(f.ctx, sid))
			case "subject":
				check(t, f.store.SetEnabled(f.ctx, subject, false))
				check(t, f.store.SetEnabled(f.ctx, subject, true))
			case "admission":
				check(t, f.store.RemoveGrant(f.ctx, app, subject))
				check(t, f.store.Grant(f.ctx, app, subject))
			case "expired":
				_, err := f.store.Pool.Exec(f.ctx, "UPDATE platform_sessions SET expires_at = now() WHERE id = $1", sid)
				check(t, err)
			}
			f.restart(t)
			f.userInfo(t, tokens, http.StatusUnauthorized)
			f.rejectExchange(t, f.auth, pending)
		})
	}
}

func TestAdmissionRequired(t *testing.T) {
	f := setup(t)
	check(t, f.store.RemoveGrant(f.ctx, app, subject))
	f.denied(t)
	check(t, f.store.Grant(f.ctx, app, subject))
	check(t, f.store.SetEnabled(f.ctx, subject, false))
	f.denied(t)
}

func (f *fixture) userInfo(t *testing.T, tokens *oauth2.Token, want int) {
	t.Helper()
	req, err := http.NewRequest("GET", f.rp.UserInfoEndpoint(), nil)
	check(t, err)
	tokens.SetAuthHeader(req)
	status(t, f.server.Client(), req, want)
}

func (f *fixture) logout(t *testing.T, origin string, want int) {
	t.Helper()
	req, err := http.NewRequest("POST", f.server.URL+"/logout", nil)
	check(t, err)
	req.Header.Set("Origin", origin)
	status(t, f.browser, req, want)
}

func TestLogoutAfterConcurrentTabsAndOtherDevice(t *testing.T) {
	f := setup(t)
	origin, err := url.Parse(f.server.URL)
	check(t, err)
	first := f.exchange(t, f.authorize(t))
	oldCookies := f.browser.Jar.Cookies(origin)
	f.restart(t)
	second := f.exchange(t, f.authorize(t))
	otherDevice := f.source
	otherDevice.SessionRef = rand.Text()
	f.start(t, otherDevice)
	other := f.exchange(t, f.authorize(t))
	// Restore the cookie from the first tab, as if its response arrived last.
	for _, c := range oldCookies {
		c.Secure = true
		c.Path = "/"
	}
	f.browser.Jar.SetCookies(origin, oldCookies)
	f.logout(t, f.server.URL, http.StatusNoContent)
	f.restart(t)
	f.userInfo(t, first, 401)
	f.userInfo(t, second, 401)
	f.userInfo(t, other, 200)
	f.denied(t)
}

func TestCleanupDoesNotChangeValidity(t *testing.T) {
	f := setup(t)
	tokens := f.exchange(t, f.authorize(t))
	expired := f.begin(t)
	_, err := f.store.Pool.Exec(f.ctx, "UPDATE auth_requests SET expires_at=now()")
	check(t, err)
	statusGET(t, f.browser, expired.loginURL, 403)
	live := f.authorize(t)
	check(t, f.store.Cleanup(f.ctx))
	f.userInfo(t, tokens, 200)
	f.exchange(t, live)
	_, err = f.store.Pool.Exec(f.ctx, "UPDATE platform_sessions SET expires_at=now()")
	check(t, err)
	check(t, f.store.Cleanup(f.ctx))
	var empty bool
	check(t, f.store.Pool.QueryRow(f.ctx, `SELECT NOT EXISTS (SELECT FROM auth_requests)
    AND NOT EXISTS (SELECT FROM access_tokens) AND NOT EXISTS (SELECT FROM platform_sessions)
    AND EXISTS (SELECT FROM audit_events WHERE kind='token.issued')`).Scan(&empty))
	if !empty {
		t.Fatal("expired state retained or audit lost")
	}
}

func TestLoginReferenceAfterCleanup(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		name := "expired"
		if revoked {
			name = "revoked"
		}
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			original := f.exchange(t, f.authorize(t))
			if revoked {
				f.logout(t, f.server.URL, http.StatusNoContent)
			}
			// The source continues to report the same reference as valid
			// beyond its recorded deadline. Cleanup must not permit reuse.
			_, err := f.store.Pool.Exec(f.ctx, "UPDATE platform_sessions SET expires_at=now()")
			check(t, err)
			f.denied(t)
			check(t, f.store.Cleanup(f.ctx))
			f.restart(t)
			f.denied(t)
			f.userInfo(t, original, http.StatusUnauthorized)
			f.source.SessionRef = rand.Text()
			f.start(t, f.source)
			f.userInfo(t, f.exchange(t, f.authorize(t)), http.StatusOK)
		})
	}
}

func TestPolicyVersionInvalidatesIssuedCredentials(t *testing.T) {
	f := setup(t)
	token := f.exchange(t, f.authorize(t))
	a := f.authorize(t)
	_, err := f.store.Pool.Exec(f.ctx, "UPDATE app_grants SET policy_version=nextval('policy_versions')")
	check(t, err)
	f.userInfo(t, token, http.StatusUnauthorized)
	f.rejectExchange(t, f.auth, a)
	f.userInfo(t, f.exchange(t, f.authorize(t)), http.StatusOK)
}
