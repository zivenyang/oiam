package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/zivenyang/oiam/internal/v1"
	"golang.org/x/oauth2"
)

type browserFlow struct {
	state, nonce, verifier, id, completion string
}

func (f *m2Stack) redirect(t *testing.T, target string) *url.URL {
	t.Helper()
	req, err := http.NewRequest("GET", target, nil)
	mustM2(t, err)
	if req.URL.Scheme+"://"+req.URL.Host != f.issuer {
		t.Fatal("unexpected off-issuer navigation")
	}
	res, _ := m2Request(t, f.browser, req, 302)
	next, err := res.Location()
	mustM2(t, err)
	return next
}

func (f *m2Stack) begin(t *testing.T) browserFlow {
	t.Helper()
	a := browserFlow{state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier()}
	start := f.auth.AuthCodeURL(a.state, oidc.Nonce(a.nonce), oauth2.S256ChallengeOption(a.verifier))
	login := f.redirect(t, start)
	a.id = login.Query().Get("id")
	if a.id == "" || login.Path != "/login" {
		t.Fatal("missing authorization transaction")
	}
	cloud := f.redirect(t, login.String())
	if cloud.String() != testRelay+"/auth/oiam?transaction_id="+url.QueryEscape(a.id) {
		t.Fatal("unexpected identity relay target")
	}
	for _, cookie := range f.browser.Jar.Cookies(login) {
		if cookie.Name == "__Host-oiam-"+a.id {
			f.sensitive = append(f.sensitive, cookie.Value)
		}
	}
	return a
}

func (a browserFlow) confirmation(login string) map[string]string {
	return map[string]string{"transaction_id": a.id, "login_sid": login}
}

func (f *m2Stack) raceConfirm(t *testing.T, login v1.Session) browserFlow {
	t.Helper()
	a := f.begin(t)
	body, err := json.Marshal(a.confirmation(login.LoginSID))
	mustM2(t, err)
	start := make(chan struct{})
	results := make(chan *http.Response, 6)
	shared := rand.Text()
	for i := range cap(results) {
		req, err := http.NewRequest("POST", f.internal+confirmPath, bytes.NewReader(body))
		mustM2(t, err)
		key := shared
		if i%2 == 1 {
			key = rand.Text()
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Request-ID", rand.Text())
		req.Header.Set("Idempotency-Key", key)
		go func() {
			<-start
			res, _ := f.cloud.Do(req)
			results <- res
		}()
	}
	close(start)
	var issued, conflicts int
	for range cap(results) {
		res := <-results
		if res == nil {
			continue
		}
		var out struct {
			Code  string `json:"completion_code"`
			Error string `json:"error"`
		}
		err := json.NewDecoder(res.Body).Decode(&out)
		res.Body.Close()
		if err != nil {
			continue
		}
		switch {
		case res.StatusCode == 200 && out.Code != "":
			a.completion = out.Code
			issued++
		case res.StatusCode == 409 && out.Code == "" && out.Error == "already_used":
			conflicts++
		}
	}
	if issued != 1 || conflicts != cap(results)-1 {
		t.Fatalf("issued %d completions and reported %d conflicts", issued, conflicts)
	}
	f.sensitive = append(f.sensitive, a.completion, shared, login.LoginSID)
	return a
}

func (f *m2Stack) confirm(t *testing.T, a browserFlow, login v1.Session, key string) browserFlow {
	t.Helper()
	var result v1.Completion
	f.post(t, f.cloud, confirmPath, key, a.confirmation(login.LoginSID), &result, 200)
	now := time.Now().Unix()
	if result.CompletionCode == "" || result.ExpiresAt <= now || result.ExpiresAt > now+60 || result.ExpiresAt > login.ExpiresAt {
		t.Fatal("invalid completion code or lifetime")
	}
	a.completion = result.CompletionCode
	f.sensitive = append(f.sensitive, login.LoginSID, key, a.completion)
	return a
}

func (f *m2Stack) resume(t *testing.T, a browserFlow, client *http.Client, origin string, want ...int) *url.URL {
	t.Helper()
	form := url.Values{"transaction_id": {a.id}, "completion_code": {a.completion}}
	req, err := http.NewRequest("POST", f.issuer+"/login/resume", strings.NewReader(form.Encode()))
	mustM2(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	res, _ := m2Request(t, client, req, want...)
	if res.StatusCode != 303 {
		return nil
	}
	next, err := res.Location()
	mustM2(t, err)
	if next.Path != "/authorize/callback" || next.Query().Get("id") != a.id || strings.Contains(next.String(), a.completion) {
		t.Fatal("unexpected authorization recovery URL")
	}
	return next
}

func (f *m2Stack) code(t *testing.T, a browserFlow) string {
	t.Helper()
	next := f.resume(t, a, f.browser, f.issuer, 303)
	// Replay while the original browser still has its transaction cookie.
	f.resume(t, a, f.browser, f.issuer, 400, 403, 409, 410)
	target := f.redirect(t, next.String())
	params := target.Query()
	target.RawQuery = ""
	if target.String() != testCallback || params.Get("state") != a.state || params.Get("code") == "" {
		t.Fatal("authorization code missing or bound to another RP")
	}
	f.sensitive = append(f.sensitive, params.Get("code"), a.verifier)
	return params.Get("code")
}

func (f *m2Stack) signIn(t *testing.T, a browserFlow, login v1.Session) v1.AccessRequest {
	t.Helper()
	return f.exchange(t, a, login, f.code(t, a))
}

func (f *m2Stack) exchange(t *testing.T, a browserFlow, login v1.Session, code string) v1.AccessRequest {
	t.Helper()
	tokens, err := f.auth.Exchange(f.ctx, code, oauth2.VerifierOption(a.verifier))
	mustM2(t, err)
	raw, _ := tokens.Extra("id_token").(string)
	f.sensitive = append(f.sensitive, tokens.AccessToken, raw)
	id, err := f.provider.Verifier(&oidc.Config{ClientID: f.auth.ClientID, SupportedSigningAlgs: []string{oidc.RS256}}).Verify(f.ctx, raw)
	mustM2(t, err)
	var claims struct {
		v1.AccessRequest
		AuthTime int64  `json:"auth_time"`
		LoginSID string `json:"login_sid"`
	}
	mustM2(t, id.Claims(&claims))
	if id.Nonce != a.nonce || id.Subject != login.Sub || claims.AuthTime != login.AuthTime || claims.SubjectVersion != login.SubjectVersion ||
		claims.PolicyVersion < 1 || claims.PlatformSID == "" || claims.PlatformSID == login.LoginSID || claims.LoginSID != "" || claims.Iss != f.issuer {
		t.Fatal("wrong ID token bindings, subject, session or versions")
	}
	info, err := f.provider.UserInfo(f.ctx, oauth2.StaticTokenSource(tokens))
	mustM2(t, err)
	if info.Subject != id.Subject {
		t.Fatal("inconsistent UserInfo subject")
	}
	claims.Mode, claims.ApplicationID = "session", "yaji"
	return claims.AccessRequest
}

func (f *m2Stack) access(t *testing.T, in v1.AccessRequest, active bool) v1.AccessResponse {
	t.Helper()
	var out v1.AccessResponse
	begin := time.Now().Unix()
	f.post(t, f.yaji, accessPath, "", in, &out, 200)
	if out.Active != active || out.CheckedAt < begin || out.CheckedAt > time.Now().Unix() {
		t.Fatal("wrong admission or freshness")
	}
	if active {
		if out.Iss != in.Iss || out.Sub != in.Sub || out.Mode != in.Mode || out.ApplicationID != "yaji" || out.PlatformSID != in.PlatformSID ||
			out.SubjectVersion != 7 || out.PolicyVersion < 1 || (in.Mode == "session" && out.ExpiresAt <= out.CheckedAt) {
			t.Fatal("incorrect authoritative access response")
		}
	} else if out != (v1.AccessResponse{CheckedAt: out.CheckedAt}) {
		t.Fatal("inactive response disclosed identity details")
	}
	return out
}

func TestM2WebSSO(t *testing.T) {
	f := newM2Stack(t, testRelay, testCallback)
	now := time.Now().Unix()
	login := v1.Session{Active: true, LoginSID: rand.Text(), Sub: pilot, AuthTime: now - 120, Method: "ldap", ExpiresAt: now + 600, SubjectVersion: 7}
	f.sessions.Store(login.LoginSID, login)

	// A public caller cannot reach the internal route. Even an authenticated
	// RP is not a directory and cannot confirm a login.
	req, err := http.NewRequest("POST", f.issuer+confirmPath, nil)
	mustM2(t, err)
	m2Request(t, f.public, req, 404)
	a := f.begin(t)
	key := rand.Text()
	in := a.confirmation(login.LoginSID)
	f.post(t, f.yaji, confirmPath, key, in, nil, 403)
	f.post(t, f.cloud, confirmPath, "", in, nil, 400)
	a = f.confirm(t, a, login, key)
	f.post(t, f.cloud, confirmPath, key, in, nil, 409)
	f.post(t, f.cloud, confirmPath, rand.Text(), in, nil, 409)
	f.post(t, f.cloud, confirmPath, key, a.confirmation(rand.Text()), nil, 409)
	req, err = http.NewRequest("GET", f.issuer+"/authorize/callback?id="+url.QueryEscape(a.id), nil)
	mustM2(t, err)
	m2Request(t, f.browser, req, 400, 403)

	// The fragment never travels in the request line. Emulate the recovery
	// page's same-origin form POST without following any off-issuer URLs.
	req, err = http.NewRequest("GET", f.issuer+"/login/resume#transaction_id="+a.id+"&completion_code="+a.completion, nil)
	mustM2(t, err)
	page, body := m2Request(t, f.browser, req, 200)
	if page.Header.Get("Cache-Control") != "no-store" || page.Header.Get("Referrer-Policy") != "no-referrer" ||
		!strings.Contains(string(body), "replaceState") || strings.Contains(string(body), a.completion) {
		t.Fatal("recovery page failed to protect completion code")
	}
	f.resume(t, a, f.public, f.issuer, 400, 403)
	f.resume(t, a, f.browser, testRelay, 400, 403)
	f.resume(t, a, f.browser, "null", 400, 403)
	wrong := a
	wrong.completion = rand.Text()
	f.resume(t, wrong, f.browser, f.issuer, 400, 403)
	first := f.signIn(t, a, login)
	firstCheck := first
	firstCheck.SubjectVersion, firstCheck.PolicyVersion = 0, 0
	checked := f.access(t, firstCheck, true)
	if checked.SubjectVersion != first.SubjectVersion || checked.PolicyVersion != first.PolicyVersion || checked.ExpiresAt != login.ExpiresAt {
		t.Fatal("initial status and signed versions differ")
	}
	f.post(t, f.cloud, accessPath, "", first, nil, 403)
	subject := first
	subject.Mode, subject.PlatformSID = "subject", ""
	f.access(t, subject, true)
	wrongVersion := first
	wrongVersion.SubjectVersion--
	f.access(t, wrongVersion, false)
	wrongVersion = subject
	wrongVersion.PolicyVersion++
	f.access(t, wrongVersion, false)
	otherApp := first
	otherApp.ApplicationID = "unregistered"
	f.post(t, f.yaji, accessPath, "", otherApp, nil, 403)
	wrongReference := first
	wrongReference.PlatformSID = login.LoginSID
	f.access(t, wrongReference, false)

	// Repeated confirmations may shorten a session but must never extend it.
	login.ExpiresAt += 600
	f.sessions.Store(login.LoginSID, login)
	again := f.signIn(t, f.confirm(t, f.begin(t), login, rand.Text()), login)
	if again.PlatformSID != first.PlatformSID || f.access(t, again, true).ExpiresAt != checked.ExpiresAt {
		t.Fatal("same source login changed or extended the platform session")
	}
	secondLogin := login
	secondLogin.LoginSID, secondLogin.Method = rand.Text(), "unigate"
	f.sessions.Store(secondLogin.LoginSID, secondLogin)
	second := f.signIn(t, f.raceConfirm(t, secondLogin), secondLogin)
	if second.PlatformSID == first.PlatformSID {
		t.Fatal("two devices share one platform session")
	}

	// Loss of the authority cannot be hidden by a successful prior check.
	pending := f.confirm(t, f.begin(t), login, rand.Text())
	code := f.code(t, pending)
	f.unavailable.Store(true)
	f.post(t, f.yaji, accessPath, "", first, nil, 503)
	f.post(t, f.yaji, accessPath, "", subject, nil, 503)
	if _, err := f.auth.Exchange(f.ctx, code, oauth2.VerifierOption(pending.verifier)); err == nil {
		t.Fatal("exchanged a code without a live authority")
	}
	f.unavailable.Store(false)
	f.access(t, first, true)

	event := v1.Event{EventID: rand.Text(), Type: "login.revoked", OccurredAt: time.Now().Unix(), Iss: f.issuer,
		Sub: pilot, SubjectVersion: 7, LoginSID: login.LoginSID, Reason: "switch"}
	for _, want := range []string{"applied", "duplicate"} {
		var receipt v1.Receipt
		f.post(t, f.cloud, eventsPath, "", event, &receipt, 200)
		if receipt.EventID != event.EventID || receipt.Result != want {
			t.Fatal("incorrect revocation acknowledgement")
		}
	}
	f.access(t, first, false)
	f.access(t, second, true)
	f.access(t, subject, true)
	f.post(t, f.cloud, confirmPath, rand.Text(), f.begin(t).confirmation(login.LoginSID), nil, 403)
	select {
	case got := <-f.delivered:
		if got.Type != "session.revoked" || got.PlatformSID != first.PlatformSID || got.LoginSID != "" || got.Sub != pilot ||
			got.Iss != f.issuer || got.EventID == event.EventID || got.Reason != "switch" {
			t.Fatal("incorrect downstream revocation")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("revocation not delivered")
	}

	// Pending and already confirmed transactions must both respect expiry.
	expired := f.confirm(t, f.begin(t), secondLogin, rand.Text())
	_, err = f.store.Pool.Exec(f.ctx, "UPDATE auth_requests SET completion_expiry=now() WHERE id=$1", expired.id)
	mustM2(t, err)
	f.resume(t, expired, f.browser, f.issuer, 400, 403, 410)
	for _, confirmed := range []bool{false, true} {
		stale := f.begin(t)
		if confirmed {
			stale = f.confirm(t, stale, secondLogin, rand.Text())
		}
		_, err := f.store.Pool.Exec(f.ctx, "UPDATE auth_requests SET expires_at=now() WHERE id=$1", stale.id)
		mustM2(t, err)
		if confirmed {
			f.resume(t, stale, f.browser, f.issuer, 400, 403, 410)
		} else {
			f.post(t, f.cloud, confirmPath, rand.Text(), stale.confirmation(secondLogin.LoginSID), nil, 410)
		}
	}
	secondLogin.ExpiresAt = now
	f.sessions.Store(secondLogin.LoginSID, secondLogin)
	f.access(t, second, false)
	f.post(t, f.cloud, confirmPath, rand.Text(), f.begin(t).confirmation(secondLogin.LoginSID), nil, 403)
	mustM2(t, f.store.RemoveGrant(f.ctx, "yaji", pilot))
	f.access(t, subject, false)
	mustM2(t, f.store.Grant(f.ctx, "yaji", pilot))
	f.access(t, subject, false)
	subject.PolicyVersion = 0
	if f.access(t, subject, true).PolicyVersion <= first.PolicyVersion {
		t.Fatal("readmission did not advance policy version")
	}

	changed := v1.Event{EventID: rand.Text(), Type: "subject.changed", OccurredAt: time.Now().Unix(), Iss: f.issuer,
		Sub: pilot, SubjectVersion: 8, Status: "suspended", Reason: "suspended"}
	f.post(t, f.cloud, eventsPath, "", changed, nil, 200)
	f.access(t, subject, false)
}
