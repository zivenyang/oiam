package platform

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/v1"
)

func startLogin(t *testing.T, s SSO) (id, browser string) {
	t.Helper()
	id, browser = rand.Text(), rand.Text()
	a := Authorization{ID: id, ClientID: "yaji-web", RedirectURI: "https://rp.example.test/api/auth/oidc/callback",
		State: rand.Text(), Nonce: rand.Text(), Challenge: strings.Repeat("A", 43)}
	if err := s.Store.Begin(t.Context(), a, browser); err != nil {
		t.Fatal(err)
	}
	return id, browser
}

func ssoSetup(t *testing.T) (SSO, *v1.Session) {
	t.Helper()
	e, _ := eventSetup(t)
	now := time.Now().Unix()
	session := &v1.Session{Active: true, Sub: eventSub, AuthTime: now - 60, ExpiresAt: now + 600, SubjectVersion: 7, CheckedAt: now, Method: "local"}
	return SSO{Events: e, LogoutKey: []byte(rand.Text()), Session: func(_ context.Context, ref string) (v1.Session, error) {
		out := *session
		out.LoginSID = ref
		return out, nil
	}}, session
}

func TestConcurrentCompletionAndPolicyChange(t *testing.T) {
	s, _ := ssoSetup(t)
	ctx := t.Context()
	id, browser := startLogin(t, s)
	ref, key := rand.Text(), rand.Text()
	code, err := s.Confirm(ctx, id, ref, key)
	if err != nil {
		t.Fatal(err)
	}
	eventCheck(t, s.Events, `SELECT completion_hash=$1 AND completion_expiry<=expires_at
 AND EXISTS (SELECT FROM confirmation_keys WHERE key_hash=$2 AND issued)
 FROM auth_requests WHERE id=$3`, digest(code.CompletionCode), digest(key), id)
	results := make(chan error, 8)
	for range cap(results) {
		go func() { _, err := s.Redeem(ctx, id, browser, code.CompletionCode); results <- err }()
	}
	successes := 0
	for range cap(results) {
		err := <-results
		if err == nil {
			successes++
		} else if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("completion succeeded %d times", successes)
	}
	eventExec(t, s.Events, "UPDATE app_grants SET policy_version=nextval('policy_versions')")
	if err := pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error { _, err := Callback(ctx, tx, id, browser); return err }); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("old transaction survived policy change")
	}
}

func TestConfirmationPreservesRevocation(t *testing.T) {
	s, session := ssoSetup(t)
	ctx := t.Context()
	ref := rand.Text()
	receive(t, s.Events, loginRevoked(ref), "applied")
	id, _ := startLogin(t, s)
	if _, err := s.Confirm(ctx, id, ref, rand.Text()); !errors.Is(err, v1.ErrLogin) {
		t.Fatal("accepted a login revoked before mapping")
	}
	ref = rand.Text()
	if _, err := s.Confirm(ctx, id, ref, rand.Text()); err != nil {
		t.Fatal(err)
	}
	id, _ = startLogin(t, s)
	session.SubjectVersion++
	if _, err := s.Confirm(ctx, id, ref, rand.Text()); !errors.Is(err, v1.ErrLogin) {
		t.Fatal("reused login across version change")
	}
	eventCheck(t, s.Events, `SELECT security_version=8 AND NOT EXISTS(SELECT FROM platform_sessions WHERE revoked_at IS NULL)
 AND EXISTS(SELECT FROM identity_jobs WHERE kind='subject.changed' AND subject_version=8) FROM subjects`)
}

func TestLiveSwitchAndShorterExpiry(t *testing.T) {
	s, session := ssoSetup(t)
	ctx := t.Context()
	id, _ := startLogin(t, s)
	ref := rand.Text()
	if _, err := s.Confirm(ctx, id, ref, rand.Text()); err != nil {
		t.Fatal(err)
	}
	in := v1.AccessRequest{Iss: s.Issuer, ApplicationID: "yaji", Mode: "session", Sub: eventSub}
	if err := s.Store.Pool.QueryRow(ctx, "SELECT id::text FROM platform_sessions").Scan(&in.PlatformSID); err != nil {
		t.Fatal(err)
	}
	session.ExpiresAt -= 120
	first, err := s.Access(ctx, in)
	if err != nil || !first.Active || first.ExpiresAt != session.ExpiresAt {
		t.Fatal("did not shorten expiry")
	}
	session.ExpiresAt += 300
	again, err := s.Access(ctx, in)
	if err != nil || !again.Active || first.ExpiresAt != again.ExpiresAt {
		t.Fatal("restored earlier expiry")
	}
	session.Sub = "00000000-0000-4000-8000-000000000014"
	if out, err := s.Access(ctx, in); err != nil || out.Active {
		t.Fatal("account switch went unnoticed")
	}
	session.Sub = eventSub
	if out, err := s.Access(ctx, in); err != nil || out.Active {
		t.Fatal("old login revived")
	}
	eventCheck(t, s.Events, "SELECT platform_sid=$1 AND kind='session.revoked' FROM identity_jobs", in.PlatformSID)
}
