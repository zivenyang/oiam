package platform

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/v1"
)

func TestAccessShorterExpiryDuringLockWait(t *testing.T) {
	s, session := ssoSetup(t)
	id, _ := startLogin(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	if _, err := s.Confirm(ctx, id, rand.Text(), rand.Text()); err != nil {
		t.Fatal(err)
	}
	in := v1.AccessRequest{Iss: s.Issuer, ApplicationID: "yaji", Mode: "session", Sub: eventSub}
	if err := s.Store.Pool.QueryRow(ctx, "SELECT id::text FROM platform_sessions").Scan(&in.PlatformSID); err != nil {
		t.Fatal(err)
	}

	// Hold the grant row across the deadline. The initial unlocked reads and
	// directory lookup can finish, but the subsequent transaction must wait.
	block, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer block.Rollback(ctx)
	if _, err := block.Exec(ctx, "SELECT id FROM app_grants FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	original := session.ExpiresAt
	session.ExpiresAt = time.Now().Unix() + 2
	done := make(chan error, 1)
	go func() {
		out, err := s.Access(ctx, in)
		if err == nil && out.Active {
			err = errors.New("granted access after the shorter deadline")
		}
		done <- err
	}()

	for {
		var waiting bool
		err := block.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks
			WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-done:
			t.Fatal("access check finished without waiting for grant lock")
		case <-time.After(5 * time.Millisecond):
		}
	}
	deadline := time.Unix(session.ExpiresAt, 0)
	if _, err := block.Exec(ctx, "SELECT pg_sleep_until($1)", deadline); err != nil {
		t.Fatal(err)
	}
	if err := block.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	eventCheck(t, s.Events, "SELECT expires_at=$1 FROM platform_sessions WHERE id=$2", deadline, in.PlatformSID)
	session.ExpiresAt = original
	if out, err := s.Access(ctx, in); err != nil || out.Active {
		t.Fatal("expired session recovered after a later deadline was reported")
	}
}

func TestSubjectAccessKnownStaleVersionDuringOutage(t *testing.T) {
	e, peer := eventSetup(t)
	s := SSO{Events: e}
	receive(t, e, incoming(8, "suspended"), "applied")
	calls := 0
	peer.lookup = func() (v1.Subject, error) {
		calls++
		return v1.Subject{}, context.DeadlineExceeded
	}
	in := v1.AccessRequest{Iss: e.Issuer, Sub: eventSub, ApplicationID: "yaji", Mode: "subject", SubjectVersion: 7}
	if err := e.Store.Pool.QueryRow(t.Context(), "SELECT policy_version FROM app_grants").Scan(&in.PolicyVersion); err != nil {
		t.Fatal(err)
	}
	out, err := s.Access(t.Context(), in)
	if err != nil || out.Active || out.CheckedAt <= 0 || calls != 0 {
		t.Fatal("known stale authorization should be denied locally")
	}
	// Missing, current and newer versions all require an authoritative read.
	for _, version := range []int64{0, 8, 9} {
		in.SubjectVersion = version
		if out, err := s.Access(t.Context(), in); !errors.Is(err, context.DeadlineExceeded) || out.Active {
			t.Fatalf("expected upstream failure for requested version %d", version)
		}
	}
	// Before the first authoritative snapshot the local value has no
	// ordering significance (e.g. after upgrading an M1 subject).
	eventExec(t, e, "UPDATE subjects SET version_known=false")
	in.SubjectVersion = 7
	if out, err := s.Access(t.Context(), in); !errors.Is(err, context.DeadlineExceeded) || out.Active {
		t.Fatal("treated local version as authoritative before the first snapshot")
	}
}

func TestRepeatConfirmationRetainsShorterExpiryOnFailure(t *testing.T) {
	s, session := ssoSetup(t)
	ctx := t.Context()
	id, _ := startLogin(t, s)
	ref := rand.Text()
	if _, err := s.Confirm(ctx, id, ref, rand.Text()); err != nil {
		t.Fatal(err)
	}
	id, _ = startLogin(t, s)
	session.ExpiresAt -= 120
	// Force the second transaction to fail after binding the existing
	// session. Only the new completion should roll back.
	eventExec(t, s.Events, `ALTER TABLE auth_requests ADD CONSTRAINT fail_repeat
		CHECK (completion_hash IS NULL) NOT VALID`)
	if _, err := s.Confirm(ctx, id, ref, rand.Text()); err == nil {
		t.Fatal("expected completion failure")
	}
	eventCheck(t, s.Events, `SELECT expires_at=$1 AND NOT EXISTS (
		SELECT FROM auth_requests WHERE id=$2 AND completion_hash IS NOT NULL) FROM platform_sessions`,
		time.Unix(session.ExpiresAt, 0), id)
}
