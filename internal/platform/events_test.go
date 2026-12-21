package platform

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/internal/v1"
)

const eventSub = "00000000-0000-4000-8000-000000000013"

type testPeer struct {
	lookup  func() (v1.Subject, error)
	deliver func(v1.Event) error
}

func (p *testPeer) Subject(context.Context, string) (v1.Subject, error) { return p.lookup() }
func (p *testPeer) Deliver(_ context.Context, in v1.Event) error        { return p.deliver(in) }

func eventSetup(t *testing.T) (Events, *testPeer) {
	t.Helper()
	peer := new(testPeer)
	e := Events{Store: Store{Pool: dbtest.Open(t)}, Issuer: dbtest.Issuer, Peer: peer}
	ctx := t.Context()
	if err := e.Store.Register(ctx, "yaji", "yaji-web", "https://rp.example.test/api/auth/oidc/callback", rand.Text()+rand.Text()); err != nil {
		t.Fatal(err)
	}
	if err := e.Store.Grant(ctx, "yaji", eventSub); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, e.Store.Pool, func(tx pgx.Tx) error {
		ok, err := observeSubject(ctx, tx, eventSub, 7, "active")
		if err == nil && !ok {
			return ErrDenied
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return e, peer
}

func incoming(version int64, status string) v1.Event {
	event := snapshot(eventSub, version, status)
	event.EventID = rand.Text()
	event.Iss = dbtest.Issuer
	event.Reason = status
	if status == "active" {
		event.Reason = "password_reset"
	}
	return event
}

func loginRevoked(ref string) v1.Event {
	return v1.Event{EventID: rand.Text(), Iss: dbtest.Issuer, Type: "login.revoked", Sub: eventSub,
		LoginSID: ref, OccurredAt: time.Now().Unix(), SubjectVersion: 6, Reason: "switch"}
}

func eventCheck(t *testing.T, e Events, query string, args ...any) {
	t.Helper()
	var ok bool
	if err := e.Store.Pool.QueryRow(t.Context(), query, args...).Scan(&ok); err != nil || !ok {
		t.Fatalf("condition failed: %s (%v)", query, err)
	}
}

func eventExec(t *testing.T, e Events, query string, args ...any) {
	t.Helper()
	if _, err := e.Store.Pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func receive(t *testing.T, e Events, in v1.Event, want string) {
	t.Helper()
	reply, err := e.Receive(t.Context(), in)
	if err != nil || reply.Result != want || reply.EventID != in.EventID {
		t.Fatalf("event response %q, want %q (%v)", reply.Result, want, err)
	}
}

func runJob(t *testing.T, e Events, reconcile, want bool) {
	t.Helper()
	if worked, err := e.process(t.Context(), reconcile); err != nil || worked != want {
		t.Fatalf("job claimed %t, want %t (%v)", worked, want, err)
	}
}

func addDevice(t *testing.T, e Events) string {
	t.Helper()
	ref := rand.Text()
	eventExec(t, e, "INSERT INTO login_references VALUES ($1)", digest(ref))
	eventExec(t, e, `INSERT INTO platform_sessions (subject,security_version,login_sid,source_hash,logout_hash,auth_time,expires_at)
        VALUES ($1,7,$2,$3,$4,now(),now()+interval '1 hour')`, eventSub, ref, digest(ref), digest(rand.Text()))
	return ref
}

func TestConcurrentEventReplayAndRollback(t *testing.T) {
	e, _ := eventSetup(t)
	ref, other := addDevice(t, e), addDevice(t, e)
	in := loginRevoked(ref)
	// A failed relay insert must roll back both deduplication and revocation.
	eventExec(t, e, "ALTER TABLE identity_jobs ADD CONSTRAINT fail_relay CHECK (false)")
	if _, err := e.Receive(t.Context(), in); err == nil {
		t.Fatal("accepted without outbox")
	}
	eventCheck(t, e, `SELECT NOT EXISTS (SELECT FROM identity_inbox)
        AND NOT EXISTS (SELECT FROM platform_sessions WHERE revoked_at IS NOT NULL)`)
	eventExec(t, e, "ALTER TABLE identity_jobs DROP CONSTRAINT fail_relay")
	responses := make(chan string, 8)
	for range cap(responses) {
		go func() {
			receipt, err := e.Receive(t.Context(), in)
			if err != nil {
				responses <- "error"
				return
			}
			responses <- receipt.Result
		}()
	}
	counts := map[string]int{}
	for range cap(responses) {
		counts[<-responses]++
	}
	if counts["applied"] != 1 || counts["duplicate"] != 7 {
		t.Fatalf("replay results %v", counts)
	}
	eventCheck(t, e, `SELECT count(*)=1 FROM identity_jobs j JOIN platform_sessions s ON j.platform_sid=s.id
        WHERE s.revoked_at IS NOT NULL AND s.login_sid=$1 AND j.reason='switch'`, ref)
	eventCheck(t, e, `SELECT revoked_at IS NULL FROM platform_sessions WHERE login_sid=$1`, other)
	in.LoginSID = other
	if _, err := e.Receive(t.Context(), in); !errors.Is(err, v1.ErrConflict) {
		t.Fatal("same event ID accepted with changed payload")
	}
	eventCheck(t, e, `SELECT revoked_at IS NULL FROM platform_sessions WHERE login_sid=$1`, other)
	unknown := rand.Text()
	receive(t, e, loginRevoked(unknown), "applied")
	eventCheck(t, e, `SELECT EXISTS (SELECT FROM login_references WHERE source_hash=$1)
        AND (SELECT count(*) FROM identity_jobs)=1`, digest(unknown))
}

func TestReconcileGapAndConflict(t *testing.T) {
	e, peer := eventSetup(t)
	addDevice(t, e)
	receive(t, e, incoming(10, "active"), "applied")
	receive(t, e, incoming(8, "suspended"), "stale")
	eventCheck(t, e, `SELECT blocked AND security_version=10 AND NOT EXISTS (
        SELECT FROM platform_sessions WHERE revoked_at IS NULL) FROM subjects`)
	peer.lookup = func() (v1.Subject, error) {
		return v1.Subject{Active: true, Sub: eventSub, Status: "active", SubjectVersion: 9}, nil
	}
	runJob(t, e, true, true)
	eventCheck(t, e, `SELECT blocked AND EXISTS (SELECT FROM identity_jobs WHERE kind='reconcile' AND attempts=1) FROM subjects`)
	eventExec(t, e, "UPDATE identity_jobs SET available_at=now() WHERE kind='reconcile'")
	// An in-flight response for the right version must not release a newer
	// contradictory event. Only a query *after* the conflict can do so.
	peer.lookup = func() (v1.Subject, error) {
		receive(t, e, incoming(10, "suspended"), "applied")
		return v1.Subject{Active: true, Sub: eventSub, Status: "active", SubjectVersion: 10}, nil
	}
	runJob(t, e, true, true)
	eventCheck(t, e, "SELECT blocked AND status='suspended' FROM subjects")
	peer.lookup = func() (v1.Subject, error) {
		return v1.Subject{Active: true, Sub: eventSub, Status: "active", SubjectVersion: 10}, nil
	}
	runJob(t, e, true, true)
	eventCheck(t, e, `SELECT NOT blocked AND status='active' AND security_version=10
        AND NOT EXISTS (SELECT FROM identity_jobs WHERE kind='reconcile')
        AND NOT EXISTS (SELECT FROM platform_sessions WHERE revoked_at IS NULL) FROM subjects`)
	receive(t, e, incoming(10, "suspended"), "applied")
	eventCheck(t, e, `SELECT blocked AND (SELECT policy_version FROM app_grants)>1 FROM subjects`)
	runJob(t, e, true, true)
	receive(t, e, incoming(11, "deleted"), "applied")
	receive(t, e, incoming(12, "active"), "applied")
	peer.lookup = func() (v1.Subject, error) {
		return v1.Subject{Active: true, Sub: eventSub, Status: "active", SubjectVersion: 12}, nil
	}
	runJob(t, e, true, true)
	eventCheck(t, e, "SELECT blocked AND status='deleted' FROM subjects")
}

func TestRetryQuarantineAndRestart(t *testing.T) {
	e, peer := eventSetup(t)
	in := incoming(8, "suspended")
	receive(t, e, in, "applied")
	var first v1.Event
	peer.deliver = func(out v1.Event) error {
		first = out
		return &v1.DeliveryError{RetryAfter: time.Minute}
	}
	runJob(t, e, false, true)
	if !first.Valid(false) || first.EventID == in.EventID || first.Reason != in.Reason || first.Iss != e.Issuer {
		t.Fatal("invalid second hop")
	}
	runJob(t, e, false, false)
	eventCheck(t, e, `SELECT available_at>=created_at+interval '60 seconds' AND attempts=1 FROM identity_jobs`)
	cfg := e.Store.Pool.Config()
	e.Store.Pool.Close()
	restarted, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	e.Store.Pool = restarted
	eventExec(t, e, "UPDATE identity_jobs SET available_at=now()")
	peer.deliver = func(out v1.Event) error {
		if out != first {
			t.Fatal("retry changed envelope")
		}
		return &v1.DeliveryError{Permanent: true}
	}
	runJob(t, e, false, true)
	eventCheck(t, e, `SELECT attempts=2 AND quarantined_at IS NOT NULL FROM identity_jobs`)
	eventExec(t, e, "UPDATE identity_jobs SET available_at=now()")
	runJob(t, e, false, false)
	eventExec(t, e, "UPDATE identity_jobs SET quarantined_at=NULL")
	peer.deliver = func(out v1.Event) error {
		if out != first {
			t.Fatal("manual release changed envelope")
		}
		// Another replica may poll while delivery is still in flight.
		runJob(t, e, false, false)
		return nil
	}
	runJob(t, e, false, true)
	eventCheck(t, e, "SELECT NOT EXISTS (SELECT FROM identity_jobs)")
	receive(t, e, in, "duplicate")
	runJob(t, e, false, false)
}

func TestBackoffBound(t *testing.T) {
	for _, n := range []int64{1, 2, 8, 9, 64, 50000} {
		delay := backoff(n)
		if delay < time.Second || delay > 5*time.Minute {
			t.Fatalf("backoff at %d attempts: %v", n, delay)
		}
	}
}

// Simulate an old process coming back just after another replica reclaimed
// its expired lease and failed delivery. The late acknowledgment may not
// discard the newer replica's durable retry.
func TestExpiredDeliveryLease(t *testing.T) {
	e, peer := eventSetup(t)
	receive(t, e, incoming(8, "suspended"), "applied")
	peer.deliver = func(first v1.Event) error {
		eventExec(t, e, "UPDATE identity_jobs SET available_at=now()")
		replica := e
		replica.Peer = &testPeer{deliver: func(second v1.Event) error {
			if first != second {
				t.Fatal("reclaimed delivery changed event")
			}
			return &v1.DeliveryError{}
		}}
		runJob(t, replica, false, true)
		return nil
	}
	runJob(t, e, false, true)
	eventCheck(t, e, "SELECT attempts=2 AND available_at>now() FROM identity_jobs")
}

func TestObservedVersionChangeBeforeEvent(t *testing.T) {
	e, peer := eventSetup(t)
	observe := func(version int64, status string, want bool) {
		t.Helper()
		err := pgx.BeginFunc(t.Context(), e.Store.Pool, func(tx pgx.Tx) error {
			ok, err := observeSubject(t.Context(), tx, eventSub, version, status)
			if ok != want {
				t.Errorf("version %d accepted=%t, want %t", version, ok, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	addDevice(t, e)
	observe(8, "active", true)
	eventCheck(t, e, `SELECT reason='password_changed' AND subject_version=8 AND
        NOT EXISTS (SELECT FROM platform_sessions WHERE revoked_at IS NULL) FROM identity_jobs`)
	observe(7, "active", false)
	observe(10, "active", false)
	observe(10, "active", false)
	peer.lookup = func() (v1.Subject, error) { return v1.Subject{}, context.DeadlineExceeded }
	runJob(t, e, true, true)
	eventCheck(t, e, `SELECT blocked AND security_version=10 FROM subjects`)
	eventExec(t, e, "UPDATE identity_jobs SET available_at=now() WHERE kind='reconcile'")
	peer.lookup = func() (v1.Subject, error) {
		return v1.Subject{Sub: eventSub, SubjectVersion: 11, Status: "suspended"}, nil
	}
	runJob(t, e, true, true)
	eventCheck(t, e, `SELECT NOT blocked AND status='suspended' AND security_version=11 FROM subjects`)
	observe(12, "active", true)
	eventCheck(t, e, `SELECT reason='reactivated' FROM identity_jobs WHERE subject_version=12`)
}

func TestLoginRevocationAheadOfSubject(t *testing.T) {
	for _, mapped := range []bool{false, true} {
		name := "unmapped"
		if mapped {
			name = "mapped"
		}
		t.Run(name, func(t *testing.T) {
			e, peer := eventSetup(t)
			ref := rand.Text()
			if mapped {
				ref = addDevice(t, e)
			}
			other := addDevice(t, e)
			in := loginRevoked(ref)
			in.SubjectVersion = 10
			receive(t, e, in, "applied")
			receive(t, e, in, "duplicate")
			eventCheck(t, e, `SELECT blocked AND security_version=7 AND status='active'
				AND EXISTS (SELECT FROM identity_jobs WHERE kind='reconcile' AND subject_version=10)
				AND EXISTS (SELECT FROM login_references WHERE source_hash=$1)
				AND NOT EXISTS (SELECT FROM platform_sessions WHERE login_sid=$2 AND revoked_at IS NULL)
				AND EXISTS (SELECT FROM platform_sessions WHERE login_sid=$3 AND revoked_at IS NULL)
				AND (EXISTS (SELECT FROM identity_jobs WHERE kind='session.revoked'))=$4
				AND NOT EXISTS (SELECT FROM identity_jobs WHERE kind='subject.changed')
				FROM subjects`, digest(ref), ref, other, mapped)
			// An intermediate snapshot must not lower the reconciliation floor.
			receive(t, e, incoming(8, "active"), "applied")
			peer.lookup = func() (v1.Subject, error) {
				return v1.Subject{Sub: eventSub, Active: true, Status: "active", SubjectVersion: 9}, nil
			}
			runJob(t, e, true, true)
			eventCheck(t, e, `SELECT blocked AND EXISTS (
				SELECT FROM identity_jobs WHERE kind='reconcile' AND subject_version=10 AND attempts=1) FROM subjects`)
			eventExec(t, e, "UPDATE identity_jobs SET available_at=now() WHERE kind='reconcile'")
			peer.lookup = func() (v1.Subject, error) {
				return v1.Subject{Sub: eventSub, Status: "suspended", SubjectVersion: 10}, nil
			}
			runJob(t, e, true, true)
			eventCheck(t, e, `SELECT NOT blocked AND security_version=10 AND status='suspended'
				AND NOT EXISTS (SELECT FROM identity_jobs WHERE kind='reconcile')
				AND EXISTS (SELECT FROM identity_jobs WHERE kind='subject.changed' AND subject_version=10 AND status='suspended')
				FROM subjects`)
		})
	}
}

func TestLoginRevocationDuringReconciliation(t *testing.T) {
	e, peer := eventSetup(t)
	receive(t, e, incoming(9, "active"), "applied")
	peer.lookup = func() (v1.Subject, error) {
		in := loginRevoked(rand.Text())
		in.SubjectVersion = 12
		receive(t, e, in, "applied")
		return v1.Subject{Sub: eventSub, SubjectVersion: 9, Active: true, Status: "active"}, nil
	}
	runJob(t, e, true, true)
	eventCheck(t, e, `SELECT blocked AND EXISTS (
		SELECT FROM identity_jobs WHERE kind='reconcile' AND subject_version=12) FROM subjects`)
}

func TestFirstSubjectEventAfterBaseline(t *testing.T) {
	e, peer := eventSetup(t)
	in := incoming(7, "active")
	eventCheck(t, e, "SELECT NOT EXISTS (SELECT FROM identity_jobs)")
	receive(t, e, in, "applied")
	receive(t, e, in, "duplicate")
	peer.deliver = func(out v1.Event) error {
		if out.EventID == in.EventID || out.Sub != in.Sub || out.Type != in.Type || out.SubjectVersion != 7 ||
			out.Status != in.Status || out.Reason != in.Reason || out.OccurredAt != in.OccurredAt {
			t.Fatal("incorrect relay after first authoritative read")
		}
		return nil
	}
	runJob(t, e, false, true)
	// After successful delivery the outbox is empty. A new source ID for
	// the same snapshot must not create another downstream invalidation.
	receive(t, e, incoming(7, "active"), "applied")
	runJob(t, e, false, false)
}

func TestLogoutBeforeFirstSubjectSnapshot(t *testing.T) {
	e, peer := eventSetup(t)
	const sub = "00000000-0000-4000-8000-000000000015"
	if err := e.Store.Grant(t.Context(), "yaji", sub); err != nil {
		t.Fatal(err)
	}
	peer.lookup = func() (v1.Subject, error) {
		ev := loginRevoked(rand.Text())
		ev.Sub, ev.SubjectVersion = sub, 10
		receive(t, e, ev, "applied")
		return v1.Subject{Sub: sub, Active: true, Status: "active", SubjectVersion: 7, CheckedAt: time.Now().Unix()}, nil
	}
	out, err := (SSO{Events: e}).Access(t.Context(), v1.AccessRequest{Iss: e.Issuer, Sub: sub, ApplicationID: "yaji", Mode: "subject"})
	if err != nil || out.Active {
		t.Fatal("accepted stale first snapshot after a newer login revocation")
	}
	eventCheck(t, e, `SELECT blocked AND EXISTS (SELECT FROM identity_jobs
		WHERE kind='reconcile' AND subject=$1 AND subject_version=10) FROM subjects WHERE id=$1`, sub)
}

func TestConflictingSnapshotPreservesDeletedRelay(t *testing.T) {
	e, peer := eventSetup(t)
	receive(t, e, incoming(8, "deleted"), "applied")
	peer.deliver = func(v1.Event) error { return nil }
	runJob(t, e, false, true)
	receive(t, e, incoming(8, "active"), "applied")
	peer.lookup = func() (v1.Subject, error) {
		return v1.Subject{Sub: eventSub, Status: "deleted", SubjectVersion: 8}, nil
	}
	runJob(t, e, true, true)
	receive(t, e, incoming(8, "deleted"), "applied")
	runJob(t, e, false, false)
	eventCheck(t, e, `SELECT NOT blocked AND status='deleted' AND snapshot_queued FROM subjects`)
}

func TestReconcileBeforeFirstDirectoryVersion(t *testing.T) {
	e, peer := eventSetup(t)
	// M1 used this counter for local enable/disable operations. Its value
	// is unrelated to the first directory version after the upgrade.
	eventExec(t, e, "UPDATE subjects SET version_known=false,security_version=20")
	in := loginRevoked(rand.Text())
	in.SubjectVersion = 10
	receive(t, e, in, "applied")
	peer.lookup = func() (v1.Subject, error) {
		return v1.Subject{Sub: eventSub, Status: "active", Active: true, SubjectVersion: 10}, nil
	}
	runJob(t, e, true, true)
	eventCheck(t, e, `SELECT version_known AND security_version=10 AND NOT blocked
		AND NOT EXISTS (SELECT FROM identity_jobs WHERE kind='reconcile') FROM subjects`)
}
