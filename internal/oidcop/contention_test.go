package oidcop_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

// Wait for actual PostgreSQL lock contention instead of assuming the HTTP
// request has reached its transaction after a fixed delay.
func waitForBlock(t *testing.T, tx pgx.Tx, blocker uint32) uint32 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	for {
		var pid uint32
		err := tx.QueryRow(ctx, `SELECT DISTINCT pid FROM pg_locks
			WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1`, blocker).Scan(&pid)
		if err == nil {
			return pid
		}
		if err != pgx.ErrNoRows {
			t.Fatal("expected a blocked transaction")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestExchangeAndGrantRemoval(t *testing.T) {
	f := setup(t)
	existing := f.exchange(t, f.authorize(t))
	pending := f.authorize(t)
	block, err := f.store.Pool.Begin(f.ctx)
	check(t, err)
	defer block.Rollback(f.ctx)
	_, err = block.Exec(f.ctx, "SELECT id FROM subjects FOR UPDATE")
	check(t, err)

	type result struct {
		tokens *oauth2.Token
		err    error
	}
	issued := make(chan result, 1)
	go func() {
		tokens, err := f.auth.Exchange(f.ctx, pending.code, oauth2.VerifierOption(pending.verifier))
		issued <- result{tokens, err}
	}()
	exchangePID := waitForBlock(t, block, block.Conn().PgConn().PID())
	// An exchange waiting for the subject must not already hold the child
	// request that a cascading revocation needs.
	_, err = block.Exec(f.ctx, "SELECT id FROM auth_requests FOR UPDATE NOWAIT")
	check(t, err)
	removed := make(chan error, 1)
	go func() { removed <- f.store.RemoveGrant(f.ctx, app, subject) }()
	waitForBlock(t, block, exchangePID)
	check(t, block.Rollback(f.ctx))

	r := <-issued
	check(t, r.err)
	check(t, <-removed)
	check(t, f.store.Grant(f.ctx, app, subject))
	f.userInfo(t, existing, http.StatusUnauthorized)
	f.userInfo(t, r.tokens, http.StatusUnauthorized)
	f.rejectExchange(t, f.auth, pending)
}

// Force the inverse ordering: the real revocation has locked the grant
// and is waiting for its cascading delete when the exchange begins.
func TestGrantRemovalBeforeExchange(t *testing.T) {
	f := setup(t)
	pending := f.authorize(t)
	block, err := f.store.Pool.Begin(f.ctx)
	check(t, err)
	defer block.Rollback(f.ctx)
	_, err = block.Exec(f.ctx, "SELECT id FROM auth_requests FOR UPDATE")
	check(t, err)

	removed := make(chan error, 1)
	go func() { removed <- f.store.RemoveGrant(f.ctx, app, subject) }()
	removerPID := waitForBlock(t, block, block.Conn().PgConn().PID())
	exchanged := make(chan error, 1)
	go func() {
		_, err := f.auth.Exchange(f.ctx, pending.code, oauth2.VerifierOption(pending.verifier))
		exchanged <- err
	}()
	waitForBlock(t, block, removerPID)
	check(t, block.Rollback(f.ctx))
	check(t, <-removed)
	var response *oauth2.RetrieveError
	if !errors.As(<-exchanged, &response) || response.Response.StatusCode != http.StatusBadRequest || response.ErrorCode != "invalid_grant" {
		t.Fatal("expected invalid_grant after concurrent removal")
	}
	var clean bool
	check(t, f.store.Pool.QueryRow(f.ctx, `SELECT NOT EXISTS(SELECT FROM access_tokens)
        AND NOT EXISTS(SELECT FROM audit_events WHERE kind='token.issued')
        AND NOT EXISTS(SELECT FROM auth_requests)`).Scan(&clean))
	if !clean {
		t.Fatal("removal left a pending request or an issuance")
	}
}

func TestDeadlinesWhileWaitingForLocks(t *testing.T) {
	for _, stage := range []string{"login", "callback"} {
		t.Run(stage, func(t *testing.T) {
			f := setup(t)
			f.exchange(t, f.authorize(t)) // existing session to reuse
			a := f.begin(t)
			target := a.loginURL
			if stage == "callback" {
				target = f.redirect(t, target).String()
			}
			block, err := f.store.Pool.Begin(f.ctx)
			check(t, err)
			defer block.Rollback(f.ctx)
			var deadline string
			if stage == "login" {
				_, err = block.Exec(f.ctx, "SELECT id FROM platform_sessions FOR UPDATE")
				check(t, err)
				_, err = f.store.Pool.Exec(f.ctx, "UPDATE auth_requests SET expires_at=clock_timestamp()+interval '1 second'")
				deadline = "SELECT pg_sleep_until(expires_at) FROM auth_requests"
			} else {
				_, err = block.Exec(f.ctx, "SELECT id FROM auth_requests FOR UPDATE")
				check(t, err)
				_, err = f.store.Pool.Exec(f.ctx, "UPDATE platform_sessions SET expires_at=clock_timestamp()+interval '1 second'")
				deadline = "SELECT pg_sleep_until(expires_at) FROM platform_sessions"
			}
			check(t, err)
			done := make(chan int, 1)
			go func() {
				resp, err := f.browser.Get(target)
				if err != nil {
					done <- 0
					return
				}
				resp.Body.Close()
				done <- resp.StatusCode
			}()
			waitForBlock(t, block, block.Conn().PgConn().PID())
			_, err = block.Exec(f.ctx, deadline)
			check(t, err)
			check(t, block.Rollback(f.ctx))
			if status := <-done; status != 400 && status != 403 {
				t.Fatalf("expected expiration during %s, received HTTP %d", stage, status)
			}
			var unchanged bool
			check(t, f.store.Pool.QueryRow(f.ctx, `SELECT
				NOT EXISTS (SELECT FROM auth_requests WHERE code_hash IS NOT NULL)
				AND (SELECT count(*) FROM audit_events WHERE kind='login.confirmed')=$1`,
				map[string]int{"login": 1, "callback": 2}[stage]).Scan(&unchanged))
			if !unchanged {
				t.Fatal("expired transaction was accepted")
			}
		})
	}
}

// PostgreSQL sequences survive rollback. Abort during audit to check that
// the retry includes both the cascading delete and the audit, exactly once.
func TestRemoveGrantRetriesAbortedTransaction(t *testing.T) {
	f := setup(t)
	tokens := f.exchange(t, f.authorize(t))
	_, err := f.store.Pool.Exec(f.ctx, `
		CREATE SEQUENCE removal_attempt;
		CREATE FUNCTION fail_first_removal() RETURNS trigger LANGUAGE plpgsql AS $fn$
		BEGIN
			IF nextval('removal_attempt') = 1 THEN
				RAISE EXCEPTION 'synthetic deadlock' USING ERRCODE='40P01';
			END IF;
			RETURN NEW;
		END
		$fn$;
		CREATE TRIGGER removal_audit BEFORE INSERT ON audit_events
		FOR EACH ROW WHEN (NEW.kind='access.removed') EXECUTE FUNCTION fail_first_removal();`)
	check(t, err)
	check(t, f.store.RemoveGrant(f.ctx, app, subject))
	var ok bool
	check(t, f.store.Pool.QueryRow(f.ctx, `SELECT (SELECT last_value FROM removal_attempt)=2
		AND (SELECT count(*) FROM audit_events WHERE kind='access.removed')=1
		AND NOT EXISTS (SELECT FROM app_grants)`).Scan(&ok))
	if !ok {
		t.Fatal("expected one retry and one committed removal")
	}
	f.userInfo(t, tokens, http.StatusUnauthorized)
}
