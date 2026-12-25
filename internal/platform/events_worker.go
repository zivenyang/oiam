package platform

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/v1"
)

// Run keeps reconciliation independent of a slow or unavailable relying
// party. Leases allow several replicas and automatically recover on restart.
func (e Events) Run(ctx context.Context) {
	e.RunWithDelivery(ctx, true)
}
func (e Events) RunWithDelivery(ctx context.Context, legacy bool) {
	var workers sync.WaitGroup
	workers.Go(func() { e.drain(ctx, true) })
	if legacy {
		workers.Go(func() { e.drain(ctx, false) })
	}
	defer workers.Wait()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		e.report(ctx)
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}

func (e Events) report(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var pending, retries, quarantined, reconcile, oldest int64
	err := e.Store.Pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE attempts>0),
        count(*) FILTER (WHERE quarantined_at IS NOT NULL),count(*) FILTER (WHERE kind='reconcile'),
        COALESCE(EXTRACT(epoch FROM now()-min(created_at))::bigint,0) FROM identity_jobs`).
		Scan(&pending, &retries, &quarantined, &reconcile, &oldest)
	if err != nil && ctx.Err() != context.Canceled {
		slog.Error("identity backlog query failed")
	} else if pending > 0 {
		slog.Warn("identity backlog", "pending", pending, "attempted", retries, "quarantined", quarantined,
			"reconciliation", reconcile, "oldest_seconds", oldest)
	}
}

func (e Events) drain(ctx context.Context, reconcile bool) {
	for ctx.Err() == nil {
		call, cancel := context.WithTimeout(ctx, 8*time.Second)
		worked, err := e.process(call, reconcile)
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Error("identity job database operation failed")
		}
		if worked && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

type identityJob struct {
	v1.Event
	attempt, revision int64
}

// Claim in one autocommit statement. A crash after delivery but before
// acknowledgment resends the same envelope. Every write is fenced by the
// attempt number so a late completion cannot remove a newer lease.
func (e Events) process(ctx context.Context, reconcile bool) (bool, error) {
	var job identityJob
	err := e.Store.Pool.QueryRow(ctx, `WITH due AS (
            SELECT id FROM identity_jobs WHERE (kind='reconcile')=$1 AND quarantined_at IS NULL
            AND available_at<=now() ORDER BY available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED
        )
        UPDATE identity_jobs j SET available_at=clock_timestamp()+interval '15 seconds',attempts=attempts+1
        FROM due WHERE j.id=due.id RETURNING j.id::text,kind,issuer,subject::text,subject_version,
            occurred_at,coalesce(platform_sid::text,''),coalesce(status,''),coalesce(reason,''),attempts,revision`, reconcile).
		Scan(&job.EventID, &job.Type, &job.Iss, &job.Sub, &job.SubjectVersion, &job.OccurredAt, &job.PlatformSID,
			&job.Status, &job.Reason, &job.attempt, &job.revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch {
	case job.Iss != e.Issuer:
		err = &v1.DeliveryError{Permanent: true}
	case reconcile:
		err = e.reconcile(ctx, job)
		if err == nil {
			return true, nil
		}
	default:
		err = e.Peer.Deliver(ctx, job.Event)
		if err == nil {
			_, err = e.Store.Pool.Exec(ctx, "DELETE FROM identity_jobs WHERE id=$1 AND attempts=$2", job.EventID, job.attempt)
			return true, err
		}
	}
	delay := backoff(job.attempt)
	var failure *v1.DeliveryError
	var permanent bool
	if errors.As(err, &failure) {
		permanent = failure.Permanent
		delay = max(delay, failure.RetryAfter)
	}
	if permanent {
		slog.Error("identity job quarantined", "kind", job.Type, "attempt", job.attempt)
	} else {
		slog.Warn("identity job retry scheduled", "kind", job.Type, "attempt", job.attempt, "delay_ms", delay.Milliseconds())
	}
	_, err = e.Store.Pool.Exec(ctx, `UPDATE identity_jobs SET available_at=clock_timestamp()+$3 * interval '1 second',
        quarantined_at=CASE WHEN $4 THEN clock_timestamp() END WHERE id=$1 AND attempts=$2`,
		job.EventID, job.attempt, delay.Seconds(), permanent)
	return true, err
}

func backoff(attempt int64) time.Duration {
	limit := min(time.Second<<min(attempt, 9), 5*time.Minute)
	return limit/2 + rand.N(limit/2)
}

var unresolved = errors.New("subject state not reconciled")

func (e Events) reconcile(ctx context.Context, job identityJob) error {
	reply, err := e.Peer.Subject(ctx, job.Sub)
	if err != nil {
		return err
	}
	if reply.Sub != job.Sub || reply.SubjectVersion < job.SubjectVersion ||
		reply.Active != (reply.Status == "active") ||
		(reply.Status != "active" && reply.Status != "deleted" && reply.Status != "suspended") {
		return unresolved
	}
	return pgx.BeginFunc(ctx, e.Store.Pool, func(tx pgx.Tx) error {
		state, err := lockSubject(ctx, tx, job.Sub)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM identity_jobs WHERE id=$1 AND attempts=$2 AND revision=$3",
			job.EventID, job.attempt, job.revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			// New evidence arrived during this lookup. Release only our own
			// lease, leaving any newer worker or quarantine undisturbed.
			_, err := tx.Exec(ctx, `UPDATE identity_jobs SET available_at=clock_timestamp()
				WHERE id=$1 AND attempts=$2 AND revision<>$3 AND quarantined_at IS NULL`,
				job.EventID, job.attempt, job.revision)
			return err
		}
		// Before the first authoritative snapshot the stored counter may
		// still be local to M1. The job's minimum version always applies.
		if state.known && (reply.SubjectVersion < state.version || (state.status == "deleted" && reply.Status != "deleted")) {
			return unresolved
		}
		_, err = state.apply(ctx, tx, snapshot(reply.Sub, reply.SubjectVersion, reply.Status), true)
		return err
	})
}
