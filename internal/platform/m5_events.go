package platform

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/m5"
	"github.com/zivenyang/oiam/internal/v1"
)

func (m Multi) Reconcile(ctx context.Context, in m5.Reconcile) (m5.Head, error) {
	out := m5.Head{Reconcile: in}
	if in.Iss != m.SSO.Issuer {
		return out, v1.ErrForbidden
	}
	err := pgx.BeginFunc(ctx, m.SSO.Store.Pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT s.head FROM m5_streams s JOIN m5_instances i USING(instance_id)
 WHERE i.instance_id=$1 AND i.resource=$2 FOR UPDATE OF s`, in.Instance, in.Resource).Scan(&out.Head)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrForbidden
		}
		if err != nil {
			return err
		}
		if *in.After > out.Head {
			return v1.ErrConflict
		}
		tag, err := tx.Exec(ctx, `UPDATE m5_events SET delivered=false,due=clock_timestamp(),attempts=attempts+1
 WHERE instance_id=$1 AND seq>$2 AND seq<=$3`, in.Instance, *in.After, out.Head)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != out.Head-*in.After {
			return v1.ErrConflict
		}
		return nil
	})
	return out, err
}

// One worker per pending instance. Only the oldest unacknowledged event
// in each stream can be leased. Do not retain DB connections during I/O.
func (m Multi) Run(ctx context.Context) {
	var workers sync.WaitGroup
	defer workers.Wait()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var running sync.Map
	for ctx.Err() == nil {
		rows, err := m.SSO.Store.Pool.Query(ctx, `SELECT instance_id FROM m5_events WHERE NOT delivered GROUP BY instance_id HAVING min(due)<=now()`)
		if err == nil {
			var ids []string
			ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
			for _, id := range ids {
				if _, busy := running.LoadOrStore(id, true); busy {
					continue
				}
				workers.Go(func() {
					defer running.Delete(id)
					for ctx.Err() == nil {
						worked, err := m.deliver(ctx, id)
						if err != nil && ctx.Err() == nil {
							slog.Error("M5 delivery transaction failed")
						}
						if !worked || err != nil {
							return
						}
					}
				})
			}
		}
		if err != nil && ctx.Err() == nil {
			slog.Error("M5 outbox unavailable")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (m Multi) deliver(ctx context.Context, id string) (bool, error) {
	pool := m.SSO.Store.Pool
	var e m5.Event
	var attempt int64
	var origin string
	e.Version = m5.Version
	e.Iss = m.SSO.Issuer
	e.Instance = id
	e.Mode = "central"
	e.Type = "grant.revoked"
	err := pool.QueryRow(ctx, `UPDATE m5_events e SET due=clock_timestamp()+interval '10 seconds',attempts=attempts+1
 FROM m5_instances i WHERE e.instance_id=$1 AND i.instance_id=e.instance_id AND NOT e.delivered AND due<=clock_timestamp()
 AND e.seq=(SELECT min(seq) FROM m5_events WHERE instance_id=$1 AND NOT delivered)
 RETURNING i.internal_origin,i.resource,e.seq,e.event_id::text,e.jti,e.attempts`, id).Scan(&origin, &e.Resource, &e.Seq, &e.ID, &e.JTI, &attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	call, cancel := context.WithTimeout(ctx, 2*time.Second)
	ok := m.Peer.SendM5(call, origin, e) == nil
	cancel()
	_, err = pool.Exec(ctx, `UPDATE m5_events SET delivered=$3,due=clock_timestamp()+$4*interval '1 second'
 WHERE event_id=$1 AND attempts=$2`, e.ID, attempt, ok, backoff(attempt).Seconds())
	return ok, err
}
