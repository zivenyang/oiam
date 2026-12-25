package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/v1"
)

type Events struct {
	Store  Store
	Issuer string
	Peer   interface {
		Subject(context.Context, string) (v1.Subject, error)
		Deliver(context.Context, v1.Event) error
	}
}

// Receive is only reachable by ai-cloud-auth on the mTLS listener. Deduplicate
// the decoded v1 envelope, independent of JSON ordering and optional extensions.
func (e Events) Receive(ctx context.Context, in v1.Event) (v1.Receipt, error) {
	if !in.Valid(true) {
		return v1.Receipt{}, v1.ErrInvalid
	}
	if in.Iss != e.Issuer {
		return v1.Receipt{}, v1.ErrForbidden
	}
	reply := v1.Receipt{EventID: in.EventID, Result: "applied"}
	err := pgx.BeginFunc(ctx, e.Store.Pool, func(tx pgx.Tx) error {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		id, payload := digest(in.EventID), digest(string(raw))
		tag, err := tx.Exec(ctx, `INSERT INTO identity_inbox(source,event_hash,payload_hash)
            VALUES ('ai-cloud-auth',$1,$2) ON CONFLICT DO NOTHING`, id, payload)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var old []byte
			if err := tx.QueryRow(ctx, `SELECT payload_hash FROM identity_inbox
                WHERE source='ai-cloud-auth' AND event_hash=$1`, id).Scan(&old); err != nil {
				return err
			}
			if !bytes.Equal(old, payload) {
				slog.Error("identity event id conflict")
				return v1.ErrConflict
			}
			reply.Result = "duplicate"
			return nil
		}
		if in.Type == "login.revoked" {
			// A logout can overtake subject.changed. It proves a minimum
			// version, but contains no status. Lock parents before sessions.
			state, err := lockSubject(ctx, tx, in.Sub)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			// A newly admitted or upgraded subject may still be waiting for
			// its first snapshot. An older in-flight read must not grant access.
			if err == nil && (!state.known || in.SubjectVersion > state.version) {
				if !state.blocked {
					if _, err := tx.Exec(ctx, "UPDATE subjects SET blocked=true WHERE id=$1", in.Sub); err != nil {
						return err
					}
					if err := audit(ctx, tx, "subject.blocked", in.Sub, "", ""); err != nil {
						return err
					}
				}
				if err := scheduleReconciliation(ctx, tx, in); err != nil {
					return err
				}
			}
			return revokeLogin(ctx, tx, in)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO subjects(id) VALUES ($1) ON CONFLICT DO NOTHING", in.Sub); err != nil {
			return err
		}
		state, err := lockSubject(ctx, tx, in.Sub)
		if err != nil {
			return err
		}
		if state.known && in.SubjectVersion < state.version {
			reply.Result = "stale"
			return nil
		}
		_, err = state.apply(ctx, tx, in, false)
		return err
	})
	if err != nil {
		return v1.Receipt{}, err
	}
	return reply, nil
}

// INSERT serializes a revocation with the very first bindSession, including
// when the reference arrived before any mapping. Never skip old login events
// just because a newer version for this subject has already arrived.
func revokeLogin(ctx context.Context, tx pgx.Tx, in v1.Event) error {
	hash := digest(in.LoginSID)
	if _, err := tx.Exec(ctx, "INSERT INTO login_references(source_hash) VALUES ($1) ON CONFLICT DO NOTHING", hash); err != nil {
		return err
	}
	var sid, sub string
	var version int64
	err := tx.QueryRow(ctx, `UPDATE platform_sessions SET revoked_at=clock_timestamp()
        WHERE source_hash=$1 AND revoked_at IS NULL
        RETURNING id::text,subject::text,security_version`, hash).Scan(&sid, &sub, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// The login reference is globally unique. Forward only the mapped subject.
	if in.Sub != "" && sub != in.Sub {
		slog.Error("login revocation subject mismatch")
	}
	if err := audit(ctx, tx, "session.revoked", sub, "", sid); err != nil {
		return err
	}
	return enqueueRevoked(ctx, tx, sub, sid, version, in.Reason)
}

func enqueueRevoked(ctx context.Context, tx pgx.Tx, sub, sid string, version int64, reason string) error {
	return queueIdentity(ctx, tx, v1.Event{Type: "session.revoked", Sub: sub, PlatformSID: sid, SubjectVersion: version, Reason: reason, OccurredAt: time.Now().Unix()})
}

func queueIdentity(ctx context.Context, tx pgx.Tx, event v1.Event) error {
	_, err := tx.Exec(ctx, `INSERT INTO identity_jobs(kind,issuer,subject,subject_version,occurred_at,platform_sid,status,reason)
        SELECT $1,issuer,$2,$3,$4,NULLIF($5,'')::uuid,NULLIF($6,''),NULLIF($7,'') FROM issuer_config
        WHERE singleton AND CASE WHEN $1='session.revoked' THEN
          EXISTS(SELECT FROM platform_sessions WHERE id=NULLIF($5,'')::uuid AND legacy_bound)
        ELSE EXISTS(SELECT FROM m5_legacy_subjects WHERE subject=$2)
          OR NOT EXISTS(SELECT FROM m5_instances)
          OR EXISTS(SELECT FROM app_grants WHERE app_id='yaji' AND subject=$2)
          OR EXISTS(SELECT FROM audit_events WHERE subject=$2 AND client_id='yaji-web')
          OR EXISTS(SELECT FROM delegation_policies WHERE subject=$2) END`,
		event.Type, event.Sub, event.SubjectVersion, event.OccurredAt, event.PlatformSID, event.Status, event.Reason)
	return err
}

// The subject lock serializes new evidence with reconciliation. A complete
// snapshot can contradict a previous one even at the same version. A logout
// can only raise the minimum version required from the authority.
func scheduleReconciliation(ctx context.Context, tx pgx.Tx, in v1.Event) error {
	tag, err := tx.Exec(ctx, `INSERT INTO identity_jobs(kind,issuer,subject,subject_version,occurred_at)
		VALUES ('reconcile',(SELECT issuer FROM issuer_config WHERE singleton),$1,$2,$3)
		ON CONFLICT (subject) WHERE kind='reconcile' DO UPDATE
		SET subject_version=greatest(identity_jobs.subject_version,EXCLUDED.subject_version),
			revision=identity_jobs.revision+1
		WHERE $4 OR identity_jobs.subject_version<EXCLUDED.subject_version`,
		in.Sub, in.SubjectVersion, time.Now().Unix(), in.Type == "subject.changed")
	if err == nil && tag.RowsAffected() != 0 {
		slog.Warn("subject reconciliation scheduled")
	}
	return err
}

type subjectState struct {
	version                         int64
	status                          string
	known, blocked, enabled, queued bool
}

func lockSubject(ctx context.Context, tx pgx.Tx, sub string) (subjectState, error) {
	var state subjectState
	// Conflicts may need a policy change. Take parent locks in the same
	// order as authorization, before any session or job locks.
	if _, err := tx.Exec(ctx, "SELECT id FROM app_grants WHERE subject=$1 ORDER BY id FOR UPDATE", sub); err != nil {
		return state, err
	}
	err := tx.QueryRow(ctx, `SELECT security_version,status,version_known,blocked,enabled,snapshot_queued
        FROM subjects WHERE id=$1 FOR UPDATE`, sub).Scan(&state.version, &state.status, &state.known, &state.blocked, &state.enabled, &state.queued)
	return state, err
}

// A negative observation may have changed durable state. Callers commit
// before returning a denial. Only explicitly admitted users are observed.
func observeSubject(ctx context.Context, tx pgx.Tx, sub string, version int64, status string) (bool, error) {
	state, err := lockSubject(ctx, tx, sub)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return state.apply(ctx, tx, snapshot(sub, version, status), false)
}

func snapshot(sub string, version int64, status string) v1.Event {
	return v1.Event{Type: "subject.changed", Sub: sub, SubjectVersion: version, Status: status, OccurredAt: time.Now().Unix()}
}

// All callers hold the subject lock. Neither a delayed snapshot nor a
// successful ordinary query can clear a previous gap or contradiction.
func (s subjectState) apply(ctx context.Context, tx pgx.Tx, in v1.Event, reconciled bool) (bool, error) {
	version, status := in.SubjectVersion, in.Status
	if version < 1 || (status != "active" && status != "suspended" && status != "deleted") || (s.known && version < s.version) {
		return false, nil
	}
	same := s.known && version == s.version && status == s.status
	if same && !reconciled {
		// The first live read only establishes a baseline. Relay the first
		// real event for it, even when the snapshot is already known.
		if in.EventID != "" && !s.queued {
			if err := queueIdentity(ctx, tx, in); err != nil {
				return false, err
			}
			if _, err := tx.Exec(ctx, "UPDATE subjects SET snapshot_queued=true WHERE id=$1", in.Sub); err != nil {
				return false, err
			}
		}
		return s.enabled && !s.blocked && status == "active", nil
	}
	conflict := s.known && version == s.version && status != s.status
	gap := s.known && version-s.version > 1
	resurrection := s.known && s.status == "deleted" && status != "deleted"
	blocked := !reconciled && (s.blocked || conflict || gap || resurrection)
	if resurrection {
		status = "deleted"
	}
	if conflict && !s.blocked {
		// The upstream version cannot distinguish the two states. Invalidate
		// independent grants too, even if reconciliation returns active.
		if _, err := tx.Exec(ctx, "UPDATE app_grants SET policy_version=nextval('policy_versions') WHERE subject=$1", in.Sub); err != nil {
			return false, err
		}
	}
	relay := !same && !resurrection && (s.known || in.EventID != "")
	// A rejected resurrection leaves the stored status at deleted.
	queued := relay || (s.queued && version == s.version && status == s.status)
	if _, err := tx.Exec(ctx, `UPDATE subjects SET security_version=$2,status=$3,blocked=$4,
        version_known=true,snapshot_queued=$5 WHERE id=$1`, in.Sub, version, status, blocked, queued); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE platform_sessions SET revoked_at=clock_timestamp()
        WHERE subject=$1 AND revoked_at IS NULL AND (security_version<>$2 OR $3)`, in.Sub, version, blocked || status != "active"); err != nil {
		return false, err
	}
	if blocked {
		if err := scheduleReconciliation(ctx, tx, in); err != nil {
			return false, err
		}
	}
	if relay {
		if in.Reason == "" {
			in.Reason = status
			if status == "active" {
				in.Reason = "password_changed"
				if s.status == "suspended" {
					in.Reason = "reactivated"
				}
			}
		}
		if err := queueIdentity(ctx, tx, in); err != nil {
			return false, err
		}
	}
	kind := "subject.changed"
	if blocked {
		kind = "subject.blocked"
	} else if reconciled {
		kind = "subject.reconciled"
	}
	if err := audit(ctx, tx, kind, in.Sub, "", ""); err != nil {
		return false, err
	}
	return s.enabled && !blocked && status == "active", nil
}
