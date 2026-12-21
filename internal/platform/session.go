package platform

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/login"
)

// Check the binding before contacting the login authority, without holding a
// database connection during that call. Confirm repeats it under a row lock.
func (s Store) Pending(ctx context.Context, id, browser string) error {
	var ok bool
	return s.Pool.QueryRow(ctx, `SELECT true FROM auth_requests WHERE id=$1 AND browser_hash=$2
        AND session_id IS NULL AND expires_at>clock_timestamp()`, id, digest(browser)).Scan(&ok)
}

func (s Store) Confirm(ctx context.Context, id, browser, logout string, user login.Identity) error {
	if !validUUID(user.Subject) || user.SessionRef == "" || user.AuthTime.IsZero() ||
		user.AuthTime.After(time.Now()) || !user.ExpiresAt.After(time.Now()) || browser == "" || logout == "" {
		return ErrDenied
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var client, grant, sid string
		err := tx.QueryRow(ctx, `SELECT r.client_id,g.id::text FROM auth_requests r
            JOIN oauth_clients c ON c.id=r.client_id JOIN applications a ON a.id=c.app_id
            JOIN app_grants g ON g.app_id=a.id JOIN subjects u ON u.id=g.subject
            WHERE r.id=$1 AND r.browser_hash=$2 AND r.session_id IS NULL AND r.expires_at>clock_timestamp()
            AND u.id=$3 AND u.security_version=$4 AND u.enabled AND c.enabled AND a.enabled
            FOR UPDATE OF r FOR SHARE OF u,g,c,a`, id, digest(browser), user.Subject, user.SecurityVersion).Scan(&client, &grant)
		if err != nil {
			return err
		}
		sid, err = bindSession(ctx, tx, logout, user)
		if err != nil {
			return err
		}
		// Acquiring the session may have blocked past either deadline.
		tag, err := tx.Exec(ctx, `UPDATE auth_requests r SET session_id=s.id,grant_id=$3
			FROM platform_sessions s
			WHERE r.id=$1 AND r.session_id IS NULL AND r.expires_at>clock_timestamp()
			AND s.id=$2 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()`, id, sid, grant)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrDenied
		}
		return audit(ctx, tx, "login.confirmed", user.Subject, client, sid)
	})
}

// Only the transaction that first records a reference may create a session.
// A concurrent confirmer waits for that transaction, then sees its session at
// READ COMMITTED. Cleanup never makes an expired reference available again.
func bindSession(ctx context.Context, tx pgx.Tx, logout string, user login.Identity) (string, error) {
	source := digest(user.SessionRef)
	tag, err := tx.Exec(ctx, `INSERT INTO login_references(source_hash) VALUES ($1)
		ON CONFLICT DO NOTHING`, source)
	if err != nil {
		return "", err
	}

	var sid string
	if tag.RowsAffected() == 1 {
		err = tx.QueryRow(ctx, `INSERT INTO platform_sessions
			(subject,security_version,source_hash,logout_hash,auth_time,expires_at)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id::text`,
			user.Subject, user.SecurityVersion, source, digest(logout), user.AuthTime, user.ExpiresAt).Scan(&sid)
	} else {
		err = tx.QueryRow(ctx, `UPDATE platform_sessions SET expires_at=least(expires_at,$1)
			WHERE source_hash=$2 AND subject=$3 AND security_version=$4 AND logout_hash=$5
			AND revoked_at IS NULL AND expires_at>clock_timestamp()
			RETURNING id::text`, user.ExpiresAt, source, user.Subject, user.SecurityVersion, digest(logout)).Scan(&sid)
	}
	return sid, err
}

func (s Store) SetEnabled(ctx context.Context, subject string, enabled bool) error {
	if !validUUID(subject) {
		return ErrDenied
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var current bool
		if err := tx.QueryRow(ctx, "SELECT enabled FROM subjects WHERE id=$1 FOR UPDATE", subject).Scan(&current); err != nil {
			return err
		}
		if current == enabled {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE subjects SET enabled=$2,security_version=security_version+1 WHERE id=$1", subject, enabled); err != nil {
			return err
		}
		kind := "subject.enabled"
		if !enabled {
			kind = "subject.disabled"
			if _, err := tx.Exec(ctx, `UPDATE platform_sessions SET revoked_at=now() WHERE subject=$1 AND revoked_at IS NULL`, subject); err != nil {
				return err
			}
		}
		return audit(ctx, tx, kind, subject, "", "")
	})
}

func (s Store) RevokeSession(ctx context.Context, sid string) error {
	if !validUUID(sid) {
		return ErrDenied
	}
	return s.revoke(ctx, sid, nil)
}

func (s Store) Logout(ctx context.Context, cookie string) error {
	if cookie == "" {
		return ErrDenied
	}
	return s.revoke(ctx, nil, digest(cookie))
}

func (s Store) revoke(ctx context.Context, sid, hash any) error {
	_, err := s.Pool.Exec(ctx, `WITH changed AS (
        UPDATE platform_sessions SET revoked_at=now() WHERE (id=$1 OR logout_hash=$2)
            AND revoked_at IS NULL RETURNING id,subject)
        INSERT INTO audit_events(kind,subject,session_id) SELECT 'session.revoked',subject,id FROM changed`, sid, hash)
	return err
}

// Deny closes a pending login before sending an error to its registered RP.
// A concurrent successful confirmation must not be turned into a rejection.
func (s Store) Deny(ctx context.Context, id, browser string) (Authorization, error) {
	var a Authorization
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `DELETE FROM auth_requests
            WHERE id=$1 AND browser_hash=$2 AND session_id IS NULL AND expires_at>clock_timestamp()
            RETURNING client_id,redirect_uri,state`, id, digest(browser)).Scan(&a.ClientID, &a.RedirectURI, &a.State)
		if err != nil {
			return err
		}
		return audit(ctx, tx, "login.denied", "", a.ClientID, "")
	})
	return a, err
}
