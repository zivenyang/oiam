package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/login"
	"github.com/zivenyang/oiam/internal/v1"
)

// SSO connects the browser and back channel to the same durable transactions.
type SSO struct {
	Events
	Session    func(context.Context, string) (v1.Session, error)
	LogoutKey  []byte
	Delegation *Delegations
}

// Reserve before calling the directory. The key stays spent even on a timeout
// or crash. Neither the credentials nor a recoverable response are cached.
func (s SSO) reserve(ctx context.Context, id, ref, key string) error {
	kh, rh := digest(key), digest(id+"\x00"+ref)
	tag, err := s.Store.Pool.Exec(ctx, `INSERT INTO confirmation_keys(key_hash,request_hash)
 VALUES ($1,$2) ON CONFLICT DO NOTHING`, kh, rh)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var old []byte
		if err := s.Store.Pool.QueryRow(ctx, "SELECT request_hash FROM confirmation_keys WHERE key_hash=$1", kh).Scan(&old); err != nil {
			return err
		}
		if !bytes.Equal(old, rh) {
			return v1.ErrConflict
		}
		return v1.ErrUsed
	}
	var used bool
	err = s.Store.Pool.QueryRow(ctx, `SELECT session_id IS NOT NULL FROM auth_requests
 WHERE id=$1 AND client_id='yaji-web' AND expires_at>clock_timestamp()`, id).Scan(&used)
	if errors.Is(err, pgx.ErrNoRows) {
		return v1.ErrExpired
	}
	if used {
		return v1.ErrUsed
	}
	return err
}

func (s SSO) Confirm(ctx context.Context, id, ref, key string) (v1.Completion, error) {
	if err := s.reserve(ctx, id, ref, key); err != nil {
		return v1.Completion{}, err
	}
	user, err := s.liveLogin(ctx, ref)
	if err != nil {
		return v1.Completion{}, err
	}
	var out v1.Completion
	err = pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		var grant string
		var policy int64
		err := tx.QueryRow(ctx, `SELECT g.id::text,g.policy_version FROM app_grants g
			JOIN subjects u ON u.id=g.subject
			JOIN applications a ON a.id=g.app_id JOIN oauth_clients c ON c.app_id=a.id
			WHERE g.subject=$1 AND a.id='yaji' AND a.enabled AND c.id='yaji-web' AND c.enabled
			AND u.enabled AND NOT u.blocked AND u.status='active' AND u.security_version=$2
			FOR SHARE OF g,u,a,c`, user.Subject, user.SecurityVersion).Scan(&grant, &policy)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrDenied
		}
		if err != nil {
			return err
		}
		// Bind the session and request together. Concurrent confirmers for the
		// same request must not leave an orphan session when they lose the race.
		var used bool
		err = tx.QueryRow(ctx, `SELECT session_id IS NOT NULL FROM auth_requests
 WHERE id=$1 AND client_id='yaji-web' AND expires_at>clock_timestamp() FOR UPDATE`, id).Scan(&used)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrExpired
		}
		if err != nil {
			return err
		}
		if used {
			return v1.ErrUsed
		}
		sid, _, err := s.bindLogin(ctx, tx, user, grant)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrLogin
		}
		if err != nil {
			return err
		}
		out.CompletionCode = rand.Text() + rand.Text()
		err = tx.QueryRow(ctx, `UPDATE auth_requests r SET session_id=s.id,grant_id=$3,completion_hash=$4,policy_version=$5,
    completion_expiry=date_trunc('second',least(s.expires_at,r.expires_at,clock_timestamp()+interval '60 seconds'))
    FROM platform_sessions s WHERE r.id=$1 AND s.id=$2 AND s.revoked_at IS NULL
    AND date_trunc('second',least(s.expires_at,r.expires_at))>clock_timestamp()
    RETURNING extract(epoch FROM completion_expiry)::bigint`, id, sid, grant, digest(out.CompletionCode), policy).Scan(&out.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrExpired
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE confirmation_keys SET issued=true WHERE key_hash=$1`, digest(key)); err != nil {
			return err
		}
		return audit(ctx, tx, "login.confirmed", user.Subject, "yaji-web", sid)
	})
	if err != nil {
		return v1.Completion{}, err
	}
	return out, nil
}

// liveLogin observes the source outside issuance locks. Both entry points
// commit newer versions and shorter deadlines even when issuance then fails.
func (s SSO) liveLogin(ctx context.Context, ref string) (login.Identity, error) {
	return s.liveLoginFor(ctx, ref, "yaji")
}

func (s SSO) liveLoginFor(ctx context.Context, ref, app string) (login.Identity, error) {
	session, err := s.Session(ctx, ref)
	if err != nil {
		return login.Identity{}, err
	}
	if !session.Active {
		if err := s.invalidate(ctx, ref); err != nil {
			return login.Identity{}, err
		}
		return login.Identity{}, v1.ErrLogin
	}
	if session.LoginSID != ref || !validUUID(session.Sub) || !session.ValidTimes(time.Now().Unix()) {
		return login.Identity{}, v1.ErrLogin
	}
	user := login.Identity{
		Subject: session.Sub, SessionRef: ref, SecurityVersion: session.SubjectVersion,
		AuthTime: time.Unix(session.AuthTime, 0), ExpiresAt: time.Unix(session.ExpiresAt, 0),
	}
	// Persist a changed version or shorter login deadline even if the
	// subsequent transaction cannot issue a completion code.
	var observed bool
	err = pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		// An authoritative change of identity or authentication time on
		// an existing reference permanently invalidates the old login.
		var mismatch bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM platform_sessions
          WHERE source_hash=$1 AND (subject<>$2 OR auth_time<>$3))`, digest(ref), user.Subject, user.AuthTime).Scan(&mismatch); err != nil {
			return err
		}
		if mismatch {
			return revokeLogin(ctx, tx, v1.Event{LoginSID: ref, Reason: "revoked"})
		}
		var admitted bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM app_grants
			WHERE subject=$1 AND app_id=$2)`, user.Subject, app).Scan(&admitted); err != nil {
			return err
		}
		var err error
		if admitted {
			observed, err = observeSubject(ctx, tx, user.Subject, user.SecurityVersion, "active")
			if err != nil {
				return err
			}
		}
		// An admission gap must not erase a shorter deadline on an existing
		// login. Do not create a subject or a session for an unadmitted caller.
		_, err = tx.Exec(ctx, `UPDATE platform_sessions SET expires_at=$1
			WHERE source_hash=$2 AND subject=$3 AND security_version=$4 AND auth_time=$5
			AND login_sid=$6 AND expires_at>$1 AND revoked_at IS NULL`,
			user.ExpiresAt, digest(ref), user.Subject, user.SecurityVersion, user.AuthTime, ref)
		return err
	})
	if err != nil {
		return login.Identity{}, err
	}
	if !observed {
		return login.Identity{}, v1.ErrDenied
	}
	return user, nil
}

// Derive the same logout binding for either order of first use. Only the
// browser flow ever sets a cookie. A revoked reference remains spent.
func (s SSO) bindLogin(ctx context.Context, tx pgx.Tx, user login.Identity, grant string) (string, time.Time, error) {
	return bindSession(ctx, tx, login.LogoutCookie(s.LogoutKey, user.SessionRef), user, grant)
}

// Redeem checks the browser and secret before any network call. Repeating the
// predicates under locks closes the window between the call and consumption.
func (s SSO) Redeem(ctx context.Context, id, browser, code string) (login.Identity, error) {
	var sub, sid string
	err := s.Store.Pool.QueryRow(ctx, `SELECT s.subject::text,s.id::text FROM auth_requests r
 JOIN platform_sessions s ON s.id=r.session_id WHERE r.id=$1 AND r.browser_hash=$2
 AND r.completion_hash=$3 AND r.completion_expiry>clock_timestamp() AND r.expires_at>clock_timestamp()`,
		id, digest(browser), digest(code)).Scan(&sub, &sid)
	if err != nil {
		return login.Identity{}, err
	}
	if err := s.CheckSession(ctx, sub, sid); err != nil {
		return login.Identity{}, err
	}
	var user login.Identity
	err = pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		a, err := lockAuthorization(ctx, tx, "r.id=$1 AND r.browser_hash=$2 AND r.code_hash IS NULL", id, digest(browser))
		if err != nil {
			return err
		}
		user.Subject, user.SecurityVersion, user.AuthTime, user.ExpiresAt = a.Subject, a.SubjectVersion, a.AuthTime, a.SessionExpiry
		return tx.QueryRow(ctx, `UPDATE auth_requests r SET completion_hash=NULL,completion_expiry=NULL
 FROM platform_sessions s WHERE r.id=$1 AND r.session_id=s.id AND s.id=$2
 AND r.completion_hash=$3 AND r.completion_expiry>clock_timestamp() AND r.expires_at>clock_timestamp()
 AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL RETURNING s.login_sid`, id, sid, digest(code)).Scan(&user.SessionRef)
	})
	return user, err
}

// CheckRequest performs a live check before taking the callback or exchange
// transaction's locks. Those transactions independently validate local state.
func (s SSO) CheckRequest(ctx context.Context, id, browser, code string) error {
	var sub, sid string
	selector := "r.id=$1 AND r.browser_hash=$2 AND r.code_hash IS NULL"
	args := []any{id, digest(browser)}
	if code != "" {
		selector = "r.code_hash=$1"
		args = []any{digest(code)}
	}
	err := s.Store.Pool.QueryRow(ctx, `SELECT s.subject::text,s.id::text FROM auth_requests r
 JOIN platform_sessions s ON s.id=r.session_id WHERE r.client_id='yaji-web'
 AND r.completion_hash IS NULL AND r.expires_at>clock_timestamp() AND `+selector, args...).Scan(&sub, &sid)
	if err != nil {
		return err
	}
	return s.CheckSession(ctx, sub, sid)
}

func (s SSO) CheckSession(ctx context.Context, sub, sid string) error {
	out, err := s.Access(ctx, v1.AccessRequest{Iss: s.Issuer, ApplicationID: "yaji", Sub: sub, PlatformSID: sid, Mode: "session"})
	if err != nil {
		return err
	}
	if !out.Active {
		return ErrDenied
	}
	return nil
}
