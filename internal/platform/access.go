package platform

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
)

// An authoritative inactive response is definitive. A transient error must
// never reach this path. Serialize with first use even for an unknown login.
func (s SSO) invalidate(ctx context.Context, ref string) error {
	return pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		return revokeLogin(ctx, tx, v1.Event{LoginSID: ref, Reason: "revoked"})
	})
}

// Access never caches a positive decision. Both the grant and the immutable
// session binding are checked again after releasing the connection for I/O.
func (s SSO) Access(ctx context.Context, in v1.AccessRequest) (v1.AccessResponse, error) {
	return s.access(ctx, in, nil)
}

func (s SSO) access(ctx context.Context, in v1.AccessRequest, delegation *v2.AccessRequest) (v1.AccessResponse, error) {
	no := v1.AccessResponse{CheckedAt: time.Now().Unix()}
	if in.ApplicationID != "yaji" {
		return no, v1.ErrForbidden
	}
	if in.Iss != s.Issuer || !validUUID(in.Sub) {
		return no, nil
	}
	bySession := in.Mode == "session"
	if bySession && !validUUID(in.PlatformSID) {
		return no, nil
	}
	if !bySession && (in.Mode != "subject" || in.PlatformSID != "") {
		return no, v1.ErrInvalid
	}
	var grant, ref string
	var policy int64
	// Once a newer directory version is known, an old authorization is
	// definitively invalid even if the directory is currently unavailable.
	err := s.Store.Pool.QueryRow(ctx, `SELECT g.id::text,g.policy_version FROM app_grants g
		JOIN subjects u ON u.id=g.subject JOIN applications a ON a.id=g.app_id
		WHERE g.subject=$1 AND a.id='yaji' AND a.enabled AND u.enabled AND NOT u.blocked
		AND ($2=0::bigint OR g.policy_version=$2)
		AND ($3=0::bigint OR NOT u.version_known OR u.security_version<=$3)`,
		in.Sub, in.PolicyVersion, in.SubjectVersion).Scan(&grant, &policy)
	if errors.Is(err, pgx.ErrNoRows) {
		return no, nil
	}
	if err != nil {
		return no, err
	}
	var version int64
	var status string
	var session v1.Session
	if bySession {
		var authTime time.Time
		err = s.Store.Pool.QueryRow(ctx, `SELECT login_sid,auth_time FROM platform_sessions
 WHERE id=$1 AND subject=$2 AND admission_id=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp()
 AND login_sid IS NOT NULL AND ($4=0::bigint OR security_version=$4)`, in.PlatformSID, in.Sub, grant, in.SubjectVersion).Scan(&ref, &authTime)
		if errors.Is(err, pgx.ErrNoRows) {
			return no, nil
		}
		if err != nil {
			return no, err
		}
		session, err = s.Session(ctx, ref)
		if err != nil {
			return no, err
		}
		no.CheckedAt = min(no.CheckedAt, session.CheckedAt)
		if !session.Active || session.LoginSID != ref || session.Sub != in.Sub || authTime.Unix() != session.AuthTime {
			return no, s.invalidate(ctx, ref)
		}
		version, status = session.SubjectVersion, "active"
	} else {
		subject, err := s.Peer.Subject(ctx, in.Sub)
		if err != nil {
			return no, err
		}
		no.CheckedAt = min(no.CheckedAt, subject.CheckedAt)
		if subject.Sub != in.Sub {
			return no, nil
		}
		version, status = subject.SubjectVersion, subject.Status
	}
	var out v1.AccessResponse
	err = pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		ok, err := observeSubject(ctx, tx, in.Sub, version, status)
		if err != nil || !ok || (in.SubjectVersion != 0 && version != in.SubjectVersion) {
			return err
		}
		var admitted bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM app_grants g JOIN applications a ON a.id=g.app_id
 WHERE g.id=$1 AND g.subject=$2 AND a.id='yaji' AND a.enabled AND g.policy_version=$3 FOR SHARE OF a,g)`, grant, in.Sub, policy).Scan(&admitted)
		if err != nil {
			return err
		}
		var expiry time.Time
		if bySession {
			// A grant can disappear or be replaced during remote I/O. Still
			// shorten this exact login, but deny the obsolete authorization.
			var live bool
			err = tx.QueryRow(ctx, `UPDATE platform_sessions SET expires_at=least(expires_at,$1)
				WHERE id=$2 AND subject=$3 AND security_version=$4 AND login_sid=$5
				AND revoked_at IS NULL
				RETURNING expires_at, expires_at>clock_timestamp() AND admission_id IS NOT DISTINCT FROM $6`,
				time.Unix(session.ExpiresAt, 0), in.PlatformSID, in.Sub, version, ref, grant).Scan(&expiry, &live)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && !live) {
				return nil
			}
			if err != nil {
				return err
			}
		}
		if !admitted {
			return nil
		}
		if delegation != nil {
			valid, err := liveDelegation(ctx, tx, *delegation)
			if err != nil || !valid {
				return err
			}
		}
		out = v1.AccessResponse{Active: true, Iss: s.Issuer, Sub: in.Sub, ApplicationID: in.ApplicationID, Mode: in.Mode,
			PlatformSID: in.PlatformSID, SubjectVersion: version, PolicyVersion: policy, CheckedAt: no.CheckedAt}
		if bySession {
			out.ExpiresAt = expiry.Unix()
		}
		return nil
	})
	if err != nil || !out.Active || (bySession && out.ExpiresAt <= time.Now().Unix()) {
		return no, err
	}
	return out, nil
}
