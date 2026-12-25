package platform

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/jackc/pgx/v5"
)

type Authorization struct {
	ID, ClientID, RedirectURI     string
	State, Nonce, Challenge       string
	Subject, SessionID, GrantID   string
	AuthTime, SessionExpiry       time.Time
	SubjectVersion, PolicyVersion int64
}

func (s Store) Begin(ctx context.Context, a Authorization, browser string) error {
	if browser == "" {
		return ErrDenied
	}
	_, err := s.Pool.Exec(ctx, `INSERT INTO auth_requests
        (id,client_id,redirect_uri,state,nonce,challenge,browser_hash)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		a.ID, a.ClientID, a.RedirectURI, a.State, a.Nonce, a.Challenge, digest(browser))
	return err
}

func Callback(ctx context.Context, tx pgx.Tx, id, browser string) (Authorization, error) {
	return lockAuthorization(ctx, tx, "r.id=$1 AND r.browser_hash=$2 AND r.code_hash IS NULL AND r.completion_hash IS NULL", id, digest(browser))
}

func Exchange(ctx context.Context, tx pgx.Tx, code string) (Authorization, error) {
	return lockAuthorization(ctx, tx, "r.code_hash=$1", digest(code))
}

// Lock parent rows before the request. Removing a grant or cleaning up a
// session locks that parent and then cascades to its requests. Reversing the
// order here can deadlock the revocation. The selector is a SQL constant.
func lockAuthorization(ctx context.Context, tx pgx.Tx, selector string, args ...any) (Authorization, error) {
	var a Authorization
	var codeHash []byte
	err := tx.QueryRow(ctx, `SELECT r.id,r.client_id,r.code_hash,s.subject::text,s.id::text,g.id::text,s.auth_time,s.expires_at,u.security_version,g.policy_version
		FROM app_grants g
		JOIN subjects u ON u.id=g.subject
		JOIN platform_sessions s ON s.subject=u.id AND u.security_version=s.security_version
		JOIN applications a ON a.id=g.app_id
		JOIN oauth_clients c ON c.app_id=a.id
		JOIN auth_requests r ON r.grant_id=g.id AND r.policy_version=g.policy_version AND r.session_id=s.id AND r.client_id=c.id
		WHERE u.enabled AND NOT u.blocked AND u.status='active' AND c.enabled AND a.enabled AND s.revoked_at IS NULL
		AND s.expires_at>clock_timestamp() AND r.expires_at>clock_timestamp() AND `+selector+`
		FOR SHARE OF g,u,s,a,c`, args...).Scan(&a.ID, &a.ClientID, &codeHash, &a.Subject, &a.SessionID, &a.GrantID, &a.AuthTime, &a.SessionExpiry, &a.SubjectVersion, &a.PolicyVersion)
	if err != nil {
		return Authorization{}, err
	}

	// Re-read after waiting. A competing callback may have issued a code, or
	// an exchange may have consumed the row. Only the former changes code_hash.
	err = tx.QueryRow(ctx, `SELECT redirect_uri,state,nonce,challenge FROM auth_requests
		WHERE id=$1 AND client_id=$2 AND session_id=$3 AND grant_id=$4
		AND code_hash IS NOT DISTINCT FROM $5 AND expires_at>clock_timestamp()
		FOR UPDATE`, a.ID, a.ClientID, a.SessionID, a.GrantID, codeHash).Scan(&a.RedirectURI, &a.State, &a.Nonce, &a.Challenge)
	return a, err
}

func SaveCode(ctx context.Context, tx pgx.Tx, id, code string) error {
	tag, err := tx.Exec(ctx, `UPDATE auth_requests r SET code_hash=$2,
		expires_at=least(r.expires_at,s.expires_at,clock_timestamp()+interval '60 seconds')
		FROM platform_sessions s
		WHERE r.id=$1 AND r.code_hash IS NULL AND r.completion_hash IS NULL AND r.expires_at>clock_timestamp()
		AND s.id=r.session_id AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()`, id, digest(code))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrDenied
	}
	return nil
}

// Finish is called after signing. Failing this final conditional delete also
// rolls back the token and audit event. The response must wait for commit.
func Finish(ctx context.Context, tx pgx.Tx, id string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM auth_requests r USING platform_sessions s
        WHERE r.id=$1 AND r.code_hash IS NOT NULL AND r.expires_at>clock_timestamp()
        AND s.id=r.session_id AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrDenied
	}
	return nil
}

const TokenLifetime = 5 * time.Minute

func Issue(ctx context.Context, tx pgx.Tx, a Authorization) (string, time.Time, error) {
	tokenID := rand.Text()
	expires := time.Now().Add(TokenLifetime)
	if a.SessionExpiry.Before(expires) {
		expires = a.SessionExpiry
	}
	if time.Until(expires) < time.Second {
		return "", time.Time{}, ErrDenied
	}
	_, err := tx.Exec(ctx, `INSERT INTO access_tokens (token_hash,client_id,session_id,grant_id,expires_at,policy_version)
        VALUES ($1,$2,$3,$4,$5,$6)`, digest(tokenID), a.ClientID, a.SessionID, a.GrantID, expires, a.PolicyVersion)
	if err != nil {
		return "", time.Time{}, err
	}
	return tokenID, expires, audit(ctx, tx, "token.issued", a.Subject, a.ClientID, a.SessionID)
}

func (s Store) UserInfo(ctx context.Context, id, subject string) (string, error) {
	var sid string
	err := s.Pool.QueryRow(ctx, `SELECT s.id::text FROM access_tokens t
        JOIN platform_sessions s ON s.id=t.session_id
        JOIN subjects u ON u.id=s.subject AND u.security_version=s.security_version
        JOIN oauth_clients c ON c.id=t.client_id
        JOIN applications a ON a.id=c.app_id
        JOIN app_grants g ON g.id=t.grant_id AND g.policy_version=t.policy_version AND g.subject=u.id AND g.app_id=a.id
        WHERE t.token_hash=$1 AND u.id=$2 AND t.revoked_at IS NULL AND s.revoked_at IS NULL
        AND t.expires_at>clock_timestamp() AND s.expires_at>clock_timestamp()
        AND u.enabled AND NOT u.blocked AND u.status='active' AND a.enabled AND c.enabled`, digest(id), subject).Scan(&sid)
	return sid, err
}

func (s Store) RevokeToken(ctx context.Context, id, subject, client string) error {
	if id == "" || !validUUID(subject) {
		return nil
	} // RFC 7009, unknown token
	_, err := s.Pool.Exec(ctx, `WITH changed AS (
        UPDATE access_tokens t SET revoked_at=now() FROM platform_sessions s
        WHERE t.token_hash=$1 AND t.client_id=$2 AND t.session_id=s.id AND s.subject=$3
        AND t.revoked_at IS NULL RETURNING t.session_id, t.client_id,s.subject)
        INSERT INTO audit_events(kind,session_id,client_id,subject)
        SELECT 'token.revoked',session_id,client_id,subject FROM changed`, digest(id), client, subject)
	return err
}
