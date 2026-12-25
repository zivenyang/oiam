// Package platform owns application admission, sessions and authorization state.
// No protocol library types cross this boundary.
package platform

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zivenyang/oiam/internal/v1"
)

type Store struct{ Pool *pgxpool.Pool }

var (
	ErrDenied  = errors.New("access denied")
	identifier = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

func validUUID(id string) bool {
	return v1.ValidUUID(id)
}

// Only high-entropy random values are stored by digest, never user passwords.
func digest(value string) []byte {
	h := sha256.Sum256([]byte(value))
	return h[:]
}

// CheckIssuer never creates a binding. Only startup migrations may claim a fresh database.
func (s Store) CheckIssuer(ctx context.Context, issuer string) error {
	var stored string
	err := s.Pool.QueryRow(ctx, "SELECT issuer FROM issuer_config WHERE singleton").Scan(&stored)
	if err != nil || stored != issuer {
		return errors.New("database issuer mismatch or unavailable")
	}
	return nil
}

// Register is idempotent. Repeating registration cannot reassign a client,
// replace its secret or re-enable a disabled application.
func (s Store) Register(ctx context.Context, app, client, callback, secret string) error {
	u, err := url.Parse(callback)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.RawQuery != "" || u.ForceQuery || u.String() != callback || len(callback) > 2048 || u.User != nil || strings.ContainsAny(callback, "#*\\") ||
		client == v1.DelegationClient || !identifier.MatchString(app) || !identifier.MatchString(client) || len(secret) < 32 || len(secret) > 256 {
		return errors.New("invalid application registration")
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		// Serialize Web and delegation client names even during concurrent registration.
		var current bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('m5_clients') IS NOT NULL").Scan(&current); err != nil {
			return err
		}
		if current {
			if _, err := tx.Exec(ctx, "LOCK TABLE oauth_clients IN SHARE ROW EXCLUSIVE MODE"); err != nil {
				return err
			}
			var taken bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM m5_clients WHERE client_id=$1)", client).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return ErrDenied
			}
		}
		if _, err := tx.Exec(ctx, "INSERT INTO applications(id) VALUES ($1) ON CONFLICT DO NOTHING", app); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oauth_clients(id,app_id,secret_hash) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
			client, app, digest(secret)); err != nil {
			return err
		}
		var hash []byte
		if err := tx.QueryRow(ctx, "SELECT secret_hash FROM oauth_clients WHERE id=$1 AND app_id=$2", client, app).Scan(&hash); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(hash, digest(secret)) != 1 {
			return ErrDenied
		}
		tag, err := tx.Exec(ctx, `INSERT INTO redirect_uris(client_id,uri) VALUES ($1,$2) ON CONFLICT DO NOTHING`, client, callback)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return audit(ctx, tx, "client.registered", "", client, "")
	})
}

func (s Store) Grant(ctx context.Context, app, subject string) error {
	if !validUUID(subject) {
		return ErrDenied
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO subjects(id) VALUES ($1) ON CONFLICT DO NOTHING", subject); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "INSERT INTO app_grants(subject,app_id) VALUES ($1,$2) ON CONFLICT DO NOTHING", subject, app)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return auditGrant(ctx, tx, "access.granted", subject, app)
	})
}

func (s Store) RemoveGrant(ctx context.Context, app, subject string) error {
	if !validUUID(subject) {
		return ErrDenied
	}
	remove := func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM app_grants WHERE subject=$1 AND app_id=$2", subject, app)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return auditGrant(ctx, tx, "access.removed", subject, app)
	}
	// A cascading delete can contend with other maintenance. Retry the
	// complete operation once only if PostgreSQL explicitly aborted it.
	err := pgx.BeginFunc(ctx, s.Pool, remove)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "40P01" && ctx.Err() == nil {
		return pgx.BeginFunc(ctx, s.Pool, remove)
	}
	return err
}

func auditGrant(ctx context.Context, tx pgx.Tx, kind, subject, app string) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(kind,subject,client_id)
        SELECT $1,$2,id FROM oauth_clients WHERE app_id=$3`, kind, subject, app)
	return err
}

func audit(ctx context.Context, tx pgx.Tx, kind, subject, client, sid string) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(kind,subject,client_id,session_id)
        VALUES ($1, NULLIF($2,'')::uuid, NULLIF($3,''), NULLIF($4,'')::uuid)`, kind, subject, client, sid)
	return err
}

type Client struct {
	ID        string
	Callbacks []string
	hash      []byte
}

func (c Client) Authenticate(secret string) bool {
	return subtle.ConstantTimeCompare(c.hash, digest(secret)) == 1
}

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func LoadClient(ctx context.Context, db Queryer, id string) (Client, error) {
	if id == v1.DelegationClient {
		return Client{}, ErrDenied
	}
	c := Client{ID: id}
	err := db.QueryRow(ctx, `SELECT c.secret_hash, array_agg(r.uri ORDER BY r.uri)
        FROM oauth_clients c JOIN applications a ON a.id=c.app_id
        JOIN redirect_uris r ON r.client_id=c.id
        WHERE c.id=$1 AND c.enabled AND a.enabled GROUP BY c.id`, id).Scan(&c.hash, &c.Callbacks)
	return c, err
}

func (s Store) Cleanup(ctx context.Context) error {
	// Release locks after each independent sweep. Never hold an expired
	// request lock while waiting to delete its session. Each step is idempotent.
	for _, query := range []string{
		"DELETE FROM platform_sessions WHERE expires_at <= now()",
		"DELETE FROM auth_requests WHERE expires_at <= now()",
		"DELETE FROM access_tokens WHERE expires_at <= now()",
		"DELETE FROM confirmation_keys WHERE expires_at <= now()",
		"DELETE FROM delegation_requests WHERE retain_until <= now()",
		"DELETE FROM m5_reservations WHERE retain_until <= now()",
		"DELETE FROM m5_grants WHERE until_at <= now()-interval '24 hours'",
		"DELETE FROM signing_keys WHERE purpose LIKE 'm5/%' AND verify_until<=now() AND EXISTS(SELECT FROM m5_instances WHERE initialized AND 'm5/'||instance_id=purpose)",
		"DELETE FROM write_reviews WHERE deadline <= now() - interval '24 hours'",
	} {
		if _, err := s.Pool.Exec(ctx, query); err != nil {
			return err
		}
	}
	return nil
}
