// Package keyring manages independent signing keys and overlapping verification keys.
package keyring

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errKey = errors.New("signing key unavailable")

type Ring struct {
	pool    *pgxpool.Pool
	wrap    [32]byte
	purpose string
}

func New(pool *pgxpool.Pool, wrap [32]byte) *Ring {
	return &Ring{pool: pool, wrap: wrap, purpose: "oidc"}
}

func NewDelegation(pool *pgxpool.Pool, wrap [32]byte) *Ring {
	return &Ring{pool: pool, wrap: wrap, purpose: "delegation"}
}

// NewInstance isolates the key, AEAD associated data and initialization
// marker for each resource. Instance identifiers are always SQL parameters.
func NewInstance(pool *pgxpool.Pool, wrap [32]byte, id string) *Ring {
	return &Ring{pool: pool, wrap: wrap, purpose: "m5/" + id}
}
func (r *Ring) instance() bool { return strings.HasPrefix(r.purpose, "m5/") }

// Ensure verifies the current key. Only a fresh installation can create the
// first key. Other key purposes are independent.
func (r *Ring) Ensure(ctx context.Context) error {
	return r.install(ctx, false)
}

func (r *Ring) Rotate(ctx context.Context) error {
	return r.install(ctx, true)
}

func (r *Ring) install(ctx context.Context, rotate bool) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		// Serialize even the first startup, when there is no row to lock yet.
		// Signing and JWKS reads can continue on the committed version.
		if _, err := tx.Exec(ctx, "LOCK TABLE signing_keys IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		_, _, err := r.current(ctx, tx)
		if err != nil {
			if rotate || !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			// A partial restore can leave only retired keys, or just the
			// audit trail once expired verification keys have been removed.
			query := `UPDATE m5_instances SET initialized=true WHERE 'm5/'||instance_id=$1 AND NOT initialized`
			if !r.instance() {
				marker := r.purpose + "_initialized"
				query = `UPDATE issuer_config SET ` + marker + `=true WHERE singleton AND NOT ` + marker
			}
			tag, err := tx.Exec(ctx, query+`
                AND NOT EXISTS (SELECT FROM signing_keys WHERE purpose=$1)
                AND NOT EXISTS (SELECT FROM audit_events WHERE kind IN ($2,$3))`,
				r.purpose, r.purpose+".key.created", r.purpose+".key.rotated")
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errKey
			}
		} else if !rotate {
			return nil
		}

		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		public := x509.MarshalPKCS1PublicKey(&key.PublicKey)
		kid := keyID(public)
		aead, err := r.cipher()
		if err != nil {
			return err
		}
		der := x509.MarshalPKCS1PrivateKey(key)
		box := aead.Seal(nil, nil, der, r.associatedData(kid))
		clear(der)

		event := r.purpose + ".key.created"
		if rotate {
			// Allow for in-flight issuance and clock skew beyond the five-minute ID token lifetime.
			_, err = tx.Exec(ctx, `UPDATE signing_keys
				SET private_box = NULL, verify_until = clock_timestamp() + interval '10 minutes'
				WHERE purpose = $1 AND verify_until IS NULL`, r.purpose)
			if err != nil {
				return err
			}
			event = r.purpose + ".key.rotated"
		}
		_, err = tx.Exec(ctx, `INSERT INTO signing_keys (kid, purpose, public_der, private_box)
			VALUES ($1, $2, $3, $4)`, kid, r.purpose, public, box)
		if err != nil {
			return err
		}
		// Serialize the actual overlapping set before committing the change.
		// A rejected rotation rolls back retirement as well as the new key.
		if rotate && (r.purpose == "delegation" || r.instance()) {
			if _, err := r.delegationKeys(ctx, tx); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "INSERT INTO audit_events (kind,key_id) VALUES ($1,$2)", event, kid)
		return err
	})
}

func (r *Ring) Signing(ctx context.Context) (string, *rsa.PrivateKey, error) {
	return r.current(ctx, r.pool)
}

// SigningTx uses the connection already held by the token issuance transaction.
func (r *Ring) SigningTx(ctx context.Context, tx pgx.Tx) (string, *rsa.PrivateKey, error) {
	return r.current(ctx, tx)
}

type querier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (r *Ring) current(ctx context.Context, db querier) (string, *rsa.PrivateKey, error) {
	var kid string
	var public, box []byte
	err := db.QueryRow(ctx, `SELECT kid, public_der, private_box FROM signing_keys
		WHERE purpose = $1 AND verify_until IS NULL`, r.purpose).Scan(&kid, &public, &box)
	if err != nil {
		return "", nil, err
	}
	aead, err := r.cipher()
	if err != nil {
		return "", nil, err
	}
	der, err := aead.Open(nil, nil, box, r.associatedData(kid))
	if err != nil {
		return "", nil, errKey
	}
	defer clear(der)
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil || kid != keyID(public) || !bytes.Equal(public, x509.MarshalPKCS1PublicKey(&key.PublicKey)) {
		return "", nil, errKey
	}
	return kid, key, nil
}

func (r *Ring) Public(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	return r.public(ctx, r.pool)
}

type keyReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func (r *Ring) public(ctx context.Context, db keyReader) (map[string]*rsa.PublicKey, error) {
	rows, err := db.Query(ctx, `SELECT kid, public_der, verify_until IS NULL FROM signing_keys
		WHERE purpose = $1 AND (verify_until IS NULL OR verify_until > statement_timestamp())`, r.purpose)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make(map[string]*rsa.PublicKey)
	var hasCurrent bool
	for rows.Next() {
		var kid string
		var public []byte
		var current bool
		if err := rows.Scan(&kid, &public, &current); err != nil {
			return nil, err
		}
		key, err := x509.ParsePKCS1PublicKey(public)
		if err != nil || kid != keyID(public) {
			return nil, errKey
		}
		keys[kid] = key
		hasCurrent = hasCurrent || current
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !hasCurrent {
		return nil, errKey
	}
	return keys, nil
}

func (r *Ring) Cleanup(ctx context.Context) error {
	if r.instance() {
		return errKey
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM signing_keys
		WHERE purpose = $1 AND verify_until <= statement_timestamp()
		AND EXISTS (SELECT FROM issuer_config WHERE `+r.purpose+`_initialized)`, r.purpose)
	return err
}

func (r *Ring) cipher() (cipher.AEAD, error) {
	if r.wrap == [32]byte{} {
		return nil, errKey
	}
	block, err := aes.NewCipher(r.wrap[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func keyID(public []byte) string {
	sum := sha256.Sum256(public)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (r *Ring) associatedData(kid string) []byte {
	return []byte("oiam/" + r.purpose + "/RS256/" + kid)
}
