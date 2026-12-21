package keyring

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"sync"
	"testing"

	"github.com/zivenyang/oiam/internal/dbtest"
)

func TestPersistentKeys(t *testing.T) {
	db := dbtest.Open(t)
	ctx := t.Context()
	var wrap [32]byte
	rand.Read(wrap[:])
	ring := New(db, wrap)

	// Independent processes starting against an empty database should converge.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := New(db, wrap).Ensure(ctx); err != nil {
				t.Error("concurrent initialization failed")
			}
		})
	}
	wg.Wait()
	first, key, err := ring.Signing(ctx)
	if err != nil || first == "" {
		t.Fatal("missing initial key")
	}
	var created int
	err = db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE kind = 'oidc.key.created'").Scan(&created)
	if err != nil || created != 1 {
		t.Fatal("concurrent initialization must record exactly one creation")
	}
	restarted := New(db, wrap)
	if err := restarted.Ensure(ctx); err != nil {
		t.Fatal("restart failed")
	}
	id, restored, err := restarted.Signing(ctx)
	if err != nil || id != first || !key.Equal(restored) {
		t.Fatal("restart changed signing key")
	}

	wrap[0] ^= 1
	wrong := New(db, wrap)
	if wrong.Ensure(ctx) == nil || wrong.Rotate(ctx) == nil {
		t.Fatal("invalid wrapping key allowed initialization or rotation")
	}
	if _, _, err := wrong.Signing(ctx); err == nil {
		t.Fatal("invalid wrapping key opened a private key")
	}
	for range 2 {
		wg.Go(func() {
			if err := ring.Rotate(ctx); err != nil {
				t.Error("rotation failed")
			}
		})
	}
	wg.Wait()
	current, active, err := restarted.Signing(ctx)
	if err != nil || current == first || active.Equal(key) {
		t.Fatal("existing provider did not observe rotation")
	}
	keys, err := restarted.Public(ctx)
	if err != nil || len(keys) != 3 || keys[first] == nil || keys[current] == nil ||
		!key.PublicKey.Equal(keys[first]) || !active.PublicKey.Equal(keys[current]) {
		t.Fatal("key overlap lost after concurrent rotations")
	}
	var retired, rotations int
	err = db.QueryRow(ctx, `SELECT count(*) FROM signing_keys
		WHERE private_box IS NULL AND verify_until > now() + interval '9 minutes'`).Scan(&retired)
	if err != nil || retired != 2 {
		t.Fatal("retired keys must keep only their public part during overlap")
	}
	err = db.QueryRow(ctx, "SELECT count(DISTINCT key_id) FROM audit_events WHERE kind = 'oidc.key.rotated'").Scan(&rotations)
	if err != nil || rotations != 2 {
		t.Fatal("missing rotation audit")
	}

	// Expiry must take effect even before the periodic cleanup runs.
	if _, err := db.Exec(ctx, "UPDATE signing_keys SET verify_until = now() WHERE kid = $1", first); err != nil {
		t.Fatal("could not expire verification key")
	}
	keys, err = ring.Public(ctx)
	if err != nil || len(keys) != 2 || keys[first] != nil {
		t.Fatal("expired key remained public")
	}
	if err := ring.Cleanup(ctx); err != nil {
		t.Fatal("key cleanup failed")
	}
	var remaining int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM signing_keys").Scan(&remaining); err != nil || remaining != 2 {
		t.Fatal("unexpected keys after cleanup")
	}
}

func TestMissingCurrentKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup string
	}{
		{"initialization marker only", `DELETE FROM signing_keys; DELETE FROM audit_events`},
		{"creation audit only", `DELETE FROM signing_keys; UPDATE issuer_config SET oidc_initialized=false`},
		{"audit without key id", `DELETE FROM signing_keys;
			UPDATE audit_events SET key_id = NULL`},
		{"retired key only", `DELETE FROM audit_events; UPDATE issuer_config SET oidc_initialized=false;
			UPDATE signing_keys SET private_box = NULL, verify_until = now() + interval '10 minutes'`},
		{"expired key only", `DELETE FROM audit_events; UPDATE issuer_config SET oidc_initialized=false;
			UPDATE signing_keys SET private_box = NULL, verify_until = now()`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := dbtest.Open(t)
			ctx := t.Context()
			var wrap [32]byte
			rand.Read(wrap[:])
			ring := New(db, wrap)
			if err := ring.Ensure(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ctx, tc.setup); err != nil {
				t.Fatal(err)
			}
			if keys, err := ring.Public(ctx); !errors.Is(err, errKey) || keys != nil {
				t.Fatal("published a key set without a current key")
			}
			if err := ring.Cleanup(ctx); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(ring.Ensure(ctx), errKey) || ring.Rotate(ctx) == nil {
				t.Fatal("missing current key silently replaced")
			}
		})
	}
}

func TestMissingCurrentKeyAfterCleanup(t *testing.T) {
	db := dbtest.Open(t)
	ctx := t.Context()
	var wrap [32]byte
	rand.Read(wrap[:])
	ring := New(db, wrap)
	if err := ring.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	// The creation event may have been archived before the first rotation.
	if _, err := db.Exec(ctx, "DELETE FROM audit_events"); err != nil {
		t.Fatal(err)
	}
	if err := ring.Ensure(ctx); err != nil {
		t.Fatal("existing key requires a creation audit")
	}
	if err := ring.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM signing_keys WHERE verify_until IS NULL;
		UPDATE signing_keys SET verify_until = now()`); err != nil {
		t.Fatal(err)
	}
	if err := ring.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(ring.Ensure(ctx), errKey) {
		t.Fatal("ignored rotation audit after cleanup")
	}
	var remaining int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM signing_keys").Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("unexpected keys after cleanup and attempted initialization")
	}
}

func TestKeyIntegrity(t *testing.T) {
	db := dbtest.Open(t)
	ctx := t.Context()
	var wrap [32]byte
	if New(db, wrap).Ensure(ctx) == nil {
		t.Fatal("zero wrapping key accepted")
	}
	if _, err := db.Exec(ctx, `INSERT INTO signing_keys (kid, purpose, public_der, private_box)
		VALUES ('unrelated', 'delegation', 'other', 'unreadable');
		INSERT INTO audit_events (kind, key_id) VALUES ('delegation.key.created', 'unrelated')`); err != nil {
		t.Fatal("could not add independent key")
	}
	rand.Read(wrap[:])
	ring := New(db, wrap)
	if err := ring.Ensure(ctx); err != nil {
		t.Fatal("initialization failed")
	}
	_, key, err := ring.Signing(ctx)
	if err != nil {
		t.Fatal("missing signing key")
	}
	var box []byte
	err = db.QueryRow(ctx, "SELECT private_box FROM signing_keys WHERE purpose = 'oidc'").Scan(&box)
	if err != nil || bytes.Contains(box, x509.MarshalPKCS1PrivateKey(key)) {
		t.Fatal("private key must be wrapped")
	}
	if keys, err := ring.Public(ctx); err != nil || len(keys) != 1 {
		t.Fatal("another purpose interfered with OIDC public keys")
	}
	if _, err := db.Exec(ctx, `UPDATE signing_keys SET private_box = substring(private_box FROM 2)
		WHERE purpose = 'oidc'`); err != nil {
		t.Fatal("could not alter synthetic key")
	}
	if ring.Ensure(ctx) == nil || ring.Rotate(ctx) == nil {
		t.Fatal("damaged signing key silently replaced")
	}
}
