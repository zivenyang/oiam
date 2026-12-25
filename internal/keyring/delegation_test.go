package keyring

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"

	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/internal/v1"
)

func TestM3RotationCapacity(t *testing.T) {
	pool := dbtest.Open(t)
	ctx := t.Context()
	var wrap [32]byte
	rand.Read(wrap[:])
	ring := NewDelegation(pool, wrap)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(ring.Ensure(ctx))
	// With 2048-bit RSA keys and the current kid format a 36-key response
	// fits. Two concurrent rotations competing for the last slot must serialize.
	for range 34 {
		must(ring.Rotate(ctx))
	}
	before, err := ring.DelegationKeys(ctx)
	must(err)
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- ring.Rotate(ctx) }()
	}
	var committed, refused int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			committed++
		case errors.Is(err, ErrDelegationKeyLimit):
			refused++
		default:
			t.Fatal(err)
		}
	}
	if committed != 1 || refused != 1 {
		t.Fatal("rotation did not enforce capacity transactionally")
	}
	after, err := ring.DelegationKeys(ctx)
	must(err)
	var wire bytes.Buffer
	must(json.NewEncoder(&wire).Encode(after))
	if wire.Len() > v1.MaxJSONBytes || len(after.Keys) != 36 {
		t.Fatal("unexpected JWKS response size")
	}
	for _, k := range before.Keys {
		if len(after.Key(k.KeyID)) != 1 {
			t.Fatal("lost an overlapping public key")
		}
	}
	kid, _, err := ring.Signing(ctx)
	must(err)
	var valid bool
	must(pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM signing_keys WHERE purpose='delegation')=36
 AND (SELECT count(*) FROM audit_events WHERE kind='delegation.key.rotated')=35
 AND (SELECT key_id FROM audit_events WHERE kind='delegation.key.rotated' ORDER BY id DESC LIMIT 1)=$1`, kid).Scan(&valid))
	if !valid || len(after.Key(kid)) != 1 {
		t.Fatal("rejected rotation altered signing or audit state")
	}
	// Expiration alone frees capacity even before the cleanup worker runs.
	_, err = pool.Exec(ctx, `UPDATE signing_keys SET verify_until=now() WHERE kid=$1 AND verify_until IS NOT NULL`, before.Keys[0].KeyID)
	must(err)
	must(ring.Rotate(ctx))
}
