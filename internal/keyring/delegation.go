package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"sort"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/m5"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v3"
)

var ErrDelegationKeyLimit = errors.New("delegation JWKS exceeds 16 KiB, retry after retired keys expire")

// SignDelegation only operates on the dedicated encrypted key family. The
// caller keeps the signed value private until its issuance transaction commits.
func (r *Ring) SignDelegation(ctx context.Context, tx pgx.Tx, claims v1.AssertionClaims) (string, string, error) {
	return r.signDelegation(ctx, tx, claims.JTI, claims)
}

func (r *Ring) SignWrite(ctx context.Context, tx pgx.Tx, claims v3.Claims) (string, string, error) {
	if claims.Profile != v3.Profile || claims.Purpose != v3.Purpose || !claims.Binding.Valid() || claims.Scope != claims.Constraints.Scope() || claims.Exp > claims.Deadline || claims.Exp <= claims.Iat || claims.Exp-claims.Iat > 60 {
		return "", "", errKey
	}
	return r.signDelegation(ctx, tx, claims.JTI, claims)
}

func (r *Ring) SignRead(ctx context.Context, tx pgx.Tx, u m5.Claims) (string, string, error) {
	if r.purpose != "m5/"+u.Instance || !u.Valid() || !v1.ValidJWTID(u.JTI) {
		return "", "", errKey
	}
	return r.sign(ctx, tx, u)
}

func (r *Ring) signDelegation(ctx context.Context, tx pgx.Tx, jti string, claims any) (string, string, error) {
	if r.purpose != "delegation" || !v1.ValidJWTID(jti) {
		return "", "", errKey
	}
	return r.sign(ctx, tx, claims)
}

func (r *Ring) sign(ctx context.Context, tx pgx.Tx, claims any) (string, string, error) {
	kid, key, err := r.SigningTx(ctx, tx)
	if err != nil {
		return "", "", err
	}
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		return "", "", err
	}
	data, err := json.Marshal(claims)
	if err != nil {
		return "", "", err
	}
	signed, err := signer.Sign(data)
	if err != nil {
		return "", "", err
	}
	raw, err := signed.CompactSerialize()
	return raw, kid, err
}

func (r *Ring) DelegationKeys(ctx context.Context) (jose.JSONWebKeySet, error) {
	return r.delegationKeys(ctx, r.pool)
}

func (r *Ring) delegationKeys(ctx context.Context, db keyReader) (jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	if r.purpose != "delegation" && !r.instance() {
		return set, errKey
	}
	keys, err := r.public(ctx, db)
	if err != nil {
		return set, err
	}
	for kid, key := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"})
	}
	sort.Slice(set.Keys, func(i, j int) bool { return set.Keys[i].KeyID < set.Keys[j].KeyID })
	encoded, err := json.Marshal(set)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	// The HTTP handler uses json.Encoder.Encode, which appends a newline.
	if len(encoded)+1 > v1.MaxJSONBytes {
		return jose.JSONWebKeySet{}, ErrDelegationKeyLimit
	}
	return set, nil
}
