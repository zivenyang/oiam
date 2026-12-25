package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
	"github.com/zivenyang/oiam/internal/v3"
)

// A single static registration per environment. No browser client, secret,
// redirect URI or client-supplied identity participates in this grant.
type Delegations struct {
	Writes interface {
		CheckWrite(context.Context, v3.Capability) error
		CheckDecision(context.Context, v3.Decision) (int64, error)
		CheckReceipt(context.Context, v3.Receipt) error
	}
	Origin string
	Keys   *keyring.Ring
	Check  func(context.Context, v2.Capability) error
}

func (s SSO) DelegationKeys(ctx context.Context) (jose.JSONWebKeySet, error) {
	if s.Delegation == nil {
		return jose.JSONWebKeySet{}, v1.ErrForbidden
	}
	return s.Delegation.Keys.DelegationKeys(ctx)
}

// Reserve in autocommit. The only possible caller/path are enforced by the
// mTLS dispatcher. Use decoded values, independent of JSON order and escaping.
func (s Store) reserveDelegation(ctx context.Context, path string, in any, key string) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	hash := digest(string(body))
	tag, err := s.Pool.Exec(ctx, `INSERT INTO delegation_requests(caller,path,key_hash,request_hash)
 VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, v1.Gateway, path, digest(key), hash)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	var old []byte
	if err := s.Pool.QueryRow(ctx, `SELECT request_hash FROM delegation_requests
 WHERE caller=$1 AND path=$2 AND key_hash=$3`, v1.Gateway, path, digest(key)).Scan(&old); err != nil {
		return err
	}
	if !bytes.Equal(old, hash) {
		return v1.ErrConflict
	}
	return v1.ErrUsed
}

func (s SSO) Delegate(ctx context.Context, in v1.DelegationRequest, key string) (v1.Delegation, error) {
	var out v1.Delegation
	d := s.Delegation
	if d == nil {
		return out, v1.ErrForbidden
	}
	if !in.Valid() || key == "" {
		return out, v1.ErrInvalid
	}
	if err := s.Store.reserveDelegation(ctx, v1.DelegationPath, in, key); err != nil {
		return out, err
	}
	if in.Target != v1.ReadTarget(d.Origin) {
		return out, v1.ErrForbidden
	}
	// Neither peer call holds a transaction or a pooled connection. Older RPs
	// cannot opt in simply by supporting the shared v1 session-status flow.
	cap := v2.Capability{Iss: s.Issuer, ClientID: in.ClientID, Resource: in.Resource, Profile: v2.Profile}
	if err := d.Check(ctx, cap); err != nil {
		return out, err
	}
	user, err := s.liveLogin(ctx, in.LoginSID)
	if err != nil {
		return out, err
	}
	err = pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		var grant string
		err := tx.QueryRow(ctx, `SELECT g.id::text,g.policy_version FROM app_grants g
 JOIN subjects u ON u.id=g.subject JOIN applications a ON a.id=g.app_id
 WHERE g.subject=$1 AND a.id='yaji' AND a.enabled AND u.enabled AND NOT u.blocked
 AND u.status='active' AND u.security_version=$2 FOR SHARE OF g,u,a`, user.Subject, user.SecurityVersion).Scan(&grant, &out.PolicyVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrDenied
		}
		if err != nil {
			return err
		}
		// The policy survives removal of the admission. Serialize the first use
		// with an explicit denial, then keep the generation stable until commit.
		if _, err := tx.Exec(ctx, `INSERT INTO delegation_policies(subject,resource) VALUES ($1,$2)
 ON CONFLICT DO NOTHING`, user.Subject, in.Resource); err != nil {
			return err
		}
		var generation int64
		err = tx.QueryRow(ctx, `SELECT generation FROM delegation_policies
 WHERE subject=$1 AND resource=$2 AND enabled FOR SHARE`, user.Subject, in.Resource).Scan(&generation)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrDenied
		}
		if err != nil {
			return err
		}
		sid, until, err := s.bindLogin(ctx, tx, user, grant)
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrLogin
		}
		if err != nil {
			return err
		}
		out.PlatformSID, out.SubjectVersion = sid, user.SecurityVersion
		now := time.Now().Unix()
		out.ExpiresAt = min(now+60, until.Unix())
		if out.ExpiresAt <= now {
			return v1.ErrLogin
		}
		claims := v1.AssertionClaims{Iss: s.Issuer, Sub: user.Subject, Aud: d.Origin + "/oauth/token", Target: in.Target,
			Iat: now, Exp: out.ExpiresAt, JTI: rand.Text(), PlatformSID: sid, SubjectVersion: user.SecurityVersion, PolicyVersion: out.PolicyVersion}
		token, kid, err := d.Keys.SignDelegation(ctx, tx, claims)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE delegation_requests SET issued=true,jti_hash=$4,assertion_expiry=$5,
 session_id=$6,subject=$7,resource=$8,generation=$9,subject_version=$10,policy_version=$11
 WHERE caller=$1 AND path=$2 AND key_hash=$3 AND NOT issued AND $5::timestamptz>clock_timestamp()`,
			v1.Gateway, v1.DelegationPath, digest(key), digest(claims.JTI), time.Unix(out.ExpiresAt, 0), sid, user.Subject, in.Resource, generation, user.SecurityVersion, out.PolicyVersion)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return v1.ErrExpired
		}
		out.Assertion = token
		return auditDelegation(ctx, tx, "delegation.issued", user.Subject, in.Resource, sid, kid)
	})
	if err != nil {
		return v1.Delegation{}, err
	}
	if out.ExpiresAt <= time.Now().Unix() {
		return v1.Delegation{}, v1.ErrExpired
	}
	return out, nil
}

// Changing only this policy must not invalidate Web or third-party access.
// A restored policy never matches an old issuance, even on the same session.
func (s Store) SetDelegation(ctx context.Context, sub, origin string, enabled bool) error {
	if !validUUID(sub) || !config.ValidIssuer(origin) {
		return ErrDenied
	}
	resource := v1.ReadTarget(origin).Resource
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		// Check the pinned resource again under lock before a policy can be
		// created or changed, including calls made directly through the store.
		if err := lockRegistration(ctx, tx, resource); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO delegation_policies(subject,resource) VALUES ($1,$2)
 ON CONFLICT DO NOTHING`, sub, resource); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE delegation_policies SET enabled=$3,generation=generation+1
 WHERE subject=$1 AND resource=$2 AND enabled<>$3`, sub, resource, enabled)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		kind := "delegation.revoked"
		if enabled {
			kind = "delegation.restored"
		}
		return auditDelegation(ctx, tx, kind, sub, resource, "", "")
	})
}

func auditDelegation(ctx context.Context, tx pgx.Tx, kind, sub, resource, sid, kid string) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(kind,subject,client_id,resource,session_id,key_id)
 VALUES ($1,$2,$3,$4,NULLIF($5,'')::uuid,NULLIF($6,''))`, kind, sub, v1.DelegationClient, resource, sid, kid)
	return err
}

func (s SSO) DelegationStatus(ctx context.Context, in v2.AccessRequest) (v2.AccessResponse, error) {
	no := v2.AccessResponse{CheckedAt: time.Now().Unix()}
	if s.Delegation == nil || in.Target != v1.ReadTarget(s.Delegation.Origin) || in.ApplicationID != "yaji" {
		return no, v1.ErrForbidden
	}
	if in.Mode != "delegation" || (in.Stage != "exchange" && in.Stage != "use") || in.AssertionJTI == "" || in.SubjectVersion < 1 || in.PolicyVersion < 1 {
		return no, v1.ErrInvalid
	}
	if in.Iss != s.Issuer || !validUUID(in.Sub) || !validUUID(in.PlatformSID) {
		return no, nil
	}
	// Reject unknown, expired and revoked proofs locally, even during an outage.
	ok, err := liveDelegation(ctx, s.Store.Pool, in)
	if err != nil || !ok {
		return no, err
	}
	session := in.AccessRequest
	session.Mode = "session"
	res, err := s.access(ctx, session, func(tx pgx.Tx, _ time.Time) (bool, error) { return liveDelegation(ctx, tx, in) })
	no.CheckedAt = min(no.CheckedAt, res.CheckedAt)
	if err != nil || !res.Active {
		return no, err
	}
	return v2.AccessResponse{AccessRequest: &in, Active: true, CheckedAt: no.CheckedAt, ExpiresAt: res.ExpiresAt}, nil
}

// The second check holds a policy lock through the session decision. An
// exchange cannot use an expired JWT. The RP also enforces its shorter token
// lifetime measured from the actual exchange and atomically consumes both JTIs.
func liveDelegation(ctx context.Context, db Queryer, in v2.AccessRequest) (bool, error) {
	var deadline time.Time
	err := db.QueryRow(ctx, `SELECT r.assertion_expiry FROM delegation_requests r
 JOIN delegation_policies p USING(subject,resource,generation)
 WHERE r.path='/internal/v1/delegations' AND r.jti_hash=$1 AND r.subject=$2 AND r.resource=$3 AND r.session_id=$4
 AND r.subject_version=$5 AND r.policy_version=$6 AND p.enabled AND r.issued
 FOR SHARE OF p`, digest(in.AssertionJTI), in.Sub, in.Resource, in.PlatformSID, in.SubjectVersion, in.PolicyVersion).Scan(&deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if in.Stage == "use" {
		deadline = deadline.Add(300 * time.Second)
	}
	return time.Now().Before(deadline), nil
}
