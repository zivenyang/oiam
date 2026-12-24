package platform

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v3"
)

func (s SSO) writeReview(ctx context.Context, target v1.Target, b v3.Binding) (writeReview, error) {
	var r writeReview
	if !b.Valid() {
		return r, v1.ErrInvalid
	}
	if !s.writeRegistered(target.ClientID, target.Resource) || target.Purpose != v3.Purpose || target.Scope != b.Constraints.Scope() {
		return r, v1.ErrForbidden
	}
	if b.Deadline <= time.Now().Unix() {
		return r, v1.ErrExpired
	}
	r, err := s.loadReview(ctx, s.Store.Pool, b.Constraints.DecisionID)
	if err != nil {
		return r, err
	}
	if r.Versions != b.Versions || !b.Constraints.Matches(r.Root) {
		return r, v1.ErrDenied
	}
	return r, nil
}

func (r writeReview) decision(target v1.Target, b v3.Binding, stage string) v3.Decision {
	return v3.Decision{Actor: r.Actor, Target: target, Binding: b, Stage: stage, InteractionHash: r.InteractionHash}
}

// Local issuance of a parent alone is insufficient. The RP must attest
// that the exact idempotency key committed and produced this specific ID.
func (s SSO) checkParent(ctx context.Context, r writeReview, q v3.Request) error {
	c := q.Constraints
	if c.Target.OperationID == "" {
		return nil
	}
	var found bool
	err := s.Store.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM write_steps WHERE decision_hash=$1 AND operation=$2 AND snapshot_hash=$3)`,
		digest(c.DecisionID), r.Root.Operation, v3.Hash(c.Snapshot)).Scan(&found)
	if err != nil {
		return err
	}
	if !found {
		return v1.ErrDenied
	}
	return s.Delegation.Writes.CheckReceipt(ctx, v3.Receipt{Iss: s.Issuer, Sub: r.Sub, ClientID: q.ClientID, Resource: q.Resource,
		PreviousKey: v3.Key(c.DecisionID, r.Root.Operation), Constraints: c})
}

func (s SSO) DelegateWrite(ctx context.Context, q v3.Request, key string) (v3.Delegation, error) {
	var out v3.Delegation
	if s.Delegation == nil {
		return out, v1.ErrForbidden
	}
	if key == "" || key == q.Constraints.Key || !q.Valid() {
		return out, v1.ErrInvalid
	}
	if err := s.Store.reserveDelegation(ctx, v3.DelegationPath, q, key); err != nil {
		return out, err
	}
	r, err := s.writeReview(ctx, q.Target, q.Binding)
	if err != nil {
		return out, err
	}
	if r.InteractionHash != q.Interaction.Hash() {
		return out, v1.ErrDenied
	}
	if err = s.checkWrite(ctx, q.Constraints.Selection); err != nil {
		return out, err
	}
	if err = s.checkParent(ctx, r, q); err != nil {
		return out, err
	}
	checked, err := s.Delegation.Writes.CheckDecision(ctx, r.decision(q.Target, q.Binding, "issue"))
	if err != nil {
		return out, err
	}
	res, err := s.verifyReview(ctx, r, func(tx pgx.Tx, until time.Time) error {
		if until.Unix() <= checked {
			return v1.ErrExpired
		}
		var err error
		out, err = s.issueWrite(ctx, tx, q, key, r, until)
		return err
	})
	if err != nil {
		return v3.Delegation{}, err
	}
	if !res.Active {
		return v3.Delegation{}, v1.ErrDenied
	}
	if out.ExpiresAt <= time.Now().Unix() {
		return v3.Delegation{}, v1.ErrExpired
	}
	return out, nil
}

func (s SSO) issueWrite(ctx context.Context, tx pgx.Tx, q v3.Request, key string, r writeReview, until time.Time) (v3.Delegation, error) {
	var out v3.Delegation
	c := q.Constraints
	decision, hash := digest(c.DecisionID), v3.Hash(c)
	// Freeze even concurrent first attempts with different issuance keys.
	tag, err := tx.Exec(ctx, `INSERT INTO write_steps(decision_hash,operation,constraints_hash,snapshot_hash)
 VALUES($1,$2,$3,$4) ON CONFLICT(decision_hash,operation) DO UPDATE SET constraints_hash=excluded.constraints_hash
 WHERE write_steps.constraints_hash=excluded.constraints_hash`, decision, c.Operation, hash, v3.Hash(c.Snapshot))
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() != 1 {
		return out, v1.ErrDenied
	}
	now := time.Now().Unix()
	expiry := min(now+60, r.Deadline, until.Unix())
	if expiry <= now {
		return out, v1.ErrExpired
	}
	claims := v3.Claims{AssertionClaims: v1.AssertionClaims{Iss: s.Issuer, Sub: r.Sub, Aud: s.Delegation.Origin + "/oauth/token", Iat: now, Exp: expiry, JTI: rand.Text(),
		PlatformSID: r.PlatformSID, SubjectVersion: r.SubjectVersion, PolicyVersion: r.PolicyVersion, Target: q.Target}, Profile: v3.Profile, Binding: q.Binding}
	token, kid, err := s.Delegation.Keys.SignWrite(ctx, tx, claims)
	if err != nil {
		return out, err
	}
	tag, err = tx.Exec(ctx, `UPDATE delegation_requests SET issued=true,jti_hash=$4,assertion_expiry=$5,
 session_id=$6,subject=$7,resource=$8,generation=$9,subject_version=$10,policy_version=$11,
 decision_hash=$12,constraints_hash=$13,write_generation=$14,write_epoch=$15
 WHERE caller=$1 AND path=$2 AND key_hash=$3 AND NOT issued AND $5::timestamptz>clock_timestamp()`,
		v1.Gateway, v3.DelegationPath, digest(key), digest(claims.JTI), time.Unix(expiry, 0), r.PlatformSID, r.Sub, q.Resource, r.Generation, r.SubjectVersion, r.PolicyVersion, decision, hash, r.WriteGeneration, r.Epoch)
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() != 1 {
		return out, v1.ErrExpired
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_events(kind,subject,client_id,resource,session_id,key_id,write_operation,constraints_hash)
 VALUES('delegation.write.issued',$1,$2,$3,$4,$5,$6,$7)`, r.Sub, q.ClientID, q.Resource, r.PlatformSID, kid, c.Operation, hash)
	if err != nil {
		return out, err
	}
	out.Versions = r.Versions
	out.Delegation = v1.Delegation{Assertion: token, ExpiresAt: expiry, PlatformSID: r.PlatformSID, SubjectVersion: r.SubjectVersion, PolicyVersion: r.PolicyVersion}
	return out, nil
}

// Unlike v2, both stages expire with the original signed proof. A request
// cannot switch families by rewriting its purpose or presenting a read JTI.
func writeExpiry(ctx context.Context, db Queryer, q v3.AccessRequest) (int64, error) {
	var expiry time.Time
	err := db.QueryRow(ctx, `SELECT assertion_expiry FROM delegation_requests
 WHERE caller=$1 AND path=$2 AND issued AND jti_hash=$3 AND subject=$4 AND session_id=$5 AND resource=$6
 AND generation=$7 AND subject_version=$8 AND policy_version=$9 AND write_generation=$10 AND write_epoch=$11
 AND decision_hash=$12 AND constraints_hash=$13 FOR SHARE`, v1.Gateway, v3.DelegationPath, digest(q.AssertionJTI), q.Sub, q.PlatformSID, q.Resource,
		q.Generation, q.SubjectVersion, q.PolicyVersion, q.WriteGeneration, q.Epoch, digest(q.Constraints.DecisionID), v3.Hash(q.Constraints)).Scan(&expiry)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, v1.ErrDenied
	}
	if err != nil {
		return 0, err
	}
	if expiry.Unix() <= time.Now().Unix() {
		return 0, v1.ErrExpired
	}
	return expiry.Unix(), nil
}

func (s SSO) WriteStatus(ctx context.Context, q v3.AccessRequest) (v3.AccessResponse, error) {
	no := v3.AccessResponse{CheckedAt: time.Now().Unix()}
	if q.ApplicationID != "yaji" {
		return no, v1.ErrForbidden
	}
	if q.Mode != "delegation" || !v1.ValidJWTID(q.AssertionJTI) || (q.Stage != "exchange" && q.Stage != "use") {
		return no, v1.ErrInvalid
	}
	r, err := s.writeReview(ctx, q.Target, q.Binding)
	if err != nil {
		return no, inactive(err)
	}
	if r.Iss != q.Iss || r.Sub != q.Sub || r.PlatformSID != q.PlatformSID || r.SubjectVersion != q.SubjectVersion || r.PolicyVersion != q.PolicyVersion {
		return no, nil
	}
	if _, err = writeExpiry(ctx, s.Store.Pool, q); err != nil {
		return no, inactive(err)
	}
	if err = s.checkWrite(ctx, q.Constraints.Selection); err != nil {
		return no, err
	}
	checked, err := s.Delegation.Writes.CheckDecision(ctx, r.decision(q.Target, q.Binding, q.Stage))
	if err != nil {
		return no, inactive(err)
	}
	var expiry int64
	res, err := s.verifyReview(ctx, r, func(tx pgx.Tx, _ time.Time) error {
		var err error
		expiry, err = writeExpiry(ctx, tx, q)
		return err
	})
	if err != nil || !res.Active {
		return no, inactive(err)
	}
	expiry = min(expiry, res.ExpiresAt, r.Deadline)
	if expiry <= max(time.Now().Unix(), checked) {
		return no, nil
	}
	return v3.AccessResponse{AccessRequest: &q, Active: true, CheckedAt: min(no.CheckedAt, checked, res.CheckedAt), ExpiresAt: expiry}, nil
}
