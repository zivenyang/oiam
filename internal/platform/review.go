package platform

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
	"github.com/zivenyang/oiam/internal/v3"
)

func (s SSO) writeRegistered(client, resource string) bool {
	d := s.Delegation
	return d != nil && d.Writes != nil && client == v1.DelegationClient && resource == v1.ReadTarget(d.Origin).Resource
}

func (s SSO) checkWrite(ctx context.Context, selection v3.Selection) error {
	d := s.Delegation
	return d.Writes.CheckWrite(ctx, v3.Capability{
		Capability: v2.Capability{Iss: s.Issuer, ClientID: v1.DelegationClient, Resource: v1.ReadTarget(d.Origin).Resource, Profile: v3.Profile},
		Operation:  selection.Operation, Scope: selection.Scope(),
	})
}

// Capture the maximum authority before the user sees a preview. A caller
// cannot substitute today's policy versions on yesterday's confirmation.
func (s SSO) BeginReview(ctx context.Context, q v3.ContextRequest) (v3.Review, error) {
	var out v3.Review
	if !q.Interaction.Valid() || !q.Root() {
		return out, v1.ErrInvalid
	}
	if !s.writeRegistered(q.ClientID, q.Resource) {
		return out, v1.ErrForbidden
	}
	user, err := s.liveLogin(ctx, q.LoginSID)
	if err != nil {
		return out, err
	}
	if err = s.checkWrite(ctx, q.Selection); err != nil {
		return out, err
	}
	err = pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		var grant string
		err := tx.QueryRow(ctx, `SELECT g.id::text,g.policy_version,p.generation,w.generation,i.write_epoch
 FROM app_grants g JOIN subjects u ON u.id=g.subject JOIN applications a ON a.id=g.app_id
 JOIN delegation_policies p ON p.subject=g.subject JOIN write_policies w ON w.subject=p.subject AND w.resource=p.resource
 JOIN issuer_config i ON i.singleton AND i.delegation_resource=p.resource
 WHERE g.subject=$1 AND a.id='yaji' AND a.enabled AND u.enabled AND NOT u.blocked
 AND u.status='active' AND u.security_version=$2 AND p.resource=$3 AND p.enabled
 AND w.family=$4 AND w.enabled AND i.write_epoch>0 FOR SHARE OF g,u,a,p,w,i`,
			user.Subject, user.SecurityVersion, q.Resource, q.Family()).Scan(&grant, &out.PolicyVersion, &out.Generation, &out.WriteGeneration, &out.Epoch)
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
		out.Iss, out.Sub, out.PlatformSID, out.SubjectVersion = s.Issuer, user.Subject, sid, user.SecurityVersion
		out.DecisionID = rand.Text()
		now := time.Now().Unix()
		out.Deadline = min(now+300, until.Unix())
		if out.Deadline <= now {
			return v1.ErrLogin
		}
		_, err = tx.Exec(ctx, `INSERT INTO write_reviews(decision_hash,interaction_hash,selection,subject,resource,family,
 session_id,subject_version,policy_version,generation,write_generation,write_epoch,deadline)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, digest(out.DecisionID), q.Interaction.Hash(), q.Selection,
			out.Sub, q.Resource, q.Family(), sid, out.SubjectVersion, out.PolicyVersion, out.Generation, out.WriteGeneration, out.Epoch, time.Unix(out.Deadline, 0))
		return err
	})
	if err != nil {
		return v3.Review{}, err
	}
	return out, nil
}

type writeReview struct {
	v3.Review
	Root            v3.Selection
	InteractionHash string
}

// The first lookup runs in autocommit. Repeat under the same transaction
// that locks the subject, grant and session after all remote checks.
func (s SSO) loadReview(ctx context.Context, db Queryer, id string) (writeReview, error) {
	var r writeReview
	r.DecisionID, r.Iss = id, s.Issuer
	var until time.Time
	err := db.QueryRow(ctx, `SELECT r.selection,r.interaction_hash,r.subject::text,r.session_id::text,r.subject_version,
 r.policy_version,r.generation,r.write_generation,r.write_epoch,r.deadline FROM write_reviews r
 JOIN delegation_policies p ON (p.subject,p.resource,p.generation)=(r.subject,r.resource,r.generation)
 JOIN write_policies w ON (w.subject,w.resource,w.family,w.generation)=(r.subject,r.resource,r.family,r.write_generation)
 JOIN issuer_config i ON i.singleton AND i.write_epoch=r.write_epoch AND i.delegation_resource=r.resource
 WHERE r.decision_hash=$1 AND r.resource=$2 AND p.enabled AND w.enabled FOR SHARE OF r,p,w,i`,
		digest(id), v1.ReadTarget(s.Delegation.Origin).Resource).Scan(&r.Root, &r.InteractionHash, &r.Sub, &r.PlatformSID, &r.SubjectVersion, &r.PolicyVersion, &r.Generation, &r.WriteGeneration, &r.Epoch, &until)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, v1.ErrDenied
	}
	if err != nil {
		return r, err
	}
	r.Deadline = until.Unix()
	if r.Deadline <= time.Now().Unix() {
		return r, v1.ErrExpired
	}
	return r, nil
}

func (s SSO) verifyReview(ctx context.Context, r writeReview, final func(pgx.Tx, time.Time) error) (v1.AccessResponse, error) {
	session := v1.AccessRequest{Iss: s.Issuer, Sub: r.Sub, PlatformSID: r.PlatformSID, SubjectVersion: r.SubjectVersion, PolicyVersion: r.PolicyVersion, ApplicationID: "yaji", Mode: "session"}
	var rejected error
	res, err := s.access(ctx, session, func(tx pgx.Tx, until time.Time) (bool, error) {
		current, err := s.loadReview(ctx, tx, r.DecisionID)
		if err == nil && current != r {
			err = v1.ErrDenied
		}
		if err == nil && final != nil {
			// A failed issuance must roll back its step and audit but preserve
			// a shorter login deadline observed by access in the outer tx.
			err = pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error { return final(sp, until) })
		}
		rejected = err
		return err == nil, nil
	})
	if err != nil {
		return res, err
	}
	return res, rejected
}

func inactive(err error) error {
	if errors.Is(err, v1.ErrDenied) || errors.Is(err, v1.ErrExpired) {
		return nil
	}
	return err
}

func (s SSO) ReviewStatus(ctx context.Context, q v3.ReviewRequest) (v3.ReviewResponse, error) {
	no := v3.ReviewResponse{CheckedAt: time.Now().Unix()}
	if s.Delegation == nil || s.Delegation.Writes == nil {
		return no, v1.ErrForbidden
	}
	if !q.Root() || !v1.ValidJWTID(q.DecisionID) {
		return no, v1.ErrInvalid
	}
	r, err := s.loadReview(ctx, s.Store.Pool, q.DecisionID)
	if err != nil || r.Root != q.Selection {
		return no, inactive(err)
	}
	res, err := s.verifyReview(ctx, r, nil)
	if err != nil || !res.Active || r.Deadline <= time.Now().Unix() {
		return no, inactive(err)
	}
	return v3.ReviewResponse{Review: &r.Review, Active: true, CheckedAt: min(no.CheckedAt, res.CheckedAt)}, nil
}
