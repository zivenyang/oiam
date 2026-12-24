package platform

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/v1"
)

// Every daemon startup fences outstanding decisions, including a restart
// with delegation unconfigured. CLI invocations never advance this epoch.
func (s Store) StartWriteEpoch(ctx context.Context) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE issuer_config SET write_epoch=write_epoch+1 WHERE singleton`)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrDelegationRegistration
	}
	return err
}

// SetWrite is an explicit per-subject opt-in. The independent parent denial
// remains authoritative across re-admission and all child policy changes.
func (s Store) SetWrite(ctx context.Context, sub, origin, family string, enabled bool) error {
	if !validUUID(sub) || !config.ValidIssuer(origin) {
		return ErrDenied
	}
	switch family {
	case "draft", "community", "publish", "share":
	default:
		return ErrDenied
	}
	resource := v1.ReadTarget(origin).Resource
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lockRegistration(ctx, tx, resource); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO delegation_policies(subject,resource) VALUES ($1,$2) ON CONFLICT DO NOTHING`, sub, resource); err != nil {
			return err
		}
		if enabled {
			tag, err := tx.Exec(ctx, `SELECT 1 FROM delegation_policies p JOIN app_grants g USING(subject)
 JOIN subjects u ON u.id=p.subject JOIN applications a ON a.id=g.app_id
 WHERE p.subject=$1 AND p.resource=$2 AND p.enabled AND a.id='yaji' AND a.enabled
 AND u.enabled AND u.status='active' AND NOT u.blocked FOR SHARE OF p,g,u,a`, sub, resource)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrDenied
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO write_policies(subject,resource,family) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, sub, resource, family); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE write_policies SET enabled=$4,generation=generation+1
 WHERE subject=$1 AND resource=$2 AND family=$3 AND enabled<>$4`, sub, resource, family, enabled)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		kind := "delegation.write.revoked"
		if enabled {
			kind = "delegation.write.enabled"
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit_events(kind,subject,client_id,resource,write_operation) VALUES($1,$2,$3,$4,$5)`, kind, sub, v1.DelegationClient, resource, family)
		return err
	})
}

func lockRegistration(ctx context.Context, tx pgx.Tx, resource string) error {
	tag, err := tx.Exec(ctx, `SELECT 1 FROM issuer_config WHERE singleton
 AND delegation_resource=$1 AND delegation_admin_check IS NOT NULL FOR SHARE`, resource)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrDelegationRegistration
	}
	return nil
}
