package platform

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/v1"
)

var ErrDelegationRegistration = errors.New("delegation registration missing or mismatched, check the public origin and master key")

// BindDelegation is only called by oiamd after validating its configuration
// and issuer. A concurrent startup can never overwrite the first binding.
func (s Store) BindDelegation(ctx context.Context, origin string, check [32]byte) error {
	if !config.ValidIssuer(origin) || check == [32]byte{} {
		return ErrDelegationRegistration
	}
	_, err := s.Pool.Exec(ctx, `UPDATE issuer_config SET delegation_resource=$1,delegation_admin_check=$2
 WHERE singleton AND delegation_admin_check IS NULL AND (delegation_resource=$1
 OR (delegation_resource IS NULL AND NOT EXISTS (SELECT FROM delegation_policies)))`, v1.ReadTarget(origin).Resource, check[:])
	if err != nil {
		return err
	}
	return s.CheckDelegationRegistration(ctx, origin, check)
}

// Administrative commands can only verify an existing registration. In
// particular, a typo in their environment cannot create a new destination.
func (s Store) CheckDelegationRegistration(ctx context.Context, origin string, check [32]byte) error {
	if !config.ValidIssuer(origin) || check == [32]byte{} {
		return ErrDelegationRegistration
	}
	var stored []byte
	err := s.Pool.QueryRow(ctx, `SELECT delegation_admin_check FROM issuer_config
 WHERE singleton AND delegation_resource=$1`, v1.ReadTarget(origin).Resource).Scan(&stored)
	if err != nil || subtle.ConstantTimeCompare(stored, check[:]) != 1 {
		return ErrDelegationRegistration
	}
	return nil
}
