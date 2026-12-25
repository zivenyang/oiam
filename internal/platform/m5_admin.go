package platform

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/m5"
	"github.com/zivenyang/oiam/internal/v1"
)

var MultiCommands = map[string]int{
	"m5-client": 1, "m5-instance": 5, "m5-capability": 3, "m5-edge": 2,
	"m5-client-state": 2, "m5-instance-state": 2, "m5-edge-state": 3,
	"m5-policy": 6, "m5-status": 0, "m5-rotate": 1,
}

// Registration never changes an existing endpoint or silently enables it.
// Retrying m5-instance with identical arguments can finish key initialization.
func (s Store) MultiAdmin(ctx context.Context, issuer string, wrap [32]byte, cmd string, a []string) (string, error) {
	n, ok := MultiCommands[cmd]
	if !ok || len(a) != n {
		return "", ErrDenied
	}
	if cmd == "m5-status" {
		var state string
		err := s.Pool.QueryRow(ctx, `SELECT json_build_object(
 'legacy',(SELECT json_agg(e) FROM m5_legacy_edges e),
 'clients',(SELECT json_agg(c ORDER BY client_id) FROM m5_clients c),
 'instances',(SELECT json_agg(i ORDER BY instance_id) FROM m5_instances i),
 'capabilities',(SELECT json_agg(c) FROM m5_capabilities c),
 'edges',(SELECT json_agg(e) FROM m5_edges e),
 'policies',(SELECT json_agg(p) FROM m5_policies p),
 'streams',(SELECT json_agg(s) FROM (SELECT instance_id,head,
 (SELECT count(*) FROM m5_events e WHERE e.instance_id=t.instance_id AND NOT delivered) pending,
 (SELECT max(attempts) FROM m5_events e WHERE e.instance_id=t.instance_id AND NOT delivered) retries
 FROM m5_streams t) s))::text`).Scan(&state)
		return state, err
	}
	if cmd == "m5-rotate" {
		if !m5.Name(a[0]) {
			return "", ErrDenied
		}
		return "", keyring.NewInstance(s.Pool, wrap, a[0]).Rotate(ctx)
	}
	flag := a[n-1]
	if (strings.HasSuffix(cmd, "-state") || cmd == "m5-policy") && flag != "on" && flag != "off" {
		return "", ErrDenied
	}
	on := flag == "on"
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var client, instance, subject, profile, scope string
		var generation int64
		var query string
		var args []any
		switch cmd {
		case "m5-client":
			client = a[0]
			if !m5.Name(client) || client == v1.DelegationClient {
				return ErrDenied
			}
			if _, err := tx.Exec(ctx, "LOCK TABLE oauth_clients IN SHARE ROW EXCLUSIVE MODE"); err != nil {
				return err
			}
			query = `INSERT INTO m5_clients(client_id) SELECT $1::text WHERE NOT EXISTS(SELECT FROM oauth_clients WHERE id=$1)`
			args = []any{client}
		case "m5-instance":
			instance = a[0]
			service, app, origin, internal := a[1], a[2], a[3], a[4]
			if !m5.Name(instance) || !m5.Name(service) || !m5.Name(app) || !config.ValidIssuer(origin) || !config.ValidIssuer(internal) || origin == issuer || internal == issuer || internal == origin {
				return ErrDenied
			}
			if _, err := tx.Exec(ctx, "INSERT INTO applications(id) VALUES ($1) ON CONFLICT DO NOTHING", app); err != nil {
				return err
			}
			query = `INSERT INTO m5_instances(instance_id,service_id,app_id,resource,internal_origin)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(instance_id) DO UPDATE SET service_id=excluded.service_id
 WHERE (m5_instances.service_id,m5_instances.app_id,m5_instances.resource,m5_instances.internal_origin)=
 (excluded.service_id,excluded.app_id,excluded.resource,excluded.internal_origin)`
			args = []any{instance, service, app, origin + "/mcp", internal}
		case "m5-capability":
			instance, profile, scope = a[0], a[1], a[2]
			if !m5.Supported(profile, scope) {
				return ErrDenied
			}
			query = "INSERT INTO m5_capabilities VALUES ($1,$2,$3)"
			args = []any{instance, profile, scope}
		case "m5-edge":
			client, instance = a[0], a[1]
			query = "INSERT INTO m5_edges(client_id,instance_id) VALUES ($1,$2)"
			args = []any{client, instance}
		case "m5-client-state":
			client = a[0]
			query = "UPDATE m5_clients SET enabled=$2 WHERE client_id=$1 AND enabled<>$2"
			args = []any{client, on}
		case "m5-instance-state":
			instance = a[0]
			query = "UPDATE m5_instances SET enabled=$2 WHERE instance_id=$1 AND (initialized OR NOT $2) AND enabled<>$2"
			args = []any{instance, on}
		case "m5-edge-state":
			client, instance = a[0], a[1]
			query = "UPDATE m5_edges SET enabled=$3 WHERE client_id=$1 AND instance_id=$2 AND enabled<>$3"
			args = []any{client, instance, on}
		case "m5-policy":
			subject, client, instance, profile, scope = a[0], a[1], a[2], a[3], a[4]
			if !validUUID(subject) || !m5.Supported(profile, scope) {
				return ErrDenied
			}
			err := tx.QueryRow(ctx, `INSERT INTO m5_policies(subject,client_id,instance_id,profile,scope,enabled)
 SELECT $1::uuid,$2,$3,$4,$5,$6 WHERE NOT $6 OR EXISTS(
 SELECT FROM m5_instances i JOIN app_grants g ON i.app_id=g.app_id WHERE i.instance_id=$3 AND g.subject=$1)
 ON CONFLICT(subject,client_id,instance_id,profile,scope) DO UPDATE
 SET enabled=excluded.enabled,generation=m5_policies.generation+1 WHERE m5_policies.enabled<>excluded.enabled
 RETURNING generation`, subject, client, instance, profile, scope, on).Scan(&generation)
			if err != nil {
				return err
			}
		default:
			return ErrDenied
		}
		if query != "" {
			tag, err := tx.Exec(ctx, query, args...)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrDenied
			}
		}
		if cmd == "m5-instance" {
			if _, err := tx.Exec(ctx, "INSERT INTO m5_streams(instance_id) VALUES($1) ON CONFLICT DO NOTHING", instance); err != nil {
				return err
			}
		}
		if strings.HasSuffix(cmd, "-state") || cmd == "m5-policy" {
			cmd += "." + flag
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit_events(kind,client_id,subject,resource,m5_profile,m5_scope,m5_generation)
 VALUES($1,NULLIF($2,''),NULLIF($3,'')::uuid,(SELECT resource FROM m5_instances WHERE instance_id=$4),NULLIF($5,''),NULLIF($6,''),NULLIF($7::bigint,0))`,
			cmd, client, subject, instance, profile, scope, generation)
		return err
	})
	if err == nil && cmd == "m5-instance" {
		err = keyring.NewInstance(s.Pool, wrap, a[0]).Ensure(ctx)
	}
	return "", err
}

func denyAbsent(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return v1.ErrDenied
	}
	return err
}
