package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/m5"
	"github.com/zivenyang/oiam/internal/v1"
)

type Multi struct {
	SSO  *SSO
	Wrap [32]byte
	Peer interface {
		CheckM5(context.Context, string, m5.Target) error
		SendM5(context.Context, string, m5.Event) error
	}
}

func (m Multi) ring(id string) *keyring.Ring {
	return keyring.NewInstance(m.SSO.Store.Pool, m.Wrap, id)
}

func (m Multi) reserve(ctx context.Context, caller, path, key string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	hash := digest(string(raw))
	var old []byte
	pool := m.SSO.Store.Pool
	tag, err := pool.Exec(ctx, `INSERT INTO m5_reservations(caller,path,key_hash,request_hash) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, caller, path, digest(key), hash)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	err = pool.QueryRow(ctx, `SELECT request_hash FROM m5_reservations WHERE caller=$1 AND path=$2 AND key_hash=$3`, caller, path, digest(key)).Scan(&old)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, hash) {
		return v1.ErrConflict
	}
	return v1.ErrUsed
}

// The only source of destinations is the pinned administrative registration.
func (m Multi) target(ctx context.Context, t m5.Target) (app, origin string, err error) {
	if t.Iss != m.SSO.Issuer || !m5.Supported(t.Profile, t.Scope) {
		return "", "", v1.ErrForbidden
	}
	err = m.SSO.Store.Pool.QueryRow(ctx, `SELECT i.app_id,i.internal_origin FROM m5_instances i
 JOIN m5_edges e USING(instance_id) JOIN m5_clients c USING(client_id)
 JOIN m5_capabilities k USING(instance_id)
 WHERE i.instance_id=$1 AND i.resource=$2 AND c.client_id=$3 AND k.profile=$4 AND k.scope=$5
 AND i.initialized AND i.enabled AND c.enabled AND e.enabled`, t.Instance, t.Resource, t.Client, t.Profile, t.Scope).Scan(&app, &origin)
	if errors.Is(err, pgx.ErrNoRows) {
		err = v1.ErrForbidden
	}
	return
}

type admission struct {
	ID                  string
	Version, Generation int64
}

func lockMulti(ctx context.Context, tx pgx.Tx, t m5.Target, sub string, version int64) (admission, error) {
	var a admission
	err := tx.QueryRow(ctx, `SELECT g.id::text,g.policy_version,p.generation
 FROM app_grants g JOIN subjects u ON g.subject=u.id JOIN applications a ON a.id=g.app_id
 JOIN m5_instances i ON i.app_id=g.app_id JOIN m5_edges e ON e.instance_id=i.instance_id
 JOIN m5_clients c ON c.client_id=e.client_id JOIN m5_policies p ON p.client_id=c.client_id
 AND p.instance_id=i.instance_id AND p.subject=g.subject
 WHERE u.id=$1 AND u.enabled AND u.version_known AND NOT u.blocked AND u.status='active' AND u.security_version=$2
 AND i.instance_id=$3 AND i.resource=$4 AND e.client_id=$5 AND p.profile=$6 AND p.scope=$7
 AND i.enabled AND i.initialized AND e.enabled AND c.enabled AND p.enabled AND a.enabled
 FOR SHARE OF g,u,a,i,e,c,p`, sub, version, t.Instance, t.Resource, t.Client, t.Profile, t.Scope).Scan(&a.ID, &a.Version, &a.Generation)
	return a, denyAbsent(err)
}
func (m Multi) Context(ctx context.Context, in m5.Context, key, id string) (m5.Code, error) {
	var out m5.Code
	if err := m.reserve(ctx, "source", "contexts", key, in); err != nil {
		return out, err
	}
	app, _, err := m.target(ctx, in.Target)
	if err != nil {
		return out, err
	}
	user, err := m.SSO.liveLoginFor(ctx, in.Login, app)
	if err != nil {
		return out, err
	}
	err = pgx.BeginFunc(ctx, m.SSO.Store.Pool, func(tx pgx.Tx) error {
		a, err := lockMulti(ctx, tx, in.Target, user.Subject, user.SecurityVersion)
		if err != nil {
			return err
		}
		sid, until, err := m.SSO.bindLogin(ctx, tx, user, "")
		if errors.Is(err, pgx.ErrNoRows) {
			return v1.ErrLogin
		}
		if err != nil {
			return err
		}
		out = m5.Code{Code: rand.Text() + rand.Text(), Expires: min(time.Now().Unix()+60, until.Unix())}
		if out.Expires <= time.Now().Unix() {
			return v1.ErrExpired
		}
		tag, err := tx.Exec(ctx, `INSERT INTO m5_grants(code_hash,interaction_hash,session_id,admission_id,policy_version,generation,
 subject,client_id,instance_id,profile,scope,until_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (client_id,interaction_hash) DO NOTHING`,
			digest(out.Code), digest(in.Interaction), sid, a.ID, a.Version, a.Generation, user.Subject, in.Client, in.Instance, in.Profile, in.Scope, time.Unix(out.Expires, 0))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return v1.ErrUsed
		}
		return multiAudit(ctx, tx, "m5.context", in.Target, user.Subject, sid, a.Generation, id, "", "")
	})
	if err != nil {
		return m5.Code{}, err
	}
	return out, nil
}

func multiAudit(ctx context.Context, tx pgx.Tx, kind string, t m5.Target, sub, sid string, generation int64, id, kid, jti string) error {
	var hash []byte
	if jti != "" {
		hash = digest(jti)
	}
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(kind,client_id,subject,session_id,resource,m5_profile,m5_scope,m5_generation,m5_request,key_id,m5_jti_hash)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,''),$11)`, kind, t.Client, sub, sid, t.Resource, t.Profile, t.Scope, generation, id, kid, hash)
	return err
}

func (m Multi) Issue(ctx context.Context, in m5.Request, key, id string) (m5.Issued, error) {
	var out m5.Issued
	if err := m.reserve(ctx, in.Client, "delegations", key, in); err != nil {
		return out, err
	}
	app, origin, err := m.target(ctx, in.Target)
	if err != nil {
		return out, err
	}
	pool := m.SSO.Store.Pool
	var login string
	hash := digest(in.Code)
	err = pool.QueryRow(ctx, `UPDATE m5_grants b SET consumed=true FROM platform_sessions s
 WHERE b.code_hash=$1 AND b.interaction_hash=$2 AND b.client_id=$3 AND b.instance_id=$4 AND b.profile=$5 AND b.scope=$6
 AND NOT b.revoked AND NOT b.consumed AND b.until_at>clock_timestamp() AND s.id=b.session_id AND s.revoked_at IS NULL
 RETURNING s.login_sid`, hash, digest(in.Interaction), in.Client, in.Instance, in.Profile, in.Scope).Scan(&login)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, v1.ErrExpired
	}
	if err != nil {
		return out, err
	}
	if err = m.Peer.CheckM5(ctx, origin, in.Target); err != nil {
		return out, err
	}
	user, err := m.SSO.liveLoginFor(ctx, login, app)
	if err != nil {
		return out, err
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		a, err := lockMulti(ctx, tx, in.Target, user.Subject, user.SecurityVersion)
		if err != nil {
			return err
		}
		var until time.Time
		var sid string
		err = tx.QueryRow(ctx, `SELECT s.id::text,s.expires_at FROM platform_sessions s JOIN m5_grants b ON b.session_id=s.id
 WHERE b.code_hash=$1 AND b.admission_id=$2 AND b.policy_version=$3 AND b.generation=$4 AND b.subject=$5
 AND b.consumed AND NOT b.revoked AND b.jti IS NULL AND b.until_at>clock_timestamp()
 AND s.revoked_at IS NULL AND s.security_version=$6 AND s.login_sid=$7 AND s.auth_time=$8 FOR UPDATE OF s,b`,
			hash, a.ID, a.Version, a.Generation, user.Subject, user.SecurityVersion, login, user.AuthTime).Scan(&sid, &until)
		if err != nil {
			return denyAbsent(err)
		}
		now := time.Now().Unix()
		u := m5.Claims{Target: in.Target, Sub: user.Subject, Aud: strings.TrimSuffix(in.Resource, "/mcp") + "/oauth/token", Iat: now, Exp: min(now+60, until.Unix()), JTI: rand.Text()}
		if u.Exp <= now {
			return v1.ErrExpired
		}
		jwt, kid, err := m.ring(in.Instance).SignRead(ctx, tx, u)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE m5_grants SET issued_at=$2,jti=$3,until_at=$4 WHERE code_hash=$1 AND until_at>clock_timestamp() AND $4::timestamptz>clock_timestamp()`, hash, now, u.JTI, time.Unix(u.Exp, 0))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return v1.ErrExpired
		}
		out = m5.Issued{Assertion: jwt, JTI: u.JTI, Expires: u.Exp}
		return multiAudit(ctx, tx, "m5.issued", in.Target, user.Subject, sid, a.Generation, id, kid, u.JTI)
	})
	if err != nil {
		return m5.Issued{}, err
	}
	return out, nil
}
func (m Multi) Status(ctx context.Context, in m5.Status, id string) (m5.Answer, error) {
	no := m5.Answer{Checked: time.Now().Unix()}
	u := in.Claims
	if u.Exp <= no.Checked || u.Aud != strings.TrimSuffix(u.Resource, "/mcp")+"/oauth/token" {
		return no, nil
	}
	app, _, err := m.target(ctx, u.Target)
	if errors.Is(err, v1.ErrForbidden) {
		return no, nil
	}
	if err != nil {
		return no, err
	}
	var ref string
	pool := m.SSO.Store.Pool
	err = pool.QueryRow(ctx, `SELECT s.login_sid FROM m5_grants b JOIN platform_sessions s ON s.id=b.session_id
 WHERE b.jti=$1 AND b.subject=$2 AND b.instance_id=$3 AND b.client_id=$4 AND b.profile=$5 AND b.scope=$6
 AND b.issued_at=$7 AND b.until_at=$8 AND NOT b.revoked AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()`,
		u.JTI, u.Sub, u.Instance, u.Client, u.Profile, u.Scope, u.Iat, time.Unix(u.Exp, 0)).Scan(&ref)
	if errors.Is(err, pgx.ErrNoRows) {
		return no, nil
	}
	if err != nil {
		return no, err
	}
	user, err := m.SSO.liveLoginFor(ctx, ref, app)
	if errors.Is(err, v1.ErrLogin) || errors.Is(err, v1.ErrDenied) {
		return no, nil
	}
	if err != nil {
		return no, err
	}
	if user.Subject != u.Sub {
		return no, m.SSO.invalidate(ctx, ref)
	}
	var expiry time.Time
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		a, err := lockMulti(ctx, tx, u.Target, u.Sub, user.SecurityVersion)
		if err != nil {
			return err
		}
		var sid string
		err = tx.QueryRow(ctx, `SELECT s.id::text,least(b.until_at,s.expires_at) FROM m5_grants b JOIN platform_sessions s ON s.id=b.session_id
 WHERE b.jti=$1 AND b.admission_id=$2 AND b.policy_version=$3 AND b.generation=$4 AND s.security_version=$5
 AND s.auth_time=$6 AND s.login_sid=$7 AND s.revoked_at IS NULL AND NOT b.revoked FOR SHARE OF s,b`,
			u.JTI, a.ID, a.Version, a.Generation, user.SecurityVersion, user.AuthTime, ref).Scan(&sid, &expiry)
		if err != nil {
			return denyAbsent(err)
		}
		return multiAudit(ctx, tx, "m5."+in.Stage, u.Target, u.Sub, sid, a.Generation, id, "", u.JTI)
	})
	if errors.Is(err, v1.ErrDenied) {
		return no, nil
	}
	if err != nil || expiry.Unix() <= time.Now().Unix() {
		return no, err
	}
	return m5.Answer{Status: &in, Active: true, Checked: no.Checked, Expires: expiry.Unix()}, nil
}
func (m Multi) Keys(ctx context.Context, q m5.Stream) (jose.JSONWebKeySet, error) {
	var ok bool
	err := m.SSO.Store.Pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM m5_instances WHERE instance_id=$1 AND resource=$2 AND enabled AND initialized)", q.Instance, q.Resource).Scan(&ok)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if !ok || q.Iss != m.SSO.Issuer {
		return jose.JSONWebKeySet{}, v1.ErrForbidden
	}
	return m.ring(q.Instance).DelegationKeys(ctx)
}
