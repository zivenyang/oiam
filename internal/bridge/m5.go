package bridge

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zivenyang/oiam/internal/m5"
	"github.com/zivenyang/oiam/internal/v1"
)

type MultiAPI interface {
	Context(context.Context, m5.Context, string, string) (m5.Code, error)
	Issue(context.Context, m5.Request, string, string) (m5.Issued, error)
	Status(context.Context, m5.Status, string) (m5.Answer, error)
	Keys(context.Context, m5.Stream) (jose.JSONWebKeySet, error)
	Reconcile(context.Context, m5.Reconcile) (m5.Head, error)
}

func MultiHandler(legacy http.Handler, m MultiAPI) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, m5.Prefix) {
			legacy.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		id := identifier(r.Header, "X-Request-ID")
		if id == "" {
			writeError(w, rand.Text(), v1.ErrInvalid)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		out, err := dispatchMulti(ctx, r, m, id)
		if err != nil {
			writeError(w, id, err)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}
func dispatchMulti(ctx context.Context, r *http.Request, m MultiAPI, id string) (any, error) {
	p := caller(r.TLS)
	if r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || !jsonHeader(r.Header) ||
		r.Header.Values("Cookie") != nil || r.Header.Values("Authorization") != nil || r.Header.Values("Origin") != nil {
		return nil, v1.ErrInvalid
	}
	path := strings.TrimPrefix(r.URL.Path, m5.Prefix)
	key := identifier(r.Header, "Idempotency-Key")
	if path == "contexts" || path == "delegations" {
		if !v1.ValidJWTID(key) {
			return nil, v1.ErrInvalid
		}
	} else if r.Header.Values("Idempotency-Key") != nil {
		return nil, v1.ErrInvalid
	}
	switch path {
	case "contexts":
		if p != cloud {
			return nil, v1.ErrForbidden
		}
		var in m5.Context
		if !exactObject(r.Body, &in) || !in.Valid() || !v1.ValidJWTID(in.Interaction) || !headerID.MatchString(in.Login) {
			return nil, v1.ErrInvalid
		}
		return m.Context(ctx, in, key, id)
	case "delegations":
		var in m5.Request
		if !exactObject(r.Body, &in) || !in.Valid() || !v1.ValidJWTID(in.Interaction) || !v1.ValidJWTID(in.Code) {
			return nil, v1.ErrInvalid
		}
		if p != m5.Gateway+in.Client {
			return nil, v1.ErrForbidden
		}
		return m.Issue(ctx, in, key, id)
	case "jwks":
		var q m5.Stream
		if !exactObject(r.Body, &q) || !q.Valid() {
			return nil, v1.ErrInvalid
		}
		if p != m5.Resource+q.Instance {
			return nil, v1.ErrForbidden
		}
		return m.Keys(ctx, q)
	case "access-status":
		var in m5.Status
		if !exactObject(r.Body, &in) || !in.Valid() {
			return nil, v1.ErrInvalid
		}
		if p != m5.Resource+in.Claims.Instance {
			return nil, v1.ErrForbidden
		}
		return m.Status(ctx, in, id)
	case "reconcile":
		var in m5.Reconcile
		if !exactObject(r.Body, &in) || !in.Valid() || in.After == nil || *in.After < 0 || *in.After >= 1<<53 {
			return nil, v1.ErrInvalid
		}
		if p != m5.Resource+in.Instance {
			return nil, v1.ErrForbidden
		}
		return m.Reconcile(ctx, in)
	}
	return nil, v1.ErrInvalid
}

func (c *Client) CheckM5(ctx context.Context, origin string, t m5.Target) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	body, _ := json.Marshal(t)
	var out m5.Target
	p := c.multi(origin, m5.Resource+t.Instance)
	fields, trouble := p.post(ctx, m5.Prefix+"capabilities", body, &out)
	if trouble != nil || len(fields) != 8 || out != t || ctx.Err() != nil {
		return unavailable
	}
	return nil
}
func (c *Client) SendM5(ctx context.Context, origin string, e m5.Event) error {
	body, _ := json.Marshal(e)
	var out m5.Receipt
	p := c.multi(origin, m5.Resource+e.Instance)
	fields, trouble := p.post(ctx, m5.Prefix+"events", body, &out)
	if trouble != nil || len(fields) != 3 || out.ID != e.ID || out.Seq != e.Seq || (out.Result != "applied" && out.Result != "duplicate") {
		return unavailable
	}
	return nil
}
