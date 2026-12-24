package bridge

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
)

type DelegationAPI interface {
	WriteAPI
	Delegate(context.Context, v1.DelegationRequest, string) (v1.Delegation, error)
	DelegationStatus(context.Context, v2.AccessRequest) (v2.AccessResponse, error)
	DelegationKeys(context.Context) (jose.JSONWebKeySet, error)
}

// Closed schemas only for the new routes. v1 status and event extensions
// remain forward compatible. All fields here are required and nonzero.
func exactObject(r io.Reader, dst any) bool {
	const limit = v1.MaxJSONBytes
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	return err == nil && len(body) <= limit && jsonv2.Unmarshal(body, dst, jsonv2.RejectUnknownMembers(true)) == nil
}

func dispatchDelegation(ctx context.Context, r *http.Request, peer string, api DelegationAPI) (any, error) {
	if r.Header.Values("Cookie") != nil || r.Header.Values("Authorization") != nil {
		return nil, v1.ErrInvalid
	}
	if r.URL.Path == v1.DelegationPath {
		if peer != v1.Gateway {
			return nil, v1.ErrForbidden
		}
		key := identifier(r.Header, "Idempotency-Key")
		var req v1.DelegationRequest
		if key == "" || !exactObject(r.Body, &req) || !req.Valid() {
			return nil, v1.ErrInvalid
		}
		return api.Delegate(ctx, req, key)
	}
	if peer != yaji {
		return nil, v1.ErrForbidden
	}
	if r.URL.Path == v2.KeysPath {
		var empty *struct{}
		if !exactObject(r.Body, &empty) || empty == nil {
			return nil, v1.ErrInvalid
		}
		return api.DelegationKeys(ctx)
	}
	var in v2.AccessRequest
	if !exactObject(r.Body, &in) || !validDelegationStatus(in) {
		return nil, v1.ErrInvalid
	}
	return api.DelegationStatus(ctx, in)
}

func validDelegationStatus(in v2.AccessRequest) bool {
	return config.ValidIssuer(in.Iss) && v1.ValidUUID(in.Sub) && v1.ValidUUID(in.PlatformSID) &&
		in.ApplicationID != "" && in.Mode == "delegation" && in.SubjectVersion > 0 && in.PolicyVersion > 0 &&
		in.ClientID != "" && in.Resource != "" && in.Scope != "" && in.Purpose != "" && headerID.MatchString(in.AssertionJTI) && (in.Stage == "exchange" || in.Stage == "use")
}

func (c *Client) CheckDelegation(ctx context.Context, in v2.Capability) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	body, err := json.Marshal(in)
	if err != nil {
		return unavailable
	}
	var out v2.Capability
	m, trouble := c.rp.post(ctx, v2.CapabilityPath, body, &out, "iss", "client_id", "resource", "profile")
	if trouble != nil || len(m) != 4 || out != in || ctx.Err() != nil {
		return unavailable
	}
	return nil
}
