package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"time"

	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v3"
)

type WriteAPI interface {
	BeginReview(context.Context, v3.ContextRequest) (v3.Review, error)
	ReviewStatus(context.Context, v3.ReviewRequest) (v3.ReviewResponse, error)
	DelegateWrite(context.Context, v3.Request, string) (v3.Delegation, error)
	WriteStatus(context.Context, v3.AccessRequest) (v3.AccessResponse, error)
}

// In addition to rejecting unknown and duplicate members, require an exact
// round trip. Optional members cannot be supplied as null, empty or zero.
func closedWrite(r io.Reader, dst any) bool {
	b, err := io.ReadAll(io.LimitReader(r, v1.MaxJSONBytes+1))
	if err != nil || len(b) > v1.MaxJSONBytes || jsonv2.Unmarshal(b, dst, jsonv2.RejectUnknownMembers(true)) != nil {
		return false
	}
	encoded, err := json.Marshal(dst)
	original, typed := jsontext.Value(b), jsontext.Value(encoded)
	return err == nil && original.Canonicalize() == nil && typed.Canonicalize() == nil && bytes.Equal(original, typed)
}

func dispatchWrite(ctx context.Context, r *http.Request, peer string, api WriteAPI) (any, error) {
	if r.Header.Values("Cookie") != nil || r.Header.Values("Authorization") != nil {
		return nil, v1.ErrInvalid
	}
	gateway := r.URL.Path == v3.ContextPath || r.URL.Path == v3.DelegationPath
	if (gateway && peer != v1.Gateway) || (!gateway && peer != yaji) {
		return nil, v1.ErrForbidden
	}
	switch r.URL.Path {
	case v3.ContextPath:
		var q v3.ContextRequest
		if !closedWrite(r.Body, &q) || !q.Interaction.Valid() || !q.Root() || q.Resource == "" || q.ClientID == "" {
			return nil, v1.ErrInvalid
		}
		return api.BeginReview(ctx, q)
	case v3.ReviewPath:
		var q v3.ReviewRequest
		if !closedWrite(r.Body, &q) || !v1.ValidJWTID(q.DecisionID) || !q.Root() {
			return nil, v1.ErrInvalid
		}
		return api.ReviewStatus(ctx, q)
	case v3.DelegationPath:
		key := identifier(r.Header, "Idempotency-Key")
		var q v3.Request
		if key == "" || !closedWrite(r.Body, &q) || !q.Interaction.Valid() || !q.Binding.Valid() || key == q.Constraints.Key {
			return nil, v1.ErrInvalid
		}
		return api.DelegateWrite(ctx, q, key)
	case v3.AccessPath:
		var q v3.AccessRequest
		if !closedWrite(r.Body, &q) || !validDelegationStatus(q.AccessRequest) || !v1.ValidJWTID(q.AssertionJTI) || !v3.Positive(q.SubjectVersion) || !v3.Positive(q.PolicyVersion) || !q.Binding.Valid() {
			return nil, v1.ErrInvalid
		}
		return api.WriteStatus(ctx, q)
	}
	return nil, v1.ErrForbidden
}

func (c *Client) CheckWrite(ctx context.Context, in v3.Capability) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	b, err := json.Marshal(in)
	if err != nil {
		return unavailable
	}
	var out v3.Capability
	fields, trouble := c.rp.post(ctx, v3.CapabilityPath, b, &out, "iss", "client_id", "resource", "profile", "operation", "scope")
	if trouble != nil || len(fields) != 6 || out != in || ctx.Err() != nil {
		return unavailable
	}
	return nil
}

func (c *Client) CheckDecision(ctx context.Context, in v3.Decision) (int64, error) {
	checked, err := c.auth.approval(ctx, v3.DecisionPath, in)
	if err == nil && checked >= in.Deadline {
		return 0, v1.ErrExpired
	}
	return checked, err
}

func (c *Client) CheckReceipt(ctx context.Context, in v3.Receipt) error {
	_, err := c.rp.approval(ctx, v3.ReceiptPath, in)
	return err
}

func (p peer) approval(ctx context.Context, path string, in any) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	b, err := json.Marshal(in)
	if err != nil {
		return 0, unavailable
	}
	var out struct {
		Active    bool   `json:"active"`
		CheckedAt int64  `json:"checked_at"`
		Hash      string `json:"request_hash"`
	}
	start := time.Now().Unix()
	fields, trouble := p.post(ctx, path, b, &out, "active", "checked_at", "request_hash")
	if trouble != nil || !fields.has("active") || !fresh(out.CheckedAt, start) || ctx.Err() != nil {
		return 0, unavailable
	}
	if !out.Active && len(fields) == 2 {
		return out.CheckedAt, v1.ErrDenied
	}
	if !out.Active || len(fields) != 3 || out.Hash == "" || out.Hash != v3.Hash(in) {
		return 0, unavailable
	}
	return out.CheckedAt, nil
}
