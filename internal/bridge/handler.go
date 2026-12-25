package bridge

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
	"github.com/zivenyang/oiam/internal/v3"
)

const (
	prefix      = "/internal/v1/"
	confirmPath = prefix + "login-transactions/confirm"
	accessPath  = prefix + "access-status"
	eventPath   = prefix + "identity-events"
)

type API interface {
	DelegationAPI
	Confirm(ctx context.Context, transactionID, loginSID, idempotencyKey string) (v1.Completion, error)
	Access(ctx context.Context, in v1.AccessRequest) (v1.AccessResponse, error)
	Receive(ctx context.Context, in v1.Event) (v1.Receipt, error)
}

var headerID = regexp.MustCompile("^[a-zA-Z0-9._~-]{1,128}$")

func identifier(h http.Header, name string) string {
	if len(h.Values(name)) == 1 && headerID.MatchString(h.Get(name)) {
		return h.Get(name)
	}
	return ""
}

func Handler(api API) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		id := identifier(r.Header, "X-Request-ID")
		if id == "" {
			writeError(w, rand.Text(), v1.ErrInvalid)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		out, err := dispatch(ctx, r, api)
		if err != nil {
			writeError(w, id, err)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}

func dispatch(ctx context.Context, r *http.Request, api API) (any, error) {
	peer := caller(r.TLS)
	if r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		len(r.Header.Values("Origin")) != 0 || !jsonHeader(r.Header) {
		return nil, v1.ErrInvalid
	}
	// Route on the exact path without ServeMux's canonicalizing redirects.
	switch r.URL.Path {
	case v3.DelegationPath, v3.ContextPath, v3.ReviewPath, v3.AccessPath:
		return dispatchWrite(ctx, r, peer, api)
	case v1.DelegationPath, v2.KeysPath, v2.AccessPath:
		return dispatchDelegation(ctx, r, peer, api)
	case confirmPath:
		if peer != cloud {
			return nil, v1.ErrForbidden
		}
		var req struct {
			TransactionID string `json:"transaction_id"`
			LoginSID      string `json:"login_sid"`
		}
		key := identifier(r.Header, "Idempotency-Key")
		m := decode(r.Body, &req, "transaction_id", "login_sid")
		if key == "" || m == nil || !headerID.MatchString(req.TransactionID) ||
			strings.TrimSpace(req.LoginSID) == "" || strings.ContainsRune(req.LoginSID, 0) ||
			m.has("sub", "platform_sid", "redirect_uri", "return_url") {
			return nil, v1.ErrInvalid
		}
		return api.Confirm(ctx, req.TransactionID, req.LoginSID, key)
	case accessPath:
		if peer != yaji {
			return nil, v1.ErrForbidden
		}
		var in v1.AccessRequest
		m := decode(r.Body, &in, "iss", "sub", "application_id", "mode", "platform_sid", "subject_version", "policy_version")
		if m == nil || !config.ValidIssuer(in.Iss) || !v1.ValidUUID(in.Sub) || strings.TrimSpace(in.ApplicationID) == "" ||
			(m.has("subject_version") && in.SubjectVersion < 1) || (m.has("policy_version") && in.PolicyVersion < 1) ||
			m.has("login_sid") ||
			!(in.Mode == "session" && strings.TrimSpace(in.PlatformSID) != "" || in.Mode == "subject" && !m.has("platform_sid")) {
			return nil, v1.ErrInvalid
		}
		if in.ApplicationID != "yaji" {
			return nil, v1.ErrForbidden
		}
		return api.Access(ctx, in)
	case eventPath:
		if peer != cloud {
			return nil, v1.ErrForbidden
		}
		var in v1.Event
		m := decode(r.Body, &in, "event_id", "type", "occurred_at", "iss", "sub", "subject_version", "login_sid", "platform_sid", "status", "reason")
		if m == nil || !in.Valid(true) || !config.ValidIssuer(in.Iss) ||
			strings.ContainsRune(in.EventID+in.LoginSID, 0) || m.has("platform_sid") ||
			(in.Type == "subject.changed" && m.has("login_sid")) || (in.Type == "login.revoked" && m.has("status")) {
			return nil, v1.ErrInvalid
		}
		return api.Receive(ctx, in)
	default:
		return nil, v1.ErrForbidden
	}
}

// Return only known codes. Even wrapped application errors can include private
// query details, upstream response bodies or transient credentials.
func writeError(w http.ResponseWriter, id string, err error) {
	for code, status := range map[error]int{
		v1.ErrInvalid: 400, v1.ErrForbidden: 403, v1.ErrDenied: 403, v1.ErrLogin: 403,
		v1.ErrUsed: 409, v1.ErrConflict: 409, v1.ErrExpired: 410,
	} {
		if errors.Is(err, code) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": code.Error(), "request_id": id})
			return
		}
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "temporarily_unavailable", "request_id": id})
}
