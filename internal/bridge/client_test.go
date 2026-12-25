package bridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/v1"
)

func TestAuthority(t *testing.T) {
	cfg, cert := certificates(t)
	tlsConfig := cfg.TLS.Clone()
	tlsConfig.Certificates = []tls.Certificate{cert("ai-cloud-auth")}
	tlsConfig.VerifyConnection = verifyPeer(self)
	var attempts atomic.Int32
	cfg.Client.auth.origin = secureServer(t, tlsConfig, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !jsonHeader(r.Header) || identifier(r.Header, "X-Request-ID") == "" {
			t.Error("missing required headers")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now().Unix()
		var in map[string]string
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in) != 1 {
			t.Error("invalid status request")
			return
		}
		switch r.URL.Path {
		case prefix + "session-status":
			sid := in["login_sid"]
			s := v1.Session{Active: true, LoginSID: sid, Sub: testSub, AuthTime: now - 30, ExpiresAt: now + 60, Method: "ldap", CheckedAt: now, SubjectVersion: 3}
			switch sid {
			case "retry":
				if attempts.Add(1) == 1 {
					w.WriteHeader(503)
					return
				}
			case "overloaded":
				attempts.Add(1)
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(429)
				return
			case "redirect":
				w.Header().Set("Location", prefix+"unexpected")
				w.WriteHeader(307)
				return
			case "timeout":
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
				}
				return
			case "inactive":
				s = v1.Session{CheckedAt: now}
			case "method":
				s.Method = "unknown"
			case "version":
				s.SubjectVersion = 0
			case "old":
				s.CheckedAt = now - 20
			case "future":
				s.CheckedAt = now + 30
			case "fresh-login":
				s.AuthTime, s.CheckedAt = now+2, now+2
			case "expired":
				s.ExpiresAt = now
			case "wrong":
				s.LoginSID = "different"
			case "null", "missing", "duplicate":
				raw := map[string]string{"null": `"active":null,`, "missing": "", "duplicate": `"active":true,"active":false,`}[sid]
				fmt.Fprintf(w, `{%s"checked_at":%d}`, raw, now)
				return
			}
			_ = json.NewEncoder(w).Encode(s)
		case prefix + "subject-status":
			s := v1.Subject{Sub: testSub, Status: "suspended", SubjectVersion: 4, CheckedAt: now}
			if in["sub"] == "invalid" {
				s.Active = true
			}
			_ = json.NewEncoder(w).Encode(s)
		default:
			t.Error("unexpected redirect")
		}
	}))
	client := cfg.Client
	if s, err := client.Session(t.Context(), "retry"); err != nil || !s.Active || s.Sub != testSub || attempts.Load() != 2 {
		t.Fatal("read retry failed")
	}
	if s, err := client.Session(t.Context(), "inactive"); err != nil || s.Active {
		t.Fatal("inactive session not recognized")
	}
	if s, err := client.Session(t.Context(), "fresh-login"); err != nil || !s.Active || s.CheckedAt != s.AuthTime {
		t.Fatal("lost the authority clock during a fresh login")
	}
	for _, ref := range []string{"overloaded", "redirect", "method", "version", "old", "future", "expired", "wrong", "null", "missing", "duplicate"} {
		if s, err := client.Session(t.Context(), ref); err == nil || s.Active {
			t.Errorf("invalid status accepted for %s", ref)
		}
	}
	if attempts.Load() != 3 {
		t.Error("retried before Retry-After")
	}
	if s, err := client.Subject(t.Context(), testSub); err != nil || s.Active || s.Status != "suspended" {
		t.Error("suspension not recognized")
	}
	if _, err := client.Subject(t.Context(), "invalid"); err == nil {
		t.Error("invalid subject accepted")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := client.Session(ctx, "timeout"); err == nil || ctx.Err() == nil {
		t.Error("caller deadline not respected")
	}
}

func TestSubjectRetryClassification(t *testing.T) {
	cfg, cert := certificates(t)
	tlsConfig := cfg.TLS.Clone()
	tlsConfig.Certificates = []tls.Certificate{cert("ai-cloud-auth")}
	tlsConfig.VerifyConnection = verifyPeer(self)
	for _, tc := range []struct {
		name     string
		code     int
		attempts int32
		want     v1.DeliveryError
	}{
		{"limited", 429, 1, v1.DeliveryError{RetryAfter: 120 * time.Second}},
		{"forbidden", 403, 1, v1.DeliveryError{Permanent: true}},
		{"limited after retry", 503, 2, v1.DeliveryError{RetryAfter: 120 * time.Second}},
		{"truncated response", 200, 2, v1.DeliveryError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			cfg.Client.auth.origin = secureServer(t, tlsConfig, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if tc.code == 200 {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Length", "64")
					_, _ = io.WriteString(w, `{"active":`)
					return
				}
				if n < tc.attempts {
					w.WriteHeader(503)
					return
				}
				if tc.want.RetryAfter > 0 {
					w.Header().Set("Retry-After", "120")
				}
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, "private diagnostic")
			}))
			subject, err := cfg.Client.Subject(t.Context(), testSub)
			var failure *v1.DeliveryError
			if subject.Active || !errors.As(err, &failure) || *failure != tc.want || calls.Load() != tc.attempts {
				t.Fatal("subject query lost error classification or retried beyond the budget")
			}
			out := httptest.NewRecorder()
			writeError(out, "trace", err)
			if out.Code != 503 || strings.TrimSpace(out.Body.String()) != `{"error":"temporarily_unavailable","request_id":"trace"}` {
				t.Fatal("exposed upstream failure details")
			}
		})
	}
}

func TestDelivery(t *testing.T) {
	cfg, cert := certificates(t)
	tlsConfig := cfg.TLS.Clone()
	tlsConfig.Certificates = []tls.Certificate{cert("yaji")}
	tlsConfig.VerifyConnection = verifyPeer(self)
	cfg.Client.rp.origin = secureServer(t, tlsConfig, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != eventPath || !jsonHeader(r.Header) || caller(r.TLS) != self {
			t.Error("wrong outbound route")
		}
		raw, err := io.ReadAll(r.Body)
		var event v1.Event
		if err != nil || strings.Contains(string(raw), "login_sid") || json.Unmarshal(raw, &event) != nil || !event.Valid(false) {
			t.Error("bad event")
		}
		w.Header().Set("Content-Type", "application/json")
		receipt := v1.Receipt{EventID: event.EventID, Result: "applied"}
		switch event.EventID {
		case "failed":
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(503)
			return
		case "conflict":
			w.WriteHeader(409)
			_, _ = io.WriteString(w, "private diagnostic")
			return
		case "other":
			receipt.EventID = "wrong"
		case "bad":
			receipt.Result = "unknown"
		}
		_ = json.NewEncoder(w).Encode(receipt)
	}))
	for _, id := range []string{"ok", "failed", "conflict", "other", "bad"} {
		event := v1.Event{EventID: id, Type: "session.revoked", OccurredAt: time.Now().Unix(), Iss: "https://issuer.example.test",
			Sub: testSub, SubjectVersion: 5, PlatformSID: "platform", Reason: "switch"}
		err := cfg.Client.Deliver(t.Context(), event)
		if id == "ok" && err == nil {
			continue
		}
		var de *v1.DeliveryError
		if id == "ok" || !errors.As(err, &de) || de.Permanent != (id == "conflict") || strings.Contains(err.Error(), "private") ||
			(id == "failed" && de.RetryAfter != time.Minute) {
			t.Errorf("unexpected event result %s", id)
		}
	}
}
