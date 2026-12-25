// Package v1 contains the wire types shared by the two authenticated hops.
// All times are integer Unix seconds. Optional versions are absent at zero.
package v1

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// MaxJSONBytes is the complete body limit on both internal protocol versions.
const MaxJSONBytes = 16 << 10

// ClockSkewSeconds is the maximum clock difference between services.
const ClockSkewSeconds = 2

var (
	ErrInvalid   = errors.New("invalid_request")
	ErrForbidden = errors.New("forbidden")
	ErrDenied    = errors.New("access_denied")
	ErrLogin     = errors.New("login_required")
	ErrUsed      = errors.New("already_used")
	ErrConflict  = errors.New("idempotency_conflict")
	ErrExpired   = errors.New("expired")
)

type DeliveryError struct {
	Permanent  bool
	RetryAfter time.Duration
}

func (*DeliveryError) Error() string { return "delivery failed" }

type Completion struct {
	CompletionCode string `json:"completion_code"`
	ExpiresAt      int64  `json:"expires_at"`
}
type Session struct {
	Active         bool   `json:"active"`
	LoginSID       string `json:"login_sid,omitempty"`
	Sub            string `json:"sub,omitempty"`
	AuthTime       int64  `json:"auth_time,omitempty"`
	Method         string `json:"method,omitempty"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	SubjectVersion int64  `json:"subject_version,omitempty"`
	CheckedAt      int64  `json:"checked_at"`
}

// ValidTimes compares timestamps from an active login against the original
// authority clock. Expiration is exclusive on both clocks, without grace.
func (s Session) ValidTimes(now int64) bool {
	return s.AuthTime > 0 && s.AuthTime <= s.CheckedAt && s.CheckedAt <= now+ClockSkewSeconds &&
		s.ExpiresAt > max(now, s.CheckedAt)
}

type Subject struct {
	Active         bool   `json:"active"`
	Sub            string `json:"sub,omitempty"`
	Status         string `json:"status,omitempty"`
	SubjectVersion int64  `json:"subject_version,omitempty"`
	CheckedAt      int64  `json:"checked_at"`
}
type AccessRequest struct {
	Iss            string `json:"iss"`
	Sub            string `json:"sub"`
	ApplicationID  string `json:"application_id"`
	Mode           string `json:"mode"`
	PlatformSID    string `json:"platform_sid,omitempty"`
	SubjectVersion int64  `json:"subject_version,omitempty"`
	PolicyVersion  int64  `json:"policy_version,omitempty"`
}
type AccessResponse struct {
	Active         bool   `json:"active"`
	Iss            string `json:"iss,omitempty"`
	Sub            string `json:"sub,omitempty"`
	ApplicationID  string `json:"application_id,omitempty"`
	Mode           string `json:"mode,omitempty"`
	PlatformSID    string `json:"platform_sid,omitempty"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	SubjectVersion int64  `json:"subject_version,omitempty"`
	PolicyVersion  int64  `json:"policy_version,omitempty"`
	CheckedAt      int64  `json:"checked_at"`
}
type Event struct {
	EventID        string `json:"event_id"`
	Type           string `json:"type"`
	OccurredAt     int64  `json:"occurred_at"`
	Iss            string `json:"iss"`
	Sub            string `json:"sub"`
	SubjectVersion int64  `json:"subject_version"`
	LoginSID       string `json:"login_sid,omitempty"`
	PlatformSID    string `json:"platform_sid,omitempty"`
	Status         string `json:"status,omitempty"`
	Reason         string `json:"reason"`
}
type Receipt struct {
	EventID string `json:"event_id"`
	Result  string `json:"result"`
}

var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func ValidUUID(s string) bool {
	return uuid.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

func (e Event) Valid(inbound bool) bool {
	if strings.TrimSpace(e.EventID) == "" || e.Iss == "" || e.OccurredAt <= 0 || !ValidUUID(e.Sub) || e.SubjectVersion < 1 {
		return false
	}
	switch e.Type {
	case "login.revoked":
		return inbound && strings.TrimSpace(e.LoginSID) != "" && e.PlatformSID == "" && e.Status == "" && (e.Reason == "logout" || e.Reason == "switch")
	case "session.revoked":
		return !inbound && e.LoginSID == "" && e.PlatformSID != "" && e.Status == "" && (e.Reason == "logout" || e.Reason == "switch" || e.Reason == "revoked")
	case "subject.changed":
		if e.LoginSID != "" || e.PlatformSID != "" {
			return false
		}
		switch e.Reason {
		case "suspended", "deleted":
			return e.Status == e.Reason
		case "reactivated":
			return e.Status == "active"
		case "password_changed", "password_reset":
			return e.Status == "active" || e.Status == "suspended"
		}
	}
	return false
}
