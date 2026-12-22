// Package v2 contains mandatory delegation checks. These are deliberately
// separate from v1 access-status, whose receivers ignore optional extensions.
package v2

import "github.com/zivenyang/oiam/internal/v1"

const (
	CapabilityPath = "/internal/v2/delegation-capabilities"
	KeysPath       = "/internal/v2/delegation-jwks"
	AccessPath     = "/internal/v2/access-status"
	Profile        = "yaji-read-v2"
)

type Capability struct {
	Iss      string `json:"iss"`
	ClientID string `json:"client_id"`
	Resource string `json:"resource"`
	Profile  string `json:"profile"`
}

type AccessRequest struct {
	v1.AccessRequest
	v1.Target
	AssertionJTI string `json:"assertion_jti"`
	Stage        string `json:"stage"`
}

type AccessResponse struct {
	*AccessRequest
	Active    bool  `json:"active"`
	CheckedAt int64 `json:"checked_at"`
	ExpiresAt int64 `json:"expires_at,omitempty"`
}
