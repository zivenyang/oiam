package v1

import (
	"regexp"
	"strings"
)

const (
	Gateway          = "spiffe://oiam.local/ai-cloud-yaji"
	DelegationPath   = "/internal/v1/delegations"
	DelegationClient = "ai-cloud-yaji"
)

// JWT identifiers encode at least 128 random bits. The v2 lookup reference
// separately accepts the broader v1 identifier range for negative lookups.
var jwtID = regexp.MustCompile("^[A-Za-z0-9._~-]{22,128}$")

func ValidJWTID(id string) bool { return jwtID.MatchString(id) }

type Target struct {
	ClientID string `json:"client_id"`
	Resource string `json:"resource"`
	Purpose  string `json:"purpose"`
	Scope    string `json:"scope"`
}

func ReadTarget(origin string) Target {
	return Target{ClientID: DelegationClient, Resource: origin + "/mcp", Purpose: "read", Scope: "yaji:read"}
}

type DelegationRequest struct {
	LoginSID       string `json:"login_sid"`
	WorkspaceID    string `json:"workspace_id"`
	ConversationID string `json:"conversation_id"`
	TurnID         string `json:"turn_id"`
	Target
}

func (in DelegationRequest) Valid() bool {
	for _, value := range []string{in.LoginSID, in.WorkspaceID, in.ConversationID, in.TurnID, in.ClientID, in.Resource, in.Purpose, in.Scope} {
		if value == "" || strings.TrimSpace(value) != value || strings.ContainsRune(value, 0) {
			return false
		}
	}
	return true
}

type Delegation struct {
	Assertion      string `json:"assertion"`
	ExpiresAt      int64  `json:"expires_at"`
	PlatformSID    string `json:"platform_sid"`
	SubjectVersion int64  `json:"subject_version"`
	PolicyVersion  int64  `json:"policy_version"`
}

type AssertionClaims struct {
	Iss            string `json:"iss"`
	Sub            string `json:"sub"`
	Aud            string `json:"aud"`
	Iat            int64  `json:"iat"`
	Exp            int64  `json:"exp"`
	JTI            string `json:"jti"`
	PlatformSID    string `json:"platform_sid"`
	SubjectVersion int64  `json:"subject_version"`
	PolicyVersion  int64  `json:"policy_version"`
	Target
}
