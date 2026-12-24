// Package v3 defines the closed reviewed-write protocol.
package v3

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"regexp"
	"strings"

	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
)

const (
	Profile        = "yaji-reviewed-write-v3"
	Purpose        = "reviewed_write"
	ContextPath    = "/internal/v3/review-context"
	FactsPath      = "/internal/v3/review-facts"
	ReviewPath     = "/internal/v3/review-status"
	CapabilityPath = "/internal/v3/delegation-capabilities"
	DecisionPath   = "/internal/v3/decision-status"
	ReceiptPath    = "/internal/v3/review-receipt"
	DelegationPath = "/internal/v3/delegations"
	AccessPath     = "/internal/v3/access-status"
)

type Interaction struct {
	LoginSID       string `json:"login_sid"`
	WorkspaceID    string `json:"workspace_id"`
	ConversationID string `json:"conversation_id"`
	TurnID         string `json:"turn_id"`
}

type Target struct {
	Intent      string `json:"intent,omitempty"`
	WorkID      string `json:"work_id,omitempty"`
	VersionID   string `json:"version_id,omitempty"`
	Visibility  string `json:"visibility,omitempty"`
	IssueID     string `json:"issue_id,omitempty"`
	TopicID     string `json:"topic_id,omitempty"`
	TaskID      string `json:"task_id,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

type Selection struct {
	Operation string `json:"operation"`
	Target    Target `json:"target"`
	Revision  int64  `json:"revision,omitempty"`
}

type Snapshot struct {
	Basis    string `json:"basis"`
	Payload  string `json:"payload"`
	Expected string `json:"expectedSnapshot,omitempty"`
}

type Constraints struct {
	DecisionID string `json:"decision_id"`
	Selection
	Snapshot Snapshot `json:"snapshot"`
	Key      string   `json:"idempotency_key"`
}

type ContextRequest struct {
	Interaction
	ClientID string `json:"client_id"`
	Resource string `json:"resource"`
	Selection
}

type ReviewRequest struct {
	DecisionID string `json:"decision_id"`
	Selection
}

type Actor struct {
	Iss            string `json:"iss"`
	Sub            string `json:"sub"`
	PlatformSID    string `json:"platform_sid"`
	SubjectVersion int64  `json:"subject_version"`
	PolicyVersion  int64  `json:"policy_version"`
}

type Versions struct {
	Generation      int64 `json:"delegation_generation"`
	WriteGeneration int64 `json:"write_generation"`
	Epoch           int64 `json:"write_epoch"`
	Deadline        int64 `json:"decision_expires_at"`
}

type Review struct {
	Actor
	Versions
	DecisionID string `json:"decision_id"`
}

type ReviewResponse struct {
	*Review
	Active    bool  `json:"active"`
	CheckedAt int64 `json:"checked_at"`
}

type Binding struct {
	Versions
	Constraints Constraints `json:"constraints"`
}

type Request struct {
	Interaction
	v1.Target
	Binding
}

// Keep malformed requests out of the durable issuance-key namespace.
// A well-formed but unregistered target is a separate authorization failure.
func (q Request) Valid() bool {
	return q.Interaction.Valid() && q.Binding.Valid() && q.ClientID != "" &&
		q.Resource != "" && q.Scope != "" && q.Purpose != ""
}

type Delegation struct {
	v1.Delegation
	Versions
}

type Claims struct {
	v1.AssertionClaims
	Profile string `json:"profile"`
	Binding
}

type Capability struct {
	v2.Capability
	Operation string `json:"operation"`
	Scope     string `json:"scope"`
}

type Decision struct {
	Actor
	v1.Target
	Binding
	Stage           string `json:"stage"`
	InteractionHash string `json:"interaction_hash"`
}

type Receipt struct {
	Iss         string      `json:"iss"`
	Sub         string      `json:"sub"`
	ClientID    string      `json:"client_id"`
	Resource    string      `json:"resource"`
	PreviousKey string      `json:"previous_key"`
	Constraints Constraints `json:"constraints"`
}

type AccessRequest struct {
	v2.AccessRequest
	Binding
}

type AccessResponse struct {
	*AccessRequest
	Active    bool  `json:"active"`
	CheckedAt int64 `json:"checked_at"`
	ExpiresAt int64 `json:"expires_at,omitempty"`
}

// Hash uses the contract's integer-only canonical subset on typed inputs.
func Hash(value any) string {
	b, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	raw := jsontext.Value(b)
	if raw.Canonicalize() != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

var (
	id    = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")
	hex64 = regexp.MustCompile("^[0-9a-f]{64}$")
)

func Positive(n int64) bool { return n > 0 && n <= 1<<53-1 }

func ref(s, prefix string) bool {
	return strings.HasPrefix(s, prefix) && len(s) > len(prefix) && id.MatchString(s)
}

func (i Interaction) Valid() bool {
	return id.MatchString(i.LoginSID) && id.MatchString(i.WorkspaceID) && id.MatchString(i.ConversationID) && id.MatchString(i.TurnID)
}

func (i Interaction) Hash() string {
	return Hash([]string{i.LoginSID, i.WorkspaceID, i.ConversationID, i.TurnID})
}

func (s Selection) Family() string { f, _, _ := strings.Cut(s.Operation, "."); return f }

func (s Selection) Scope() string {
	if s.Family() == "community" {
		return "yaji:feedback"
	}
	return "yaji:publish"
}

func (s Selection) Impact() bool {
	return strings.HasSuffix(s.Operation, ".advance") || strings.HasSuffix(s.Operation, ".start")
}

// Compare with an exact projection so that an ID valid for another tool
// cannot be smuggled into the selected operation.
func (s Selection) Valid() bool {
	t := s.Target
	pin := Target{WorkID: t.WorkID, VersionID: t.VersionID}
	if s.Operation == "draft.create" {
		return s.Revision == 0 && hex64.MatchString(t.Intent) && t == (Target{Intent: t.Intent})
	}
	if !ref(t.WorkID, "wk_") {
		return false
	}
	if s.Operation == "draft.version" {
		return s.Revision == 0 && hex64.MatchString(t.Intent) && ref(t.OperationID, "op_") && t == (Target{Intent: t.Intent, WorkID: t.WorkID, OperationID: t.OperationID})
	}
	if !ref(t.VersionID, "ver_") {
		return false
	}
	switch s.Operation {
	case "community.issue", "community.comment", "community.topic", "community.reply":
		pin.Visibility = t.Visibility
		if t.Visibility != "public" && t.Visibility != "internal" {
			return false
		}
		switch s.Operation {
		case "community.comment":
			if !ref(t.IssueID, "iss_") {
				return false
			}
			pin.IssueID = t.IssueID
		case "community.reply":
			if !ref(t.TopicID, "top_") {
				return false
			}
			pin.TopicID = t.TopicID
			fallthrough
		case "community.topic":
			if t.Visibility != "public" {
				return false
			}
		}
	case "publish.start", "share.start":
	case "publish.advance", "share.advance", "publish.finish", "share.finish", "publish.cancel", "share.cancel":
		if !Positive(s.Revision) || !ref(t.TaskID, "task_") {
			return false
		}
		pin.TaskID = t.TaskID
		if t.OperationID != "" && s.Impact() && s.Revision == 1 && ref(t.OperationID, "op_") {
			pin.OperationID = t.OperationID
		}
		return pin == t
	default:
		return false
	}
	return s.Revision == 0 && pin == t
}

func (s Selection) Root() bool { return s.Valid() && s.Target.OperationID == "" }

func Key(decision, operation string) string { return "m4-" + Hash([]string{decision, operation}) }

func (c Constraints) Valid() bool {
	s := c.Snapshot
	return c.Selection.Valid() && v1.ValidJWTID(c.DecisionID) && c.Key == Key(c.DecisionID, c.Operation) && hex64.MatchString(s.Basis) && hex64.MatchString(s.Payload) &&
		((c.Impact() && hex64.MatchString(s.Expected)) || (!c.Impact() && s.Expected == ""))
}

// A new work/task ID can only come from the previous committed receipt.
func (c Constraints) Matches(root Selection) bool {
	if c.Target.OperationID == "" {
		return c.Selection == root
	}
	switch c.Operation {
	case "draft.version":
		return root.Operation == "draft.create" && c.Target.Intent == root.Target.Intent
	case "publish.advance", "share.advance":
		return root.Operation == c.Family()+".start" && c.Target.WorkID == root.Target.WorkID && c.Target.VersionID == root.Target.VersionID
	}
	return false
}

func (v Versions) Valid() bool {
	return Positive(v.Generation) && Positive(v.WriteGeneration) && Positive(v.Epoch) && Positive(v.Deadline)
}

func (b Binding) Valid() bool { return b.Versions.Valid() && b.Constraints.Valid() }
