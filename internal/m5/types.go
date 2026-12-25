// Package m5 contains the m5-read-1 wire vocabulary. Business adapters
// declare supported profile/scope pairs independently of the grant engine.
package m5

import (
	"regexp"
	"strings"

	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/v1"
)

const (
	Version  = "m5-read-1"
	Prefix   = "/internal/m5/"
	Gateway  = "spiffe://oiam.local/m5/client/"
	Resource = "spiffe://oiam.local/m5/resource/"
)

var name = regexp.MustCompile("^[a-z][a-z0-9.-]{0,62}$")
var scope = regexp.MustCompile("^[a-z][a-z0-9.:-]{0,62}$")

func Name(s string) bool       { return name.MatchString(s) }
func ValidScope(s string) bool { return scope.MatchString(s) }

type Stream struct {
	Version  string `json:"version"`
	Mode     string `json:"mode"`
	Iss      string `json:"iss"`
	Instance string `json:"instance_id"`
	Resource string `json:"resource"`
}

func (s Stream) Valid() bool {
	return s.Version == Version && s.Mode == "central" && Name(s.Instance) && config.ValidIssuer(s.Iss) && strings.HasSuffix(s.Resource, "/mcp") && config.ValidIssuer(strings.TrimSuffix(s.Resource, "/mcp"))
}

type Target struct {
	Stream
	Client  string `json:"client_id"`
	Profile string `json:"profile"`
	Scope   string `json:"scope"`
}

func (t Target) Valid() bool {
	return t.Stream.Valid() && Name(t.Client) && Name(t.Profile) && ValidScope(t.Scope)
}

type Context struct {
	Target
	Interaction string `json:"interaction_id"`
	Login       string `json:"login_sid"`
}
type Code struct {
	Code    string `json:"context_code"`
	Expires int64  `json:"expires_at"`
}
type Request struct {
	Target
	Interaction string `json:"interaction_id"`
	Code        string `json:"context_code"`
}
type Issued struct {
	Assertion string `json:"assertion"`
	Expires   int64  `json:"expires_at"`
	JTI       string `json:"jti"`
}
type Claims struct {
	Target
	Sub string `json:"sub"`
	JTI string `json:"jti"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Aud string `json:"aud"`
}
type Status struct {
	Stage  string `json:"stage"`
	Claims Claims `json:"claims"`
}

func (s Status) Valid() bool {
	u := s.Claims
	return (s.Stage == "exchange" || s.Stage == "use") && u.Valid() && v1.ValidUUID(u.Sub) && v1.ValidJWTID(u.JTI) && u.Aud != "" && u.Iat > 0 && u.Exp > u.Iat && u.Exp <= u.Iat+60 && u.Exp < 1<<53
}

type Answer struct {
	*Status
	Active  bool  `json:"active"`
	Checked int64 `json:"checked_at"`
	Expires int64 `json:"expires_at,omitempty"`
}
type Event struct {
	Stream
	Seq  int64  `json:"seq"`
	ID   string `json:"event_id"`
	Type string `json:"type"`
	JTI  string `json:"jti"`
}
type Receipt struct {
	ID     string `json:"event_id"`
	Seq    int64  `json:"seq"`
	Result string `json:"result"`
}
type Reconcile struct {
	Stream
	After *int64 `json:"after_seq"`
}
type Head struct {
	Reconcile
	Head int64 `json:"head_seq"`
}
