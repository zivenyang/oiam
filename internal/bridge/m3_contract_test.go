package bridge

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v2"
)

const exampleOrigin = "https://rp.example.test"

// The RP-only fields are tested against the static registration. The real
// daemon has no OAuth token endpoint for these proofs and cannot mint MCP tokens.
type exchangeForm struct {
	GrantType       string `json:"grant_type"`
	Assertion       string `json:"assertion"`
	ClientID        string `json:"client_id"`
	Resource        string `json:"resource"`
	Scope           string `json:"scope"`
	ClientType      string `json:"client_assertion_type"`
	ClientAssertion string `json:"client_assertion"`
}

type proofHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type clientClaims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	JTI string `json:"jti"`
}

// Apply each mutation independently to the positive example. Reuse production
// wire decoders, including rejection of unknown fields and array audiences.
func TestM3Examples(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/m3.json")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := jsonv2.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	lookup := func(path string) map[string]any {
		m := root
		for part := range strings.SplitSeq(path, ".") {
			m = m[part].(map[string]any)
		}
		return m
	}
	read := func(path string, dst any) {
		t.Helper()
		if !exactObject(bytes.NewReader(encode(lookup(path))), dst) {
			t.Fatalf("invalid example %s", path)
		}
	}
	var d v1.Delegation
	read("delegations.response", &d)
	var a v1.AssertionClaims
	read("assertion.claims", &a)
	var c clientClaims
	read("client_assertion.claims", &c)
	var q v2.AccessRequest
	read("access-status.request", &q)
	var status, off v2.AccessResponse
	read("access-status.response", &status)
	read("inactive", &off)
	var cap v2.Capability
	read("delegation-capabilities.request", &cap)
	target := v1.ReadTarget(exampleOrigin)
	var baseline struct {
		Session struct {
			Response v1.Session `json:"response"`
		} `json:"session-status"`
	}
	m2, err := os.ReadFile("../../contracts/m2.json")
	if err != nil || json.Unmarshal(m2, &baseline) != nil {
		t.Fatal("missing M2 baseline")
	}
	session := baseline.Session.Response
	if lookup("delegations.request")["login_sid"] != session.LoginSID || session.Sub != a.Sub || session.SubjectVersion != a.SubjectVersion || status.ExpiresAt > session.ExpiresAt || status.CheckedAt != session.CheckedAt {
		t.Fatal("M3 identity or time differs from M2")
	}
	headers := lookup("headers")
	if root["gateway"] != v1.Gateway || headers["Content-Type"] != "application/json" || !headerID.MatchString(headers["X-Request-ID"].(string)) || !headerID.MatchString(headers["Idempotency-Key"].(string)) ||
		cap != (v2.Capability{Iss: "https://issuer.example.test", ClientID: target.ClientID, Resource: target.Resource, Profile: v2.Profile}) ||
		a.Iss != cap.Iss || a.PlatformSID != d.PlatformSID || a.Exp != d.ExpiresAt || d.Assertion == "" || a.SubjectVersion != d.SubjectVersion || a.PolicyVersion != d.PolicyVersion ||
		a.JTI == c.JTI || lookup("assertion.header")["kid"] == lookup("client_assertion.header")["kid"] ||
		q.Iss != a.Iss || q.Sub != a.Sub || q.Target != target || q.ApplicationID != "yaji" || q.SubjectVersion != a.SubjectVersion || q.PolicyVersion != a.PolicyVersion || q.PlatformSID != d.PlatformSID || q.AssertionJTI != a.JTI ||
		!status.Active || q.Stage != "exchange" || status.AccessRequest == nil || *status.AccessRequest != q || status.ExpiresAt < a.Exp || status.CheckedAt != a.Iat || off.CheckedAt <= 0 || off != (v2.AccessResponse{CheckedAt: off.CheckedAt}) {
		t.Fatal("inconsistent M3 bindings")
	}
	var token struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Scope       string `json:"scope"`
		Resource    string `json:"resource"`
		MemberID    string `json:"member_id"`
	}
	read("exchange.response", &token)
	if token.AccessToken == "" || token.TokenType != "Bearer" || token.MemberID == "" || token.Resource != target.Resource || token.Scope != target.Scope || token.ExpiresIn <= 0 || token.ExpiresIn > min(int64(300), status.ExpiresAt-status.CheckedAt) {
		t.Fatal("invalid token example")
	}
	live := func(iat, exp int64) bool {
		return iat <= status.CheckedAt+2 && exp > max(iat, status.CheckedAt) && exp <= iat+60
	}
	evaluate := func(path string, body []byte) (int, string) {
		decode := func(dst any) bool { return exactObject(bytes.NewReader(body), dst) }
		switch path {
		case "delegations.request":
			var in v1.DelegationRequest
			if !decode(&in) || !in.Valid() {
				return 400, "invalid_request"
			}
			if in.Target != target {
				return 403, "forbidden"
			}
		case "delegation-capabilities.response":
			var echo v2.Capability
			if !decode(&echo) || echo != cap {
				return 503, "temporarily_unavailable"
			}
		case "assertion.header", "client_assertion.header":
			var h proofHeader
			if !decode(&h) || h.Alg != "RS256" || h.Typ != "JWT" || h.Kid == "" {
				if path == "client_assertion.header" {
					return 400, "invalid_client"
				}
				return 400, "invalid_grant"
			}
		case "assertion.claims":
			var u v1.AssertionClaims
			if !decode(&u) || u.Target != target || u.Aud != exampleOrigin+"/oauth/token" || !live(u.Iat, u.Exp) || !v1.ValidJWTID(u.JTI) || u.Iss != q.Iss || u.Sub != q.Sub || u.SubjectVersion != q.SubjectVersion || u.PolicyVersion != q.PolicyVersion || u.PlatformSID != q.PlatformSID {
				return 400, "invalid_grant"
			}
		case "client_assertion.claims":
			var client clientClaims
			if !decode(&client) || client.Iss != target.ClientID || client.Sub != target.ClientID || client.Aud != a.Aud || !live(client.Iat, client.Exp) || !v1.ValidJWTID(client.JTI) {
				return 400, "invalid_client"
			}
		case "exchange.request":
			var form exchangeForm
			if !decode(&form) || form.GrantType != "urn:ietf:params:oauth:grant-type:jwt-bearer" || form.Assertion != d.Assertion || form.ClientAssertion == "" || form.ClientAssertion == form.Assertion || form.ClientType != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || form.ClientID != target.ClientID {
				return 400, "invalid_request"
			}
			if form.Scope != target.Scope {
				return 400, "invalid_scope"
			}
			if form.Resource != target.Resource {
				return 400, "invalid_target"
			}
		case "access-status.request", "use":
			var in v2.AccessRequest
			if !decode(&in) || !validDelegationStatus(in) {
				return 400, "invalid_request"
			}
			want := q
			want.Stage = "exchange"
			if path == "use" {
				want.Stage = "use"
			}
			if in != want {
				return 200, "inactive"
			}
		default:
			t.Fatalf("unknown example %s", path)
		}
		return 200, ""
	}
	covered := map[string]bool{}
	for i, item := range root["negative"].([]any) {
		tc := item.(map[string]any)
		path := tc["target"].(string)
		m := lookup(path)
		if _, code := evaluate(path, encode(m)); code != "" {
			t.Fatalf("positive %s: %s", path, code)
		}
		patched := map[string]any{}
		for k, v := range m {
			patched[k] = v
		}
		for k, v := range tc["patch"].(map[string]any) {
			if v == nil {
				delete(patched, k)
			} else {
				patched[k] = v
			}
		}
		httpStatus, code := evaluate(path, encode(patched))
		if code == "" || code != tc["error"] || float64(httpStatus) != tc["status"] {
			t.Fatalf("negative case %d got %d %q", i, httpStatus, code)
		}
		covered[path] = true
	}
	if len(covered) != 9 {
		t.Fatal("missing positive/negative coverage")
	}
	problems := root["errors"].([]any)
	if len(problems) != 5 {
		t.Fatal("missing errors")
	}
	for i, e := range []error{v1.ErrUsed, v1.ErrConflict, v1.ErrLogin, v1.ErrDenied, unavailable} {
		w := httptest.NewRecorder()
		writeError(w, headers["X-Request-ID"].(string), e)
		var body map[string]any
		example := problems[i].(map[string]any)
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || !reflect.DeepEqual(body, example["response"]) || float64(w.Code) != example["status"] {
			t.Fatal("incorrect error envelope")
		}
	}
}

func TestM3JWTIDBounds(t *testing.T) {
	for _, n := range []int{0, 1, 21, 22, 128, 129} {
		id := strings.Repeat("a", n)
		if v1.ValidJWTID(id) != (n >= 22 && n <= 128) {
			t.Errorf("unexpected JWT ID decision at length %d", n)
		}
		if headerID.MatchString(id) != (n >= 1 && n <= 128) {
			t.Errorf("changed v2 lookup identifier bounds at length %d", n)
		}
	}
	if v1.ValidJWTID(strings.Repeat("a", 22) + "/") {
		t.Error("accepted reserved character in JWT ID")
	}
}
