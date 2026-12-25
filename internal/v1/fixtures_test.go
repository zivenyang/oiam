package v1

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"os"
	"testing"
)

type example[In, Out any] struct {
	Headers  map[string]string `json:"headers,omitempty"`
	Request  In                `json:"request"`
	Response Out               `json:"response"`
}

func TestM2Examples(t *testing.T) {
	var f struct {
		Headers  map[string]string                         `json:"headers"`
		Confirm  example[map[string]string, Completion]    `json:"confirm"`
		Session  example[map[string]string, Session]       `json:"session-status"`
		Subject  example[map[string]string, Subject]       `json:"subject-status"`
		Access   [2]example[AccessRequest, AccessResponse] `json:"access-status"`
		Inactive AccessResponse                            `json:"inactive"`
		Events   [3]Event                                  `json:"events"`
		Receipt  Receipt                                   `json:"receipt"`
		Error    map[string]string                         `json:"error"`
	}
	raw, err := os.ReadFile("../../contracts/m2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonv2.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	// Round-trip with the production encoder to distinguish absent optional
	// fields from explicit nulls, empty strings and zero versions.
	encoded, err := json.Marshal(f)
	want, got := jsontext.Value(raw), jsontext.Value(encoded)
	if err != nil || want.Canonicalize() != nil || got.Canonicalize() != nil || !bytes.Equal(want, got) {
		t.Fatal("examples differ from wire types")
	}
	if f.Headers["Content-Type"] != "application/json" || f.Headers["X-Request-ID"] == "" ||
		f.Error["request_id"] != f.Headers["X-Request-ID"] || f.Error["error"] != "temporarily_unavailable" ||
		f.Confirm.Headers["Idempotency-Key"] == "" || f.Confirm.Request["transaction_id"] == "" {
		t.Fatal("missing request headers, transaction or error correlation")
	}
	c, s, u := f.Confirm.Response, f.Session.Response, f.Subject.Response
	if !s.Active || s.LoginSID == "" || s.LoginSID != f.Confirm.Request["login_sid"] || s.LoginSID != f.Session.Request["login_sid"] ||
		!ValidUUID(s.Sub) || s.SubjectVersion < 1 || s.AuthTime <= 0 || s.AuthTime > s.CheckedAt ||
		(s.Method != "local" && s.Method != "ldap" && s.Method != "unigate") ||
		c.CompletionCode == "" || c.ExpiresAt <= s.CheckedAt || c.ExpiresAt > min(s.ExpiresAt, s.CheckedAt+60) {
		t.Fatal("inconsistent login or completion")
	}
	if !u.Active || u.Status != "active" || u.Sub != s.Sub || u.Sub != f.Subject.Request["sub"] ||
		u.SubjectVersion != s.SubjectVersion || u.CheckedAt <= 0 || f.Inactive.CheckedAt <= 0 ||
		f.Inactive != (AccessResponse{CheckedAt: f.Inactive.CheckedAt}) {
		t.Fatal("invalid subject or inactive response")
	}
	web := f.Access[0].Response
	if web.PlatformSID == "" || web.PlatformSID == s.LoginSID || web.PolicyVersion < 1 ||
		web.ExpiresAt <= web.CheckedAt || web.ExpiresAt > s.ExpiresAt || web.CheckedAt > s.CheckedAt {
		t.Fatal("invalid platform session")
	}
	for i, mode := range []string{"session", "subject"} {
		req, res := f.Access[i].Request, f.Access[i].Response
		if req.Mode != mode || req.ApplicationID != "yaji" || req.Sub != s.Sub || req.Iss != "https://issuer.example.test" ||
			!res.Active || res.Mode != mode || res.ApplicationID != req.ApplicationID || res.Sub != req.Sub || res.Iss != req.Iss ||
			res.SubjectVersion != s.SubjectVersion || res.PolicyVersion != web.PolicyVersion || res.CheckedAt <= 0 ||
			(i == 0 && (req.PlatformSID != web.PlatformSID || req.SubjectVersion != 0 || req.PolicyVersion != 0)) ||
			(i == 1 && (req.PlatformSID != "" || res.PlatformSID != "" || res.ExpiresAt != 0 || res.CheckedAt > u.CheckedAt ||
				req.SubjectVersion != res.SubjectVersion || req.PolicyVersion != res.PolicyVersion)) {
			t.Fatalf("inconsistent %s access example", mode)
		}
	}
	seen := map[string]bool{}
	for i, e := range f.Events {
		if e.Valid(true) != (i != 1) || e.Valid(false) != (i != 0) || e.Iss != web.Iss || e.Sub != s.Sub || seen[e.EventID] ||
			(i < 2 && e.SubjectVersion != s.SubjectVersion) || (i == 2 && e.SubjectVersion <= s.SubjectVersion) {
			t.Fatalf("invalid event direction, identity or version at index %d", i)
		}
		seen[e.EventID] = true
	}
	if f.Events[0].LoginSID != s.LoginSID || f.Events[1].PlatformSID != web.PlatformSID ||
		f.Receipt.EventID != f.Events[0].EventID || f.Receipt.Result != "applied" {
		t.Fatal("mismatched revocation or receipt")
	}
}
