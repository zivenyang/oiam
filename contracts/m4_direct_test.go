// Standalone offline transcript test. Copy this file and m4-direct.json together.
// Only the Go standard library is needed. No daemon or product imports.
package contracts_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type record = map[string]any

const directWrite = "yaji-direct-reviewed-write-v1"

func loadWrite(t *testing.T) record {
	t.Helper()
	b, err := os.ReadFile("m4-direct.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc record
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func field(v record, key string) record { return v[key].(record) }

func pick(v record, names string) record {
	r := record{}
	for _, k := range strings.Fields(names) {
		r[k] = v[k]
	}
	return r
}

func merge(parts ...record) record {
	r := record{}
	for _, part := range parts {
		maps.Copy(r, part)
	}
	return r
}

func m4Digest(v any) string {
	raw, err := json.Marshal(v)
	b := jsontext.Value(raw)
	if err != nil || b.Canonicalize() != nil {
		panic("noncanonical fixture")
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func applyWriteCase(t *testing.T, base, changes record) record {
	t.Helper()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var doc record
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for path, value := range changes {
		parts := strings.Split(path, ".")
		var obj any = doc
		for _, k := range parts[:len(parts)-1] {
			if array, ok := obj.([]any); ok {
				index, err := strconv.Atoi(k)
				if err != nil {
					t.Fatal(err)
				}
				obj = array[index]
			} else {
				obj = obj.(record)[k]
			}
		}
		parent, key := obj.(record), parts[len(parts)-1]
		if value == nil {
			delete(parent, key)
		} else {
			parent[key] = value
		}
	}
	return doc
}

var proofID = regexp.MustCompile("^[a-zA-Z0-9._~-]{22,128}$")

// Generic fixture numbers are decoded exactly within the safe integer range.
func seconds(v any) float64 {
	n, ok := v.(float64)
	if !ok || n < 1 || n >= 1<<53 || n != float64(int64(n)) {
		return 0
	}
	return n
}

func validProof(jwt, expected record, kid any, now, limit float64, spent []any) bool {
	c := field(jwt, "claims")
	iat, exp := seconds(c["iat"]), seconds(c["exp"])
	jti, _ := c["jti"].(string)
	return reflect.DeepEqual(jwt["header"], record{"kid": kid, "alg": "RS256", "typ": "JWT"}) &&
		reflect.DeepEqual(c, merge(expected, pick(c, "iat exp jti"))) && proofID.MatchString(jti) &&
		!slices.Contains(spent, any(jti)) && iat > 0 && iat <= now+2 && exp > max(iat, now) && exp <= min(iat+60, limit)
}

// Evaluate the synthetic authorities independently of the case names and verdicts.
func directVerdict(doc record) string {
	const denied, down = "access_denied", "temporarily_unavailable"
	req := func(name string) record { return field(field(doc, name), "request") }
	res := func(name string) record { return field(field(doc, name), "response") }
	equal := reflect.DeepEqual
	reg, rp, s := maps.Clone(field(doc, "cloud")), maps.Clone(field(doc, "yaji")), field(doc, "state")
	delete(reg, "local")
	delete(rp, "local")
	actor, chat := field(s, "actor"), field(s, "interaction")
	origin := reg["as_issuer"].(string)
	if !equal(reg, rp) || reg["profile"] != directWrite || reg["issuer"] != actor["iss"] ||
		reg["purpose"] != "reviewed_write" || reg["client_kid"] == reg["user_kid"] ||
		reg["token_endpoint"] != origin+"/oauth/token" || reg["resource"] != origin+"/mcp" {
		return "forbidden"
	}
	now := seconds(s["now"])
	draft := field(doc, "draft")
	steps := draft["steps"].([]any)
	parent, child := steps[0].(record), steps[1].(record)
	c := field(child, "constraints")
	header, _ := field(doc, "headers")["Idempotency-Key"].(string)
	if header == "" || header == c["idempotency_key"] {
		return "invalid_request"
	}
	if s["issue_key_used"] == true {
		return "already_used"
	}
	if s["available"] != true {
		return down
	}
	if now >= seconds(s["decision_expires_at"]) {
		return "expired"
	}
	for _, k := range strings.Fields("active interactive admitted bound confirmed delegated family_enabled private") {
		if s[k] != true {
			return denied
		}
	}
	if s["withdrawn"] != false || s["blocked"] != false || s["parent_state"] != "committed" ||
		s["versions"] != float64(0) || actor["login_sid"] != chat["login_sid"] || now >= seconds(s["session_expires_at"]) ||
		!slices.Contains(reg["subjects"].([]any), actor["sub"]) || !slices.Contains(reg["methods"].([]any), s["method"]) ||
		!slices.Contains(reg["families"].([]any), any("draft")) {
		return denied
	}

	route := pick(reg, "profile resource client_id")
	gens := pick(s, "generation family_generation issuer_epoch decision_expires_at")
	decision := s["decision_id"]
	review := merge(actor, gens, record{"decision_id": decision})
	root := pick(field(parent, "constraints"), "operation target")
	lookup := merge(route, root, record{"decision_id": decision})
	if !equal(req("review-context"), merge(route, chat, root)) || !equal(res("review-context"), review) ||
		!equal(req("review-status"), lookup) || !equal(req("review-facts"), merge(lookup, record{"kind": "preview"})) ||
		!equal(res("review-facts")["basis"], draft["basis"]) {
		return denied
	}
	user, client := field(doc, "assertion"), field(doc, "client_assertion")
	u, g := field(user, "claims"), field(client, "claims")
	if !equal(res("review-status"), merge(review, record{"active": true, "checked_at": u["iat"]})) {
		return down
	}
	capability := merge(route, pick(actor, "iss"), record{"scope": "yaji:publish", "operation": "draft.version"})
	if !equal(req("delegation-capabilities"), capability) || !equal(res("delegation-capabilities"), capability) {
		return down
	}

	payload := field(draft, "payload")
	work, version := field(payload, "work"), field(payload, "version")
	intent := m4Digest(work)
	snapshot := record{"basis": m4Digest(draft["basis"]), "payload": m4Digest(payload)}
	key := func(op string) string { return "m4-" + m4Digest([]any{decision, op}) }
	previous := field(parent, "receipt")
	pin := record{"intent": intent, "work_id": previous["work_id"], "operation_id": previous["operationId"]}
	constraint := func(op string, target record) record {
		return record{"decision_id": decision, "snapshot": snapshot, "operation": op, "target": target, "idempotency_key": key(op)}
	}
	if !equal(s["approved_snapshot"], snapshot) || !equal(draft["basis"], record{"intent": intent, "visibility": "private"}) ||
		!equal(parent["constraints"], constraint("draft.create", record{"intent": intent})) || !equal(c, constraint("draft.version", pin)) {
		return denied
	}
	receipt := merge(route, pick(actor, "iss sub"), record{"previous_key": key("draft.create"), "constraints": c})
	if !equal(receipt, req("review-receipt")) {
		return denied
	}
	if !equal(res("review-receipt"), record{"active": true, "checked_at": u["iat"], "request_hash": m4Digest(receipt)}) {
		return down
	}
	ih := m4Digest([]any{chat["login_sid"], chat["workspace_id"], chat["conversation_id"], chat["turn_id"]})
	binding := merge(route, gens, record{"constraints": c, "purpose": reg["purpose"], "scope": capability["scope"], "interaction_hash": ih})
	if !equal(req("delegations"), merge(binding, chat)) {
		return denied
	}
	spent := s["consumed"].([]any)
	cutoff := min(seconds(s["decision_expires_at"]), seconds(s["session_expires_at"]))
	if !validProof(user, merge(actor, binding, record{"aud": reg["token_endpoint"]}), reg["user_kid"], now, cutoff, spent) ||
		u["jti"] != s["assertion_jti"] || !equal(res("delegations"), merge(review, record{"assertion": "USER_JWT", "expires_at": u["exp"]})) {
		return "invalid_grant"
	}
	caller := record{"profile": directWrite, "iss": reg["client_id"], "sub": reg["client_id"], "aud": reg["token_endpoint"], "user_jti": u["jti"]}
	if g["jti"] == u["jti"] || !validProof(client, caller, reg["client_kid"], now, seconds(u["exp"]), spent) {
		return "invalid_client"
	}
	form := req("exchange")
	if form["resource"] != reg["resource"] {
		return "invalid_target"
	}
	if form["scope"] != binding["scope"] {
		return "invalid_scope"
	}
	if !equal(form, merge(pick(binding, "client_id scope resource"), record{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": "USER_JWT",
		"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": "CLIENT_JWT"})) {
		return "invalid_request"
	}

	for _, name := range []string{"access-status", "use"} {
		stage := "exchange"
		if name == "use" {
			stage = "use"
		}
		q, answer := req(name), res(name)
		want := merge(actor, binding, record{"stage": stage, "assertion_jti": u["jti"]})
		if !slices.Equal(slices.Sorted(maps.Keys(q)), slices.Sorted(maps.Keys(want))) || q["stage"] != stage {
			return "invalid_request"
		}
		for _, k := range strings.Fields("generation family_generation issuer_epoch decision_expires_at subject_version policy_version") {
			if seconds(q[k]) == 0 {
				return "invalid_request"
			}
		}
		if stage == "use" {
			live := merge(s, field(s, "before_use"))
			if live["available"] != true {
				return down
			}
			if seconds(live["now"]) >= min(cutoff, seconds(u["exp"]), seconds(g["exp"])) ||
				live["active"] != true || live["interactive"] != true || live["withdrawn"] != false ||
				!equal(live["approved_snapshot"], snapshot) ||
				!equal(pick(live, "generation family_generation issuer_epoch decision_expires_at"), gens) {
				return "inactive"
			}
		}
		if equal(answer, record{"active": false, "checked_at": now}) {
			return "inactive"
		}
		if !equal(q, want) {
			return "inactive"
		}
		exp, checked := seconds(answer["expires_at"]), seconds(answer["checked_at"])
		if checked < now-2 || checked > now+2 || exp <= max(checked, now) || exp > seconds(u["exp"]) ||
			!equal(answer, merge(q, record{"active": true, "checked_at": checked, "expires_at": exp})) {
			return down
		}
		cutoff = min(cutoff, exp)
	}
	grant := res("exchange")
	life := seconds(grant["expires_in"])
	if life == 0 || now+life > min(cutoff, seconds(g["exp"])) || !equal(grant, merge(pick(binding, "resource scope"),
		record{"token_type": "Bearer", "access_token": "OPAQUE_TOKEN", "member_id": s["member_id"], "expires_in": life})) {
		return denied
	}
	if !equal(parent["call"], record{"name": "yaji_create_work", "arguments": merge(work, record{"idempotency_key": key("draft.create")})}) ||
		!equal(child["call"], record{"name": "yaji_create_version", "arguments": merge(version, record{"workId": pin["work_id"], "idempotency_key": key("draft.version")})}) ||
		work["kind"] != "doc" || work["allowFork"] != false || version["publish"] != false || len(version["files"].([]any)) != 1 {
		return denied
	}
	result := res("result")
	if !equal(req("result"), merge(lookup, record{"kind": "result", "idempotency_key": key("draft.version")})) || result["member_id"] != s["member_id"] {
		return denied
	}
	switch result["state"] {
	case "unknown", "pending", "failed":
		if len(result) == 2 {
			return "stop"
		}
	case "committed":
		if len(result) == 3 && equal(result["receipt"], child["receipt"]) {
			if s["after_final_revoke"] == true {
				return "audit_only"
			}
			return "ok"
		}
	}
	return denied
}

func TestM4DirectVectors(t *testing.T) {
	doc := loadWrite(t)
	cases := doc["cases"].([]any)
	delete(doc, "cases")
	paths := field(doc, "paths")
	if len(paths) != 9 || doc["profile"] != directWrite {
		t.Fatal("unexpected direct profile")
	}
	for _, name := range strings.Fields("review-context review-status delegation-capabilities review-facts review-receipt delegations access-status identity-events reconcile") {
		if paths[name] != "/internal/direct/write/v1/"+name {
			t.Fatal(name)
		}
	}
	for _, raw := range cases {
		tc := raw.(record)
		t.Run(tc["name"].(string), func(t *testing.T) {
			if got := directVerdict(applyWriteCase(t, doc, field(tc, "patch"))); got != tc["expect"] {
				t.Fatalf("got %s, expected %s", got, tc["expect"])
			}
		})
	}
}
