package bridge

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/zivenyang/oiam/internal/v1"
	"github.com/zivenyang/oiam/internal/v3"
)

func TestM4Examples(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/m4.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples map[string]json.RawMessage
	if err = json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	get := func(name, field string) json.RawMessage {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(examples[name], &m); err != nil {
			t.Fatal(err)
		}
		return m[field]
	}
	var paths map[string]string
	mustPaths := map[string]string{
		"delegation-capabilities": v3.CapabilityPath, "review-context": v3.ContextPath, "review-status": v3.ReviewPath,
		"review-facts": v3.FactsPath, "review-receipt": v3.ReceiptPath, "decision-status": v3.DecisionPath,
		"delegations": v3.DelegationPath, "access-status": v3.AccessPath,
	}
	if err := json.Unmarshal(examples["paths"], &paths); err != nil {
		t.Fatal(err)
	}
	for name, want := range mustPaths {
		if paths[name] != want {
			t.Fatalf("wrong route for %s", name)
		}
	}
	var req v3.Request
	var preview v3.ContextRequest
	var review v3.Review
	var lookup v3.ReviewRequest
	var cap v3.Capability
	var decision v3.Decision
	var receipt v3.Receipt
	var claims v3.Claims
	var status, use v3.AccessRequest
	for path, dst := range map[string]any{"review-context": &preview, "review-status": &lookup, "delegations": &req, "decision-status": &decision, "review-receipt": &receipt, "delegation-capabilities": &cap, "access-status": &status} {
		if !closedWrite(bytes.NewReader(get(path, "request")), dst) {
			t.Fatalf("invalid %s", path)
		}
	}
	if !closedWrite(bytes.NewReader(get("review-context", "response")), &review) || !closedWrite(bytes.NewReader(get("assertion", "claims")), &claims) || !closedWrite(bytes.NewReader(examples["use"]), &use) {
		t.Fatal("incomplete write vectors")
	}
	if req.Interaction != preview.Interaction || !req.Interaction.Valid() || req.Interaction.Hash() != decision.InteractionHash {
		t.Fatal("interaction mismatch")
	}
	if !req.Binding.Valid() || req.Versions != review.Versions || claims.Binding != req.Binding ||
		req.Binding != decision.Binding || status.Binding != req.Binding || claims.JTI != status.AssertionJTI {
		t.Fatal("write binding mismatch")
	}
	if !validDelegationStatus(status.AccessRequest) || claims.Profile != v3.Profile || cap.Profile != v3.Profile ||
		claims.Target != req.Target || req.Purpose != v3.Purpose || req.ClientID != v1.DelegationClient {
		t.Fatal("wrong profile or grant")
	}
	if lookup.Selection != req.Constraints.Selection || !receipt.Constraints.Matches(lookup.Selection) || lookup.DecisionID != review.DecisionID {
		t.Fatal("review or receipt mismatch")
	}
	status.Stage = "use"
	if status != use {
		t.Fatal("use changed binding")
	}
	for name, item := range map[string]any{"decision-status": decision, "review-receipt": receipt} {
		var res struct {
			Hash string `json:"request_hash"`
		}
		if json.Unmarshal(get(name, "response"), &res) != nil || res.Hash != v3.Hash(item) {
			t.Fatal("cross-language approval hash mismatch")
		}
	}
	var flows []struct {
		Basis, Payload any
		Steps          []struct{ Constraints v3.Constraints }
	}
	if err = json.Unmarshal(examples["flows"], &flows); err != nil {
		t.Fatal(err)
	}
	for _, flow := range flows {
		root := flow.Steps[0].Constraints
		for _, step := range flow.Steps {
			c := step.Constraints
			if !root.Root() || !c.Valid() || !c.Matches(root.Selection) || c.Snapshot.Basis != v3.Hash(flow.Basis) || c.Snapshot.Payload != v3.Hash(flow.Payload) {
				t.Fatalf("flow mismatch %s", c.Operation)
			}
		}
	}
	body := string(get("delegations", "request"))
	for _, extra := range []string{`"revision":0,`, `"revision":null,`, `"operation":"draft.create",`, `"Operation":"draft.create",`, `"file":"private",`} {
		var q v3.Request
		if closedWrite(strings.NewReader(strings.Replace(body, `"operation":`, extra+`"operation":`, 1)), &q) {
			t.Fatal("noncanonical field accepted")
		}
	}
	var neg []struct {
		Target string
		Patch  map[string]json.RawMessage
		Status int
	}
	if err = json.Unmarshal(examples["negative"], &neg); err != nil {
		t.Fatal(err)
	}
	for _, tc := range neg {
		if tc.Target != "delegations.request" || tc.Status != 400 {
			continue
		}
		var m map[string]json.RawMessage
		if err = json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		for k, v := range tc.Patch {
			if string(v) == "null" {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		b, _ := json.Marshal(m)
		var q v3.Request
		if closedWrite(bytes.NewReader(b), &q) && q.Valid() {
			t.Fatal("invalid constraint accepted")
		}
	}
}

func TestM4Operations(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/m4.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Operations map[string]struct {
			Status, Family, Scope string
			Target, Snapshot      []string
			Revision              bool
		}
	}
	if err = json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for op, spec := range table.Operations {
		target := map[string]string{}
		for _, k := range spec.Target {
			target[k] = map[string]string{"work_id": "wk_test", "version_id": "ver_test", "issue_id": "iss_test", "topic_id": "top_test", "task_id": "task_test", "operation_id": "op_test", "intent": strings.Repeat("a", 64), "visibility": "public"}[k]
		}
		delete(target, "operation_id?")
		b, _ := json.Marshal(target)
		c := v3.Constraints{DecisionID: "decision-example-0000001"}
		c.Operation = op
		c.Key = v3.Key(c.DecisionID, op)
		if err = json.Unmarshal(b, &c.Target); err != nil {
			t.Fatal(err)
		}
		if spec.Revision {
			c.Revision = 1
		}
		c.Snapshot.Basis = strings.Repeat("a", 64)
		c.Snapshot.Payload = strings.Repeat("b", 64)
		if len(spec.Snapshot) == 3 {
			c.Snapshot.Expected = strings.Repeat("c", 64)
		}
		if spec.Status != "supported" {
			if c.Valid() {
				t.Fatal("unsupported operation")
			}
			continue
		}
		if !c.Valid() || c.Scope() != spec.Scope || c.Family() != spec.Family {
			t.Fatalf("invalid operation %s", op)
		}
		if spec.Revision {
			c.Revision = 0
		} else {
			c.Revision = 1
		}
		if c.Valid() {
			t.Fatal("revision condition ignored")
		}
	}
}
