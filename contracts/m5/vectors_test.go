package m5

import (
	json "encoding/json/v2"
	"maps"
	"os"
	"reflect"
	"strings"
	"testing"
)

type obj = map[string]any

func verify(f map[string]obj) string {
	t, u, c, x := f["capabilities"], f["user"], f["client"], f["exchange"]
	aud := strings.TrimSuffix(t["resource"].(string), "/mcp") + "/oauth/token"
	if x["resource"] != t["resource"] {
		return "invalid_target"
	}
	if x["scope"] != t["scope"] {
		return "invalid_scope"
	}
	want := maps.Clone(t)
	for _, k := range []string{"sub", "iat", "exp", "jti"} {
		want[k] = u[k]
	}
	want["aud"] = aud
	lifetime := func(a obj) bool { d := a["exp"].(float64) - a["iat"].(float64); return d > 0 && d <= 60 }
	if !reflect.DeepEqual(want, u) || !lifetime(u) {
		return "invalid_grant"
	}
	proof := obj{"iss": t["client_id"], "sub": t["client_id"], "version": t["version"], "mode": t["mode"], "user_jti": u["jti"], "jti": c["jti"], "aud": aud, "iat": c["iat"], "exp": c["exp"]}
	if !reflect.DeepEqual(proof, c) || c["jti"] == u["jti"] || !lifetime(c) || c["exp"].(float64) > u["exp"].(float64) {
		return "invalid_client"
	}
	return "ok"
}
func TestM5Vectors(t *testing.T) {
	var v struct {
		Central  map[string]obj `json:"central"`
		Direct   map[string]obj `json:"direct"`
		Negative []struct {
			Part  string `json:"part"`
			Patch obj    `json:"patch"`
			Error string `json:"error"`
		} `json:"negative"`
		State [][2]string `json:"state"`
	}
	raw, err := os.ReadFile("vectors.json")
	if err != nil || json.Unmarshal(raw, &v) != nil || len(v.Negative) != 12 || len(v.State) != 7 {
		t.Fatal("fixture")
	}
	for mode, f := range map[string]map[string]obj{"central": v.Central, "direct": v.Direct} {
		if verify(f) != "ok" || f["user"]["mode"] != mode || !reflect.DeepEqual(f["active"]["claims"], f["user"]) || !reflect.DeepEqual(f["status"]["claims"], f["use"]["claims"]) {
			t.Fatal(mode)
		}
		for _, n := range v.Negative {
			bad := maps.Clone(f)
			bad[n.Part] = maps.Clone(f[n.Part])
			maps.Copy(bad[n.Part], n.Patch)
			if verify(bad) != n.Error {
				t.Fatal(n.Part, n.Patch)
			}
		}
		var key any
		head := 0
		spent := map[any]bool{}
		for _, step := range v.State {
			var got string
			switch step[0] {
			case "first", "repeat", "changed":
				val := f["user"]["jti"]
				if step[0] == "changed" {
					val = "changed"
				}
				switch {
				case key == nil:
					got = "accepted"
					key = val
				case key == val:
					got = "already_used"
				default:
					got = "idempotency_conflict"
				}
			case "restore":
				if spent[f["user"]["jti"]] {
					got = "inactive"
				}
			default:
				seq := int(f["event"]["seq"].(float64))
				if step[0] == "gap" {
					seq++
				}
				switch {
				case seq <= head:
					got = "duplicate"
				case seq != head+1:
					got = "reconcile"
				default:
					got = "applied"
					head = seq
					spent[f["event"]["jti"]] = true
				}
			}
			if got != step[1] {
				t.Fatal(step, got)
			}
		}
	}
}
