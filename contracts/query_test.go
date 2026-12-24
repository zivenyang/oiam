package contracts_test

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// Test-only endpoints. The clock, identities, registered destinations and one
// accepted proof pair are fixed by the vector. No runtime token broker.
func TestDirectQuery(t *testing.T) {
	v := vectors(t)
	reg := v["yaji"]
	sourceName, receiverName := reg["source_dns"].(string), reg["receiver_dns"].(string)
	roots, certs := pair(t, sourceName, receiverName)
	var generation, checks atomic.Int64
	var offline, spent atomic.Bool
	generation.Store(5)
	source := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || "https://"+r.Host+r.URL.RequestURI() != reg["status"] ||
			!reflect.DeepEqual(r.TLS.PeerCertificates[0].DNSNames, []string{receiverName}) {
			w.WriteHeader(403)
			return
		}
		checks.Add(1)
		if offline.Load() {
			w.WriteHeader(503)
			return
		}
		var in object
		if json.NewDecoder(r.Body).Decode(&in) != nil ||
			!reflect.DeepEqual(in, v["exchange"]) && !reflect.DeepEqual(in, v["use"]) {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if in["generation"] != float64(generation.Load()) {
			json.NewEncoder(w).Encode(v["negative"])
			return
		}
		for _, field := range []string{"active", "checked_at", "expires_at"} {
			in[field] = v["positive"][field]
		}
		json.NewEncoder(w).Encode(in)
	}))
	source.Config.ErrorLog = log.New(io.Discard, "", 0)
	source.TLS = &tls.Config{Certificates: certs[:1], ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	source.StartTLS()
	defer source.Close()
	back := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: sourceName, Certificates: certs[1:]}}, Timeout: 2 * time.Second}
	defer back.CloseIdleConnections()
	authorize := func(stage string) int {
		b, _ := json.Marshal(v[stage])
		req, err := http.NewRequest("POST", source.URL+"/internal/direct/v1/access-status", bytes.NewReader(b))
		if err != nil {
			return 503
		}
		req.Host = sourceName
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Request-ID", rand.Text())
		res, err := back.Do(req)
		if err != nil {
			return 503
		}
		defer res.Body.Close()
		var answer object
		if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&answer) != nil {
			return 503
		}
		if reflect.DeepEqual(answer, v["negative"]) {
			return 401
		}
		if answer["stage"] != stage {
			return 503
		}
		answer["stage"] = "exchange"
		if !reflect.DeepEqual(answer, v["positive"]) {
			return 503
		}
		return 200
	}
	userKey, clientKey := key(t), key(t)
	userKid, clientKid := reg["user_kid"].(string), reg["client_kid"].(string)
	access := rand.Text()
	const version = "2025-06-18"
	const who = "yaji_whoami"
	const works = "yaji_list_my_works"
	rp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		target := "https://" + r.Host + r.URL.RequestURI()
		if r.Method != "POST" || r.Header.Get("Cookie") != "" {
			w.WriteHeader(400)
			return
		}
		if target == reg["token_endpoint"] {
			if r.ParseForm() != nil || len(r.PostForm) != 7 || !verifies(r.PostForm.Get("assertion"), &userKey.PublicKey, userKid, v["user"]) ||
				!verifies(r.PostForm.Get("client_assertion"), &clientKey.PublicKey, clientKid, v["client"]) {
				w.WriteHeader(400)
				return
			}
			for k, val := range v["form"] {
				if len(r.PostForm[k]) != 1 || k != "assertion" && k != "client_assertion" && val != r.PostForm.Get(k) {
					w.WriteHeader(400)
					return
				}
			}
			if spent.Swap(true) {
				w.WriteHeader(400)
				return
			}
			if status := authorize("exchange"); status != 200 {
				w.WriteHeader(status)
				return
			}
			reply := object{}
			for k, val := range v["token"] {
				reply[k] = val
			}
			reply["access_token"] = access
			json.NewEncoder(w).Encode(reply)
			return
		}
		if target != reg["resource"] || !spent.Load() || r.Header.Get("Authorization") != "Bearer "+access ||
			r.Header.Get("MCP-Protocol-Version") != version {
			w.WriteHeader(401)
			return
		}
		if status := authorize("use"); status != 200 {
			w.WriteHeader(status)
			return
		}
		var rpc object
		b, err := io.ReadAll(r.Body)
		if err != nil || jsonv2.Unmarshal(b, &rpc) != nil || rpc["jsonrpc"] != "2.0" {
			w.WriteHeader(400)
			return
		}
		var result object
		switch rpc["method"] {
		case "initialize":
			result = object{"protocolVersion": version, "capabilities": object{"tools": object{}}, "serverInfo": object{"name": "yaji", "version": "1"}}
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		case "ping":
			result = object{}
		case "tools/list":
			tool := func(name string, p object) object {
				return object{"name": name, "inputSchema": object{"type": "object", "properties": p, "additionalProperties": false}, "_meta": object{"yaji": object{"requiredScope": "yaji:read"}}}
			}
			result = object{"tools": []object{tool(who, object{}), tool(works, object{"limit": object{"type": "integer"}, "cursor": object{"type": "string"}})}}
		case "tools/call":
			var data object
			switch {
			case reflect.DeepEqual(rpc["params"], object{"name": who, "arguments": object{}}):
				data = v["whoami"]
			case reflect.DeepEqual(rpc["params"], v["call"]):
				data = object{"items": []object{{"id": "synthetic-draft", "visibility": "private"}}}
			default:
				w.WriteHeader(403)
				return
			}
			result = object{"isError": false, "structuredContent": object{"object": data}}
		default:
			w.WriteHeader(403)
			return
		}
		json.NewEncoder(w).Encode(object{"jsonrpc": "2.0", "id": rpc["id"], "result": result})
	}))
	defer rp.Close()
	site, err := url.Parse(reg["as_issuer"].(string))
	must(t, err)
	post := func(path, media, bearer string, b []byte, status int) object {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), "POST", rp.URL+path, bytes.NewReader(b))
		must(t, err)
		r.Host = site.Host
		r.Header.Set("Content-Type", media)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
			r.Header.Set("MCP-Protocol-Version", version)
		}
		res, err := rp.Client().Do(r)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("%s expected %d got %d", path, status, res.StatusCode)
		}
		var reply object
		if status == 200 {
			must(t, json.NewDecoder(res.Body).Decode(&reply))
		}
		return reply
	}
	f := url.Values{}
	for k, val := range v["form"] {
		f.Set(k, val.(string))
	}
	f.Set("assertion", sign(t, userKey, userKid, v["user"]))
	f.Set("client_assertion", sign(t, clientKey, clientKid, v["client"]))
	grant := post("/oauth/token", "application/x-www-form-urlencoded", "", []byte(f.Encode()), 200)
	post("/oauth/token", "application/x-www-form-urlencoded", "", []byte(f.Encode()), 400)
	if grant["resource"] != reg["resource"] || grant["scope"] != "yaji:read" || grant["expires_in"] != float64(300) || len(grant) != 6 {
		t.Fatal("grant boundary")
	}
	bearer := grant["access_token"].(string)
	rpc := func(method string, params object, want int) object {
		t.Helper()
		msg := object{"jsonrpc": "2.0", "method": method, "params": params}
		if method != "notifications/initialized" {
			msg["id"] = rand.Text()
		}
		b, err := json.Marshal(msg)
		must(t, err)
		n := checks.Load()
		reply := post("/mcp", "application/json", bearer, b, want)
		if checks.Load() != n+1 {
			t.Fatal("missing per-request source check")
		}
		if want != 200 {
			return nil
		}
		if reply["id"] != msg["id"] {
			t.Fatal("RPC binding")
		}
		result := reply["result"].(object)
		if method == "tools/call" {
			return result["structuredContent"].(object)["object"].(object)
		}
		return result
	}
	idToken := sign(t, key(t), "op", object{"iss": reg["issuer"], "sub": v["user"]["sub"], "aud": reg["web_client"], "iat": v["user"]["iat"], "exp": v["user"]["exp"]})
	post("/mcp", "application/json", idToken, []byte("{}"), 401)
	if checks.Load() != 1 {
		t.Fatal("unexpected exchange checks")
	}
	hello := rpc("initialize", object{"protocolVersion": version, "clientInfo": object{"name": reg["client_id"], "version": "1"}, "capabilities": object{}}, 200)
	if hello["protocolVersion"] != version {
		t.Fatal("MCP version")
	}
	rpc("notifications/initialized", object{}, 202)
	rpc("ping", object{}, 200)
	tools := rpc("tools/list", object{}, 200)["tools"].([]any)
	if len(tools) != 2 || tools[0].(object)["name"] != who || tools[1].(object)["name"] != works {
		t.Fatal("discovery")
	}
	me := rpc("tools/call", object{"name": who, "arguments": object{}}, 200)
	if me["user"].(object)["id"] != grant["member_id"] {
		t.Fatal("member mismatch")
	}
	if len(rpc("tools/call", v["call"], 200)["items"].([]any)) != 1 {
		t.Fatal("private page")
	}
	rpc("tools/call", object{"name": "yaji_mark_notification_read", "arguments": object{}}, 403)
	offline.Store(true)
	rpc("tools/list", object{}, 503)
	offline.Store(false)
	for _, next := range []int64{6, 7} {
		generation.Store(next)
		rpc("tools/call", v["call"], 401)
	}
}
