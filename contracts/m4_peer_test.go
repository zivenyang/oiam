package contracts_test

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Real signatures on the synthetic transcript. Keys live only for this test.
func TestM4DirectProofPair(t *testing.T) {
	doc := loadWrite(t)
	reg := field(doc, "cloud")
	a, b := key(t), key(t)
	u, g := field(field(doc, "assertion"), "claims"), field(field(doc, "client_assertion"), "claims")
	uid, cid := reg["user_kid"].(string), reg["client_kid"].(string)
	user, client := sign(t, a, uid, u), sign(t, b, cid, g)
	if !verifies(user, &a.PublicKey, uid, u) || !verifies(client, &b.PublicKey, cid, g) ||
		verifies(sign(t, b, uid, u), &a.PublicKey, uid, u) || verifies(sign(t, a, cid, g), &b.PublicKey, cid, g) ||
		verifies(sign(t, a, uid, vectors(t)["user"]), &a.PublicKey, uid, u) {
		t.Fatal("direct credential roles or read/write profiles crossed")
	}
}

// Transport only. No real product, platform trust or external connections.
func TestM4DirectRoutes(t *testing.T) {
	doc := loadWrite(t)
	reg, paths := field(doc, "cloud"), field(doc, "paths")
	const (
		source = iota
		receiver
		gateway
	)
	dns := []string{strings.TrimPrefix(reg["source_origin"].(string), "https://"),
		strings.TrimPrefix(reg["receiver_origin"].(string), "https://"), reg["gateway_dns"].(string)}
	roots, certs := pair(t, dns...)
	for _, test := range []struct {
		name, path string
		from, to   int
	}{
		{"review-context", "review-context", gateway, source},
		{"review-status", "review-status", receiver, source},
		{"review-facts", "review-facts", gateway, receiver},
		{"result", "review-facts", gateway, receiver},
		{"delegation-capabilities", "delegation-capabilities", source, receiver},
		{"review-receipt", "review-receipt", source, receiver},
		{"delegations", "delegations", gateway, source},
		{"access-status", "access-status", receiver, source},
		{"use", "access-status", receiver, source},
		{"identity-events", "identity-events", source, receiver},
		{"reconcile", "reconcile", receiver, source},
	} {
		t.Run(test.name, func(t *testing.T) {
			vector := field(doc, test.name)
			path := paths[test.path].(string)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !reflect.DeepEqual(r.TLS.PeerCertificates[0].DNSNames, []string{dns[test.from]}) {
					w.WriteHeader(403)
					return
				}
				var body object
				b, err := io.ReadAll(io.LimitReader(r.Body, 16385))
				if err != nil || len(b) > 16384 || jsonv2.Unmarshal(b, &body) != nil || !reflect.DeepEqual(body, vector["request"]) ||
					r.Method != "POST" || r.URL.RequestURI() != path || r.Host != dns[test.to] || r.Header.Get("X-Request-ID") == "" ||
					(test.name == "delegations") != (r.Header.Get("Idempotency-Key") != "") {
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(vector["response"])
			}))
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{certs[test.to]}}
			srv.StartTLS()
			defer srv.Close()
			for role, leaf := range certs {
				c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
					RootCAs: roots, ServerName: dns[test.to], Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13}}}
				defer c.CloseIdleConnections()
				data, err := json.Marshal(vector["request"])
				must(t, err)
				req, err := http.NewRequestWithContext(t.Context(), "POST", srv.URL+path, bytes.NewReader(data))
				must(t, err)
				req.Host = dns[test.to]
				req.Header.Set("X-Request-ID", rand.Text())
				req.Header.Set("Content-Type", "application/json")
				if test.name == "delegations" {
					req.Header.Set("Idempotency-Key", rand.Text())
				}
				resp, err := c.Do(req)
				must(t, err)
				defer resp.Body.Close()
				if role != test.from {
					if resp.StatusCode != 403 {
						t.Fatal("wrong certificate role")
					}
					continue
				}
				var reply object
				must(t, json.NewDecoder(resp.Body).Decode(&reply))
				if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" || !reflect.DeepEqual(reply, vector["response"]) {
					t.Fatal("invalid reply")
				}
			}
		})
	}
}

// Exercise all supported business steps with fresh bilateral proof pairs.
// No platform assertion or read credential is used as a template.
func TestM4DirectBusinessFlows(t *testing.T) {
	doc := loadWrite(t)
	b, err := os.ReadFile("m4.json")
	must(t, err)
	var shared object
	must(t, jsonv2.Unmarshal(b, &shared))
	ops := field(shared, "operations")
	reg := field(doc, "cloud")
	base := field(field(doc, "assertion"), "claims")
	userKey, clientKey := key(t), key(t)
	userID, clientID := reg["user_kid"].(string), reg["client_kid"].(string)
	seen := map[string]bool{}
	for _, item := range shared["flows"].([]any) {
		flow := item.(record)
		t.Run(flow["name"].(string), func(t *testing.T) {
			decision := rand.Text()
			var previous record
			for _, raw := range flow["steps"].([]any) {
				step := raw.(record)
				c := maps.Clone(field(step, "constraints"))
				op := c["operation"].(string)
				spec := field(ops, op)
				call := field(step, "call")
				snapshot := field(c, "snapshot")
				if spec["status"] != "supported" || call["name"] != spec["tool"] || snapshot["payload"] != m4Digest(flow["payload"]) ||
					snapshot["basis"] != m4Digest(flow["basis"]) || field(call, "arguments")["idempotency_key"] != c["idempotency_key"] {
					t.Fatalf("wrong business binding for %s", op)
				}
				c["decision_id"] = decision
				c["idempotency_key"] = "m4-" + m4Digest([]string{decision, op})
				if previous != nil {
					prev := field(previous, "receipt")
					target := field(c, "target")
					if target["operation_id"] != prev["operationId"] || target["task_id"] != prev["task_id"] ||
						(prev["work_id"] != nil && target["work_id"] != prev["work_id"]) ||
						!reflect.DeepEqual(snapshot, field(previous, "constraints")["snapshot"]) {
						t.Fatal("uncommitted predecessor")
					}
				}
				u := merge(base, record{"jti": rand.Text(), "constraints": c, "scope": spec["scope"]})
				g := merge(field(field(doc, "client_assertion"), "claims"), record{"jti": rand.Text(), "user_jti": u["jti"]})
				if !verifies(sign(t, userKey, userID, u), &userKey.PublicKey, userID, u) ||
					!verifies(sign(t, clientKey, clientID, g), &clientKey.PublicKey, clientID, g) ||
					u["profile"] != directWrite || g["profile"] != directWrite || u["platform_sid"] != nil {
					t.Fatal("unexpected bilateral assertion")
				}
				seen[op] = true
				previous = step
			}
		})
	}
	for name, raw := range ops {
		if seen[name] != (raw.(record)["status"] == "supported") {
			t.Fatal(name)
		}
	}
}
