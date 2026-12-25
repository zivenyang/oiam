package platform

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/zivenyang/oiam/internal/m5"
	"github.com/zivenyang/oiam/internal/v1"
)

func TestM5LoginIsolation(t *testing.T) {
	s, source := ssoSetup(t)
	ctx := t.Context()
	m := Multi{SSO: &s}
	rand.Read(m.Wrap[:])
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	admin := func(cmd string, args ...string) {
		t.Helper()
		_, err := s.Store.MultiAdmin(ctx, s.Issuer, m.Wrap, cmd, args)
		must(err)
	}
	admin("m5-client", "assistant")
	admin("m5-instance", "kb", "knowledge", "documents", "https://kb.test", "https://private.test")
	admin("m5-capability", "kb", "knowledge-read-1", "knowledge:list")
	admin("m5-edge", "assistant", "kb")
	must(s.Store.Grant(ctx, "documents", eventSub))
	admin("m5-policy", eventSub, "assistant", "kb", "knowledge-read-1", "knowledge:list", "on")
	req := m5.Context{Target: m5.Target{Stream: m5.Stream{Version: m5.Version, Mode: "central", Instance: "kb", Resource: "https://kb.test/mcp", Iss: s.Issuer}, Client: "assistant", Profile: "knowledge-read-1", Scope: "knowledge:list"}, Login: rand.Text(), Interaction: rand.Text()}
	start := func() error {
		_, err := m.Context(ctx, req, rand.Text(), rand.Text())
		return err
	}
	if !errors.Is(start(), v1.ErrForbidden) {
		t.Fatal("new registration implicitly enabled")
	}
	admin("m5-client-state", "assistant", "on")
	admin("m5-instance-state", "kb", "on")
	admin("m5-edge-state", "assistant", "kb", "on")
	if s.Store.Register(ctx, "documents", "assistant", "https://kb.test/callback", rand.Text()+rand.Text()) == nil {
		t.Fatal("Web reused gateway name")
	}
	for _, first := range []bool{true, false} {
		req.Login = rand.Text()
		req.Interaction = rand.Text()
		if first {
			must(start())
		}
		id, browser := startLogin(t, s)
		code, err := s.Confirm(ctx, id, req.Login, rand.Text())
		must(err)
		if !first {
			must(start())
		}
		if !errors.Is(start(), v1.ErrUsed) {
			t.Fatal("interaction reused")
		}
		_, err = s.Redeem(ctx, id, browser, code.CompletionCode)
		must(err)
		eventCheck(t, s.Events, `SELECT count(*)=1 FROM platform_sessions s JOIN app_grants g ON s.admission_id=g.id WHERE s.login_sid=$1 AND g.app_id='yaji' AND legacy_bound`, req.Login)
	}
	req.Login = rand.Text()
	req.Interaction = rand.Text()
	must(start())
	source.AuthTime++
	req.Interaction = rand.Text()
	if start() == nil {
		t.Fatal("accepted authentication time change")
	}
	source.AuthTime--
	if start() == nil {
		t.Fatal("reference resurrected")
	}
	eventCheck(t, s.Events, `SELECT revoked_at IS NOT NULL AND NOT legacy_bound AND NOT EXISTS(SELECT FROM identity_jobs WHERE platform_sid=s.id) FROM platform_sessions s WHERE login_sid=$1`, req.Login)
}
