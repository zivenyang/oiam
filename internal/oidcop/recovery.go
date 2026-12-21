package oidcop

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zivenyang/oiam/internal/login"
	"github.com/zivenyang/oiam/internal/platform"
)

// Manual redirect handling keeps the completion POST on the issuer. Do not
// follow a 303 via fetch: the RP callback needs a top-level navigation.
func (s *server) recoveryPage(w http.ResponseWriter, r *http.Request) {
	if s.cloud == nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, 400, "invalid_request")
		return
	}
	nonce := rand.Text()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; script-src 'nonce-"+nonce+"'")
	io.WriteString(w, `<!doctype html><html lang="zh"><meta charset="utf-8"><title>恢复登录</title>
<p id="message">正在恢复登录…</p><script nonce="`+nonce+`">
const fields = new URLSearchParams(location.hash.slice(1));
history.replaceState(null, "", "/login/resume");
async function resume() {
  const id = fields.get("transaction_id");
  if (fields.size !== 2 || !id || !fields.get("completion_code")) throw new Error();
  const result = await fetch("/login/resume", {
    method: "POST", body: fields, redirect: "manual", credentials: "same-origin"
  });
  if (result.type !== "opaqueredirect") throw new Error();
  location.replace("/authorize/callback?" + new URLSearchParams({id}));
}
resume().catch(() => document.getElementById("message").textContent = "登录未完成，请返回应用重新登录。");
</script></html>`)
}

func (s *server) resume(w http.ResponseWriter, r *http.Request) {
	if s.cloud == nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.issuer {
		fail(w, 403, "access_denied")
		return
	}
	if !isFormPost(r) || r.URL.ForceQuery || r.ParseForm() != nil || !allowed(r.PostForm, "transaction_id", "completion_code") {
		fail(w, 400, "invalid_request")
		return
	}
	id := r.PostForm.Get("transaction_id")
	if id == "" || len(id) > 128 || r.PostForm.Get("completion_code") == "" {
		fail(w, 400, "invalid_request")
		return
	}
	user, err := s.source.Confirm(r, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, platform.ErrDenied) || errors.Is(err, login.ErrBinding) {
			fail(w, 403, "access_denied")
		} else {
			fail(w, 503, "temporarily_unavailable")
		}
		return
	}
	http.SetCookie(w, cookie(logoutCookie, login.LogoutCookie(s.logoutKey, user.SessionRef), 0))
	w.Header().Set("Location", op.AuthCallbackURL(s.provider)(r.Context(), id))
	w.WriteHeader(http.StatusSeeOther)
}

func (s *server) liveRequest(w http.ResponseWriter, ctx context.Context, id, browser, code string) bool {
	if s.source == nil {
		fail(w, 503, "temporarily_unavailable")
		return false
	}
	if s.cloud == nil {
		return true
	} // in-process Source used by protocol tests
	err := s.cloud.CheckRequest(ctx, id, browser, code)
	if err == nil {
		return true
	}
	if !errors.Is(err, pgx.ErrNoRows) && !errors.Is(err, platform.ErrDenied) {
		fail(w, 503, "temporarily_unavailable")
	} else if code != "" {
		fail(w, 400, "invalid_grant")
	} else {
		fail(w, 403, "access_denied")
	}
	return false
}
