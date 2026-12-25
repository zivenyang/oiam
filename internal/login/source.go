// Package login defines the boundary to the authoritative login service.
package login

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"time"
)

// Source confirms a browser-bound transaction against the login authority.
// Implementations must derive the identity from a verified, live login.
// The transaction ID by itself is never proof of authentication.
type Source interface {
	Confirm(r *http.Request, transactionID string) (Identity, error)
}

type Identity struct {
	Subject         string
	SessionRef      string
	SecurityVersion int64
	AuthTime        time.Time
	ExpiresAt       time.Time
}

// Authority owns the persistent transaction. The back-channel API and browser
// entry point are separate so that a transaction ID alone cannot finish login.
type Authority interface {
	Redeem(ctx context.Context, id, browser, code string) (Identity, error)
	CheckRequest(ctx context.Context, id, browser, code string) error
	CheckSession(ctx context.Context, sub, sid string) error
}

type Cloud struct {
	Origin string
	Authority
}

func (s *Cloud) Confirm(r *http.Request, id string) (Identity, error) {
	cookie, err := r.Cookie("__Host-oiam-" + id)
	if err != nil || cookie.Value == "" || r.Method != http.MethodPost || r.PostForm.Get("transaction_id") != id || r.PostForm.Get("completion_code") == "" {
		return Identity{}, ErrBinding
	}
	return s.Redeem(r.Context(), id, cookie.Value, r.PostForm.Get("completion_code"))
}

var ErrBinding = errors.New("invalid login binding")

// Multiple tabs completing the same login must receive equally valid logout
// cookies, even if responses arrive out of order.
func LogoutKey(cryptoKey [32]byte) ([]byte, error) {
	return hkdf.Key(sha256.New, cryptoKey[:], nil, "oiam/v1/browser-logout", 32)
}
func LogoutCookie(key []byte, ref string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(ref))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
