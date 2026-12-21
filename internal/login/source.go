// Package login defines the boundary to the authoritative login service.
package login

import (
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
