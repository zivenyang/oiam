package platform

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/zivenyang/oiam/internal/v1"
)

func TestLoginClockSkew(t *testing.T) {
	const now = 1800000000
	for _, tc := range []struct {
		name                  string
		auth, checked, expiry int64
		want                  bool
	}{
		{"one second ahead", 1, 1, 60, true},
		{"two seconds ahead", 2, 2, 60, true},
		{"beyond tolerance", 3, 3, 60, false},
		{"auth after authority check", 2, 1, 60, false},
		{"expired locally", -10, -1, 0, false},
		{"expired at authority", -10, 2, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := v1.Session{AuthTime: now + tc.auth, CheckedAt: now + tc.checked, ExpiresAt: now + tc.expiry}
			if got := session.ValidTimes(now); got != tc.want {
				t.Fatalf("valid=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestConfirmPreservesAuthorityClock(t *testing.T) {
	s, session := ssoSetup(t)
	id, browser := startLogin(t, s)
	session.AuthTime = time.Now().Unix() + 2
	session.CheckedAt = session.AuthTime
	code, err := s.Confirm(t.Context(), id, rand.Text(), rand.Text())
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.Redeem(t.Context(), id, browser, code.CompletionCode)
	if err != nil {
		t.Fatal(err)
	}
	if user.AuthTime.Unix() != session.AuthTime || user.ExpiresAt.Unix() != session.ExpiresAt {
		t.Fatal("confirmation changed the authoritative login timestamps")
	}
}
