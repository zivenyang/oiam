package health_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zivenyang/oiam/internal/health"
)

func TestHealth(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		offline, ping      bool
		status             int
	}{
		{"live without database", "GET", "/livez", true, false, 204},
		{"ready", "GET", "/readyz", false, true, 204},
		{"database unavailable", "GET", "/readyz", true, true, 503},
		{"wrong method", "POST", "/readyz", false, false, 405},
		{"no identity service yet", "GET", "/.well-known/openid-configuration", false, false, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := health.Handler(func(ctx context.Context) error {
				called = true
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("missing database deadline")
				}
				if tc.offline {
					return errors.New("private database diagnostic")
				}
				return nil
			})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != tc.status || called != tc.ping {
				t.Fatalf("status=%d, ping=%v", w.Code, called)
			}
			if strings.Contains(w.Body.String(), "private") {
				t.Fatal("database error leaked")
			}
		})
	}
}
