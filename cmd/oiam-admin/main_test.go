package main

import (
	"errors"
	"testing"
)

func TestRejectMalformedCommandsBeforeInitialization(t *testing.T) {
	t.Setenv("OIAM_DATABASE_URL", "")
	for _, args := range [][]string{
		nil, {"unknown"}, {"register", "app", "client"}, {"migrate", "extra"},
		{"grant", "app"}, {"enable"}, {"revoke-session"}, {"rotate", "extra"},
	} {
		if !errors.Is(run(t.Context(), args), usage) {
			t.Fatal("malformed command reached initialization")
		}
	}
}
