// Command oiam-admin manages an oiam installation without exposing a network API.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/platform"
)

var usage = errors.New("usage: oiam-admin migrate | rotate | cleanup | register APP CLIENT CALLBACK | grant APP UUID | remove-grant APP UUID | disable UUID | enable UUID | revoke-session SID")

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		slog.Error("administration failed", "error", err)
		os.Exit(1)
	}
	slog.Info("administration completed", "operation", os.Args[1])
}

func run(ctx context.Context, args []string) error {
	arity := map[string]int{
		"migrate": 0, "rotate": 0, "cleanup": 0, "register": 3,
		"grant": 2, "remove-grant": 2, "disable": 1, "enable": 1, "revoke-session": 1,
	}
	if len(args) == 0 {
		return usage
	}
	cmd := args[0]
	if n, ok := arity[cmd]; !ok || len(args) != n+1 {
		return usage
	}
	cfg, err := config.Load(false)
	if err != nil {
		return err
	}
	var secret string
	if cmd == "register" {
		secret, err = config.ClientSecret()
		if err != nil {
			return err
		}
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	store := platform.Store{Pool: pool}
	if err := store.BindIssuer(ctx, cfg.Issuer); err != nil {
		return err
	}
	keys := keyring.New(pool, cfg.WrapKey)
	if err := keys.Ensure(ctx); err != nil {
		return errors.New("OIDC signing key initialization failed")
	}
	switch cmd {
	case "migrate":
		return nil
	case "rotate":
		err = keys.Rotate(ctx)
	case "cleanup":
		err = errors.Join(store.Cleanup(ctx), keys.Cleanup(ctx))
	case "register":
		err = store.Register(ctx, args[1], args[2], args[3], secret)
	case "grant":
		err = store.Grant(ctx, args[1], args[2])
	case "remove-grant":
		err = store.RemoveGrant(ctx, args[1], args[2])
	case "disable", "enable":
		err = store.SetEnabled(ctx, args[1], cmd == "enable")
	case "revoke-session":
		err = store.RevokeSession(ctx, args[1])
	default:
		return usage
	}
	if err != nil {
		return errors.New(cmd + " failed, check arguments and database state")
	}
	return nil
}
