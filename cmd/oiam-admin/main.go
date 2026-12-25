// Command oiam-admin manages an oiam installation without exposing a network API.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/platform"
)

var usage = errors.New("usage: oiam-admin migrate | rotate | cleanup | register APP CLIENT CALLBACK | grant APP UUID | remove-grant APP UUID | disable UUID | enable UUID | revoke-session SID | rotate-delegation | revoke-delegation UUID | restore-delegation UUID | enable-write UUID FAMILY | revoke-write UUID FAMILY | m5-status | m5-* (see docs/m5-operations.md)")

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
		"enable-write": 2, "revoke-write": 2, "rotate-delegation": 0, "revoke-delegation": 1, "restore-delegation": 1,
		"migrate": 0, "rotate": 0, "cleanup": 0, "register": 3,
		"grant": 2, "remove-grant": 2, "disable": 1, "enable": 1, "revoke-session": 1,
	}
	for k, v := range platform.MultiCommands {
		arity[k] = v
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
	if err := db.Migrate(ctx, pool, cfg.Issuer); err != nil {
		return err
	}
	store := platform.Store{Pool: pool}
	keys := keyring.New(pool, cfg.WrapKey)
	delegationKeys := keyring.NewDelegation(pool, cfg.DelegationWrapKey)
	origin := os.Getenv("OIAM_DELEGATION_ORIGIN")
	switch cmd {
	case "enable-write", "revoke-write", "revoke-delegation", "restore-delegation", "rotate-delegation":
		if err := store.CheckDelegationRegistration(ctx, origin, cfg.DelegationAdminCheck); err != nil {
			return err
		}
	default:
		if err := keys.Ensure(ctx); err != nil {
			return errors.New("OIDC signing key initialization failed")
		}
	}
	if _, ok := platform.MultiCommands[cmd]; ok {
		state, err := store.MultiAdmin(ctx, cfg.Issuer, cfg.DelegationWrapKey, cmd, args[1:])
		if err != nil {
			return errors.New("M5 command failed, check registration, state and arguments")
		}
		if state != "" {
			fmt.Println(state)
		}
		return nil
	}
	switch cmd {
	case "enable-write", "revoke-write":
		err = store.SetWrite(ctx, args[1], origin, args[2], cmd == "enable-write")
	case "rotate-delegation":
		err = delegationKeys.Rotate(ctx)
		if errors.Is(err, keyring.ErrDelegationKeyLimit) {
			return keyring.ErrDelegationKeyLimit
		}
	case "revoke-delegation", "restore-delegation":
		err = store.SetDelegation(ctx, args[1], origin, cmd == "restore-delegation")
	case "migrate":
		return nil
	case "rotate":
		err = keys.Rotate(ctx)
	case "cleanup":
		err = errors.Join(store.Cleanup(ctx), keys.Cleanup(ctx), delegationKeys.Cleanup(ctx))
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
