package db

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zivenyang/oiam/migrations"
)

var (
	errHistory = errors.New("database migration history differs from this build")
	errSchema  = errors.New("cannot initialize database schema")
)

// Migrate serializes concurrent startups and applies all pending migrations
// atomically. READ COMMITTED lets a waiter see the previous migrator's commit.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	opts := pgx.TxOptions{IsoLevel: pgx.ReadCommitted}
	err := pgx.BeginTxFunc(ctx, pool, opts, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('oiam.migrations'), hashtext(current_schema()))`)
		if err != nil {
			return errSchema
		}
		return migrate(ctx, tx)
	})
	if err != nil && !errors.Is(err, errHistory) && !errors.Is(err, errSchema) {
		// Do not propagate connection or transaction diagnostics.
		return errSchema
	}
	return err
}

type applied struct {
	Name     string
	Checksum string
}

func migrate(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name text PRIMARY KEY,
		checksum text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`)
	if err != nil {
		return errSchema
	}
	rows, err := tx.Query(ctx, "SELECT name, checksum FROM schema_migrations ORDER BY name")
	if err != nil {
		return errSchema
	}
	history, err := pgx.CollectRows(rows, pgx.RowToStructByPos[applied])
	if err != nil {
		return errSchema
	}

	files, err := migrations.Files.ReadDir(".")
	if err != nil || len(history) > len(files) {
		return errHistory
	}
	for i, file := range files {
		name := file.Name()
		if !strings.HasPrefix(name, fmt.Sprintf("%03d_", i+1)) {
			return errHistory
		}
		sql, err := migrations.Files.ReadFile(name)
		if err != nil {
			return errSchema
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(sql))
		if i < len(history) {
			if history[i].Name != name || history[i].Checksum != sum {
				return errHistory
			}
			continue
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("%w at %s", errSchema, name)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(name, checksum) VALUES ($1,$2)", name, sum); err != nil {
			return errSchema
		}
	}
	return nil
}
