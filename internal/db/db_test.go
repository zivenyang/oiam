package db_test

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/dbtest"
	"github.com/zivenyang/oiam/migrations"
)

func TestOpenRejectsInvalidConfigWithoutEchoingIt(t *testing.T) {
	secret := rand.Text()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, dsn := range []string{"", "postgres://localhost:invalid/" + secret, "postgres://127.0.0.1/oiam_test?application_name=" + secret} {
		if pool, err := db.Open(ctx, dsn); err == nil {
			pool.Close()
			t.Fatal("expected startup to fail")
		} else if strings.Contains(err.Error(), secret) {
			t.Fatal("database configuration leaked")
		}
	}
}

func TestConcurrentMigrationsAndRestart(t *testing.T) {
	pool := dbtest.Empty(t)
	ctx := t.Context()
	errs := make(chan error, 6)
	for range cap(errs) {
		go func() { errs <- db.Migrate(ctx, pool) }()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		return
	}
	cfg := pool.Config()
	pool.Close()
	restarted, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot reopen test database")
	}
	defer restarted.Close()
	if err := db.Migrate(ctx, restarted); err != nil {
		t.Fatal(err)
	}
	files, err := migrations.Files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := restarted.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != len(files) {
		t.Fatal("expected exactly one entry for every migration")
	}
}

func TestRejectMigrationDrift(t *testing.T) {
	for name, sql := range map[string]string{
		"checksum": "UPDATE schema_migrations SET checksum = 'changed'",
		"unknown":  "INSERT INTO schema_migrations(name,checksum) VALUES ('999_future.sql','newer')",
		"gap":      "DELETE FROM schema_migrations WHERE name = '001_core.sql'",
	} {
		t.Run(name, func(t *testing.T) {
			pool := dbtest.Open(t)
			if _, err := pool.Exec(t.Context(), sql); err != nil {
				t.Fatal("cannot set up migration history")
			}
			if err := db.Migrate(t.Context(), pool); err == nil || !strings.Contains(err.Error(), "history") {
				t.Fatal("expected migration history mismatch")
			}
		})
	}
}

func TestMigrationFailureRollsBackEntireBatch(t *testing.T) {
	pool := dbtest.Empty(t)
	ctx := t.Context()
	if _, err := pool.Exec(ctx, "CREATE TABLE signing_keys (id int)"); err != nil {
		t.Fatal("cannot set up migration conflict")
	}
	if err := db.Migrate(ctx, pool); err == nil {
		t.Fatal("expected second migration to fail")
	}
	var clean bool
	err := pool.QueryRow(ctx, "SELECT to_regclass('schema_migrations') IS NULL AND to_regclass('issuer_config') IS NULL").Scan(&clean)
	if err != nil || !clean {
		t.Fatal("partial migration persisted")
	}
}
