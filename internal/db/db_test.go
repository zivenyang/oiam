package db_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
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
	const issuer = "https://issuer.example.test"
	errs := make(chan error, 6)
	for range cap(errs) {
		go func() { errs <- db.Migrate(ctx, pool, issuer) }()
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
	if err := db.Migrate(ctx, restarted, issuer); err != nil {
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

func TestCheckIssuerBeforeUpgrade(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Empty(t)
	const issuer = "https://original.example.test"
	const name = "001_core.sql"
	core, err := migrations.Files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(core)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (
		name text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO schema_migrations(name, checksum) VALUES ($1,$2)", name, fmt.Sprintf("%x", sha256.Sum256(core))); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO issuer_config(issuer) VALUES ($1)", issuer); err != nil {
		t.Fatal(err)
	}

	// Existing sessions must stay usable, while expired and revoked ones
	// must retain their single-use source references after cleanup.
	if _, err := pool.Exec(ctx, `INSERT INTO subjects(id) VALUES (gen_random_uuid());
		INSERT INTO platform_sessions(subject,security_version,source_hash,logout_hash,auth_time,expires_at,revoked_at)
		SELECT id,1,sha256(i::text::bytea),sha256(i::text::bytea),now()-interval '1 hour',
			CASE WHEN i=1 THEN now()+interval '1 hour' ELSE now() END,
			CASE WHEN i=2 THEN now() END FROM subjects CROSS JOIN generate_series(1,2) AS i`); err != nil {
		t.Fatal("cannot prepare historical sessions")
	}
	if err := db.Migrate(ctx, pool, "https://other.example.test"); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatal("expected issuer mismatch before upgrade")
	}
	var unchanged bool
	err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM schema_migrations) = 1
		AND to_regclass('signing_keys') IS NULL AND (SELECT issuer FROM issuer_config) = $1`, issuer).Scan(&unchanged)
	if err != nil || !unchanged {
		t.Fatal("wrong issuer modified the installation")
	}
	if err := db.Migrate(ctx, pool, issuer); err != nil {
		t.Fatal(err)
	}
	var upgraded bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('signing_keys') IS NOT NULL
		AND (SELECT count(*) FROM login_references JOIN platform_sessions USING (source_hash))=2
		AND (SELECT oidc_initialized FROM issuer_config)`).Scan(&upgraded); err != nil || !upgraded {
		t.Fatal("original issuer could not upgrade the installation")
	}
}

func TestMissingIssuerCannotBeRebound(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, "https://original.example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM issuer_config"); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool, "https://other.example.test"); err == nil {
		t.Fatal("rebound an existing installation with a missing issuer")
	}
	var empty bool
	if err := pool.QueryRow(ctx, "SELECT NOT EXISTS (SELECT FROM issuer_config)").Scan(&empty); err != nil || !empty {
		t.Fatal("unexpected issuer persisted")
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
			if err := db.Migrate(t.Context(), pool, dbtest.Issuer); err == nil || !strings.Contains(err.Error(), "history") {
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
	if err := db.Migrate(ctx, pool, "https://issuer.example.test"); err == nil {
		t.Fatal("expected second migration to fail")
	}
	var clean bool
	err := pool.QueryRow(ctx, "SELECT to_regclass('schema_migrations') IS NULL AND to_regclass('issuer_config') IS NULL").Scan(&clean)
	if err != nil || !clean {
		t.Fatal("partial migration persisted")
	}
}
