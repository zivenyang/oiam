// Package dbtest provisions isolated PostgreSQL schemas for integration tests.
package dbtest

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zivenyang/oiam/internal/db"
)

const Issuer = "https://issuer.example.test"

// Open returns a fully migrated database, scoped to this test.
func Open(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := Empty(t)
	if err := db.Migrate(t.Context(), pool, Issuer); err != nil {
		t.Fatal(err)
	}
	return pool
}

// Empty provides the same isolation as Open before any migrations run.
func Empty(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("OIAM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set OIAM_TEST_DATABASE_URL or run make integration")
	}
	cfg := testConfig(dsn)
	if cfg == nil {
		t.Fatal("OIAM_TEST_DATABASE_URL must point to a loopback oiam_test database")
	}
	schema := "oiam_" + strings.ToLower(rand.Text())
	identifier := pgx.Identifier{schema}.Sanitize()
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot initialize test pool")
	}
	if _, err := pool.Exec(ctx, "CREATE SCHEMA "+identifier); err != nil {
		pool.Close()
		t.Fatal("cannot create test schema")
	}
	t.Cleanup(func() {
		pool.Close()
		// A restart test may already have closed the original pool.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
		if err != nil {
			t.Error("cannot reconnect to clean up test schema")
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+identifier+" CASCADE"); err != nil {
			t.Error("cannot remove test schema")
		}
	})
	return pool
}

func testConfig(dsn string) *pgxpool.Config {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Path != "/oiam_test" {
		return nil
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return nil
	}
	// Check the effective pgx configuration too. URL parameters can change
	// the host, database and fallback targets after the authority was parsed.
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Database != "oiam_test" || cfg.ConnConfig.Host != host {
		return nil
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if fallback.Host != host {
			return nil
		}
	}
	if host == "localhost" {
		cfg.ConnConfig.LookupFunc = func(context.Context, string) ([]string, error) {
			return []string{"127.0.0.1", "::1"}, nil
		}
	}
	return cfg
}
