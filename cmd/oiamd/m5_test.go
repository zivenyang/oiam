package main

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/zivenyang/oiam/internal/dbtest"
)

// Optional outside make m5. The peers receive only temporary loopback
// coordinates. The administrator and daemon alone get the database DSN.
func TestM5ReferencePeers(t *testing.T) {
	if os.Getenv("OIAM_TEST_M5") != "1" {
		t.Skip("run make m5")
	}
	pool := dbtest.Empty(t)
	dsn, err := url.Parse(os.Getenv("OIAM_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := dsn.Query()
	q.Set("search_path", pool.Config().ConnConfig.RuntimeParams["search_path"])
	dsn.RawQuery = q.Encode()
	dir := t.TempDir()
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-o", dir+string(os.PathSeparator), "./cmd/oiamd", "./cmd/oiam-admin")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	python, err := filepath.Abs(os.Getenv("OIAM_M5_PYTHON"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), python, "-B", "scripts/m5_peers.py", dir)
	cmd.Dir = "../.."
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "OIAM_DATABASE_URL=" + dsn.String()}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	var head string
	if err := pool.QueryRow(t.Context(), "SELECT max(name) FROM schema_migrations").Scan(&head); err != nil || head != "012_multi_delegation.sql" {
		t.Fatal(head, err)
	}
	var n int
	if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE kind='m5.use' AND m5_request IS NOT NULL AND octet_length(m5_jti_hash)=32").Scan(&n); err != nil || n < 5 {
		t.Fatal("missing use audit")
	}
}
