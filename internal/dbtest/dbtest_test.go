package dbtest

import "testing"

func TestOnlyExplicitLoopbackTestDatabase(t *testing.T) {
	for _, dsn := range []string{
		"postgres://127.0.0.1:5432/oiam_test?sslmode=disable",
		"postgresql://localhost/oiam_test",
		"postgres://[::1]/oiam_test",
	} {
		if testConfig(dsn) == nil {
			t.Error("rejected explicit local test database")
		}
	}
	for _, dsn := range []string{
		"postgres://localhost/oiam",
		"postgres:///oiam_test",
		"postgres://db.example.test/oiam_test",
		"postgres://127.0.0.1/oiam_test?host=db.example.test",
		"postgres://127.0.0.1/oiam_test?host=127.0.0.1,db.example.test",
		"postgres://127.0.0.1/oiam_test?dbname=oiam",
	} {
		if testConfig(dsn) != nil {
			t.Error("accepted a non-test target")
		}
	}
}
