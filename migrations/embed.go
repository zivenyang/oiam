// Package migrations supplies the ordered SQL migrations for oiam.
package migrations

import "embed"

// Files contains immutable NNN_name.sql migrations, starting with 001.
//
//go:embed *.sql
var Files embed.FS
