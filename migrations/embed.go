// Package migrations holds the goose SQL migrations, embedded into copan-server.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
