// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package migrations holds the goose SQL migrations, embedded into copan-server.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
