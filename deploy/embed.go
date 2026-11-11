// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package deploy embeds install.sh so copan-server can serve it at
// /install.sh; the agent never imports this package.
package deploy

import _ "embed"

//go:embed install.sh
var InstallScript []byte
