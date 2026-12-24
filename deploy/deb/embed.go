// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package deb embeds what goes into the copan-agent Debian package besides
// the binary: systemd units, the apt pin and the maintainer scripts.
// copan-release builds the package from it (docs/agent-releases.md).
package deb

import "embed"

//go:embed *.service *.timer preferences postinst prerm postrm
var FS embed.FS
