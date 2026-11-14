// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

//go:build !unix

package discover

import "io/fs"

func fileGID(fs.FileInfo) (uint32, bool) { return 0, false }
