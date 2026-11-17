// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

//go:build !unix

package nginxlog

import "io/fs"

// Without inodes, rotation is told apart by the file's first bytes only.
func fileID(fs.FileInfo) (dev, ino uint64, ok bool) { return 0, 0, false }

func fileGID(fs.FileInfo) (uint32, bool) { return 0, false }
