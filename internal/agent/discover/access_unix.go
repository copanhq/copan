// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

//go:build unix

package discover

import (
	"io/fs"
	"syscall"
)

// fileGID is the owning group of a file from os.DirFS; false for test filesystems.
func fileGID(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Gid, true
}
