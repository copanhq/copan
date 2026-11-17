// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

//go:build unix

package update

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// checkRootOwned refuses a keys file that someone other than root could
// change, directly or by replacing it in its directory.
func checkRootOwned(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s: cannot read its owner", p)
		}
		if fi.Mode()&os.ModeSymlink != 0 || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be owned by root and not writable by group or others (and not a symlink)", p)
		}
	}
	return nil
}
