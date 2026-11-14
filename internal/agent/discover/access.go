// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package discover

import (
	"errors"
	"fmt"
	"io/fs"
	"os/user"
	"path"
	"strconv"
)

// blockedError: a directory exists but the agent's user may not look inside
// it. The typical case is an app under a 0750 home directory such as
// /home/ubuntu, which stat reports as EACCES for everything below it.
type blockedError struct {
	dir   string // the directory that can't be entered
	mode  fs.FileMode
	group string // owning group name, "" when unknown
	known bool   // mode and group were read
	inner bool   // dir is an ancestor of the path, not the path itself
}

func (e *blockedError) Error() string { return e.dir + ": permission denied" }
func (e *blockedError) Unwrap() error { return fs.ErrPermission }

// hint says how to give the agent access, as concretely as the metadata allows.
func (e *blockedError) hint() string {
	if !e.known {
		return fmt.Sprintf("the agent cannot enter %s (permission denied); add a group that can read it with install.sh --groups, or run setfacl -m u:copan:rx %s", e.dir, e.dir)
	}
	need, what := fs.FileMode(0o050), "rx"
	if e.inner {
		need, what = 0o010, "x" // passing through only needs search permission
	}
	owner := e.group
	if owner == "" {
		owner = "its group"
	}
	if e.mode.Perm()&need == need && e.group != "" {
		return fmt.Sprintf("the agent cannot enter %s (group %s, mode %#o); run install.sh again with --groups %s, listing any groups it already has too", e.dir, owner, e.mode.Perm(), e.group)
	}
	return fmt.Sprintf("the agent cannot enter %s (group %s, mode %#o, no group %s); run setfacl -m u:copan:%s %s", e.dir, owner, e.mode.Perm(), what, what, e.dir)
}

// access returns nil when the agent can look inside dir, a *blockedError when
// permissions stop it, and the stat error otherwise (usually fs.ErrNotExist).
func (d *discoverer) access(dir string) error {
	fi, err := fs.Stat(d.fsys, toFS(dir))
	if err == nil {
		// dir itself may be stat-able but not searchable (0700, or 0750 of another group).
		if _, err := fs.Stat(d.fsys, toFS(path.Join(dir, ".copan-access-probe"))); errors.Is(err, fs.ErrPermission) {
			return newBlocked(dir, fi, false)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	// The deepest ancestor the agent can stat is the one it cannot pass through.
	for p := path.Dir(dir); ; p = path.Dir(p) {
		if fi, err := fs.Stat(d.fsys, toFS(p)); err == nil {
			return newBlocked(p, fi, true)
		}
		if p == "/" || p == "." {
			return &blockedError{dir: dir}
		}
	}
}

func newBlocked(dir string, fi fs.FileInfo, inner bool) *blockedError {
	e := &blockedError{dir: dir, inner: inner}
	if gid, ok := fileGID(fi); ok {
		e.mode, e.known = fi.Mode(), true
		if g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err == nil {
			e.group = g.Name
		}
	}
	return e
}
