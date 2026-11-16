// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package update

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
)

// DefaultDir is the hand-over directory between the agent (user copan, owns
// it) and the root installer. Everything in it was written by, or can be
// replaced by, the copan user: the installer treats it as untrusted input and
// reaches it only through an os.Root, so no symlink can lead it elsewhere.
const DefaultDir = "/var/lib/copan/update"

// File names in the update directory.
const (
	// ReadyFile is written by the agent once a release is staged; the
	// copan-agent-update.path unit starts the installer when it appears. The
	// installer removes it only when it is done (installed, rolled back or
	// rejected), so a reboot in the middle resumes.
	ReadyFile = "ready"
	// HealthyFile is written by the agent after its first accepted Report:
	// the installer's proof that the new binary works.
	HealthyFile = "healthy"
	// ResultFile is written by the installer: what happened to the last
	// staged release. The agent reports it to the server.
	ResultFile = "result.json"

	stagedPrefix = "copan-agent-"
	maxJSON      = 64 << 10
)

// Ready names the staged binary and carries the signed manifest, so the
// installer can verify the file on its own.
type Ready struct {
	Version   string `json:"version"`
	File      string `json:"file"` // base name in the update directory
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}

// Healthy is the marker a running agent leaves after its first accepted Report.
type Healthy struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
}

// Result states.
const (
	ResultInstalled  = "installed"
	ResultRolledBack = "rolled_back"
	ResultFailed     = "failed"
)

type Result struct {
	Version string    `json:"version"`
	State   string    `json:"state"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

func stagedName(version string) string { return stagedPrefix + version }

// openDir opens dir as an os.Root, refusing a dir that is itself a symlink.
// The Lstat/open pair is checked with SameFile, so swapping the directory for
// a symlink in between is caught too.
func openDir(dir string) (*os.Root, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s: not a directory", dir)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	if got, err := r.Stat("."); err != nil || !os.SameFile(fi, got) {
		r.Close()
		return nil, fmt.Errorf("%s changed while opening it", dir)
	}
	return r, nil
}

// openRegular opens name read-only without blocking on a FIFO and checks it
// is a regular file. Symlinks inside r can only point inside r.
func openRegular(r *os.Root, name string) (*os.File, fs.FileInfo, error) {
	f, err := r.OpenFile(name, os.O_RDONLY|oNonblock, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s: not a regular file", name)
	}
	return f, fi, nil
}

func readJSON(r *os.Root, name string, v any) error {
	f, _, err := openRegular(r, name)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxJSON+1))
	if err != nil {
		return err
	}
	if len(data) > maxJSON {
		return fmt.Errorf("%s: larger than %d bytes", name, maxJSON)
	}
	return json.Unmarshal(data, v)
}

// createTemp makes a new file in r that nobody else can have opened or linked.
func createTemp(r *os.Root, prefix string, perm os.FileMode) (*os.File, string, error) {
	for range 10 {
		b := make([]byte, 8)
		rand.Read(b)
		name := prefix + hex.EncodeToString(b)
		f, err := r.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, name, err
	}
	return nil, "", errors.New("cannot create a temporary file")
}

// writeJSON replaces name atomically: a new file renamed over the old one.
// The rename replaces a symlink planted at name instead of writing through it.
// The directory is 0700, so perm only matters between copan and root: the
// installer's result is 0644 for the agent to read.
func writeJSON(r *os.Root, name string, v any, perm os.FileMode) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, tmp, err := createTemp(r, "."+name+"-", perm)
	if err != nil {
		return err
	}
	err = f.Chmod(perm) // not reduced by the umask
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, name)
	}
	if err != nil {
		r.Remove(tmp)
	}
	return err
}

// ReadResult returns the installer's last result; ok is false without one.
func ReadResult(dir string) (Result, bool) {
	r, err := openDir(dir)
	if err != nil {
		return Result{}, false
	}
	defer r.Close()
	return readResult(r)
}

func readResult(r *os.Root) (Result, bool) {
	var res Result
	if err := readJSON(r, ResultFile, &res); err != nil {
		return Result{}, false
	}
	return res, res.Version != "" && res.State != ""
}

// removeStaged deletes staged binaries and leftover temp files, except keep.
func removeStaged(r *os.Root, keep string) {
	d, err := r.Open(".")
	if err != nil {
		return
	}
	names, _ := d.Readdirnames(-1)
	d.Close()
	for _, n := range names {
		if n != keep && (strings.HasPrefix(n, stagedPrefix) || strings.HasPrefix(n, "."+stagedPrefix)) {
			r.Remove(n)
		}
	}
}

func removeIfExists(r *os.Root, name string) error {
	if err := r.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
