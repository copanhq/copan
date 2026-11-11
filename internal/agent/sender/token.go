// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package sender

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Token prefixes tell the two kinds apart on disk (and when someone cats the file).
const (
	EnrollPrefix = "enroll_" // one-time, from the dashboard's "Add server"; exchanged via Register
	TokenPrefix  = "copan_"  // long-lived server token
)

var errToken = errors.New("token")

// IsEnrollment reports whether tok is a one-time enrollment token.
func IsEnrollment(tok string) bool { return strings.HasPrefix(tok, EnrollPrefix) }

// tokenSource reads the token file, re-reading it when it changes, so a token
// replaced by Register or by an admin is picked up without a restart.
type tokenSource struct {
	path string

	mu    sync.Mutex
	mod   time.Time
	size  int64
	token string
}

func (t *tokenSource) Token() (string, error) {
	fi, err := os.Stat(t.path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errToken, err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("%w: %s has mode %04o; it must not be readable by group or others (chmod 600)", errToken, t.path, perm)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && fi.ModTime().Equal(t.mod) && fi.Size() == t.size {
		return t.token, nil
	}
	data, err := os.ReadFile(t.path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errToken, err)
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", fmt.Errorf("%w: %s is empty", errToken, t.path)
	}
	t.token, t.mod, t.size = tok, fi.ModTime(), fi.Size()
	return tok, nil
}

// replace writes a new token atomically: a crash halfway must never leave an
// empty or partial token file, or the server is locked out.
func (t *tokenSource) replace(tok string) error {
	dir := filepath.Dir(t.path)
	f, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.WriteString(tok + "\n")
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, t.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	t.mu.Lock()
	t.token = "" // force a re-read with the new mtime
	t.mu.Unlock()
	return nil
}
