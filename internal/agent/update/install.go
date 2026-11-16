// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// DefaultHealthTimeout is how long a new agent has to get a Report accepted
// before the installer puts the previous binary back.
const DefaultHealthTimeout = 5 * time.Minute

// Installer is `copan-agent install-update`, run as root by
// copan-agent-update.service when the agent has staged a release. It is the
// currently installed, root-owned binary, so its own Keys and Version decide;
// nothing the copan user wrote is trusted: the staged file is copied into the
// binary's directory first, and that copy is what gets verified and installed.
type Installer struct {
	Dir     string // update directory; DefaultDir
	Bin     string // installed binary, /usr/local/bin/copan-agent
	Version string // of this binary, i.e. what is installed
	Arch    string // default runtime.GOARCH
	Keys    []ed25519.PublicKey
	// Restart restarts the agent service (systemctl restart copan-agent).
	Restart func(ctx context.Context) error
	Timeout time.Duration // for the health marker; default DefaultHealthTimeout
	Poll    time.Duration // default 5s
	Log     *slog.Logger
	Now     func() time.Time
	// Sleep waits between polls; tests replace it to run without delay.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Outcome of Run, for the exit status and tests.
var (
	ErrNothingStaged = errors.New("nothing staged")
	ErrRolledBack    = errors.New("rolled back")
)

func (i *Installer) defaults() {
	if i.Arch == "" {
		i.Arch = runtime.GOARCH
	}
	if i.Timeout <= 0 {
		i.Timeout = DefaultHealthTimeout
	}
	if i.Poll <= 0 {
		i.Poll = 5 * time.Second
	}
	if i.Log == nil {
		i.Log = slog.Default()
	}
	if i.Now == nil {
		i.Now = time.Now
	}
	if i.Sleep == nil {
		i.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
}

func (i *Installer) prev() string { return i.Bin + ".prev" }

// Run installs what the agent staged, if anything. It returns nil when the new
// binary is in place and reported, ErrNothingStaged when there was nothing to
// do, an error wrapping ErrRolledBack after a rollback, and any other error
// when the release was rejected (the installed binary is unchanged). On a
// cancelled ctx it stops where it is: the ready file stays, and the next run
// resumes.
func (i *Installer) Run(ctx context.Context) error {
	i.defaults()
	if i.Restart == nil {
		return errors.New("installer: no Restart")
	}
	root, err := openDir(i.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNothingStaged
	}
	if err != nil {
		return err
	}
	defer root.Close()

	var rd Ready
	switch err := readJSON(root, ReadyFile, &rd); {
	case errors.Is(err, fs.ErrNotExist):
		return ErrNothingStaged
	case err != nil:
		removeIfExists(root, ReadyFile)
		return fmt.Errorf("unreadable %s: %w", ReadyFile, err)
	}

	m, err := Verify(i.Keys, rd.Manifest, rd.Signature)
	if err != nil {
		return i.reject(root, rd.Version, err)
	}
	switch {
	case m.Version != rd.Version:
		return i.reject(root, m.Version, fmt.Errorf("ready file names %q, the signed manifest %s", rd.Version, m.Version))
	case m.Arch != i.Arch:
		return i.reject(root, m.Version, fmt.Errorf("release is for %s, this host runs %s", m.Arch, i.Arch))
	case rd.File != stagedName(m.Version):
		return i.reject(root, m.Version, fmt.Errorf("staged file %q, want %q", rd.File, stagedName(m.Version)))
	}

	c, err := Compare(m.Version, i.Version)
	if err != nil {
		return i.reject(root, m.Version, err)
	}
	switch {
	case c < 0:
		return i.reject(root, m.Version, fmt.Errorf("release %s is older than the installed %s: downgrades are refused", m.Version, i.Version))
	case c == 0:
		// This binary is the new release: a previous run swapped it in and
		// was interrupted (reboot) before the agent proved it works.
		i.Log.Info("resuming: waiting for the installed release to report", "version", m.Version)
		return i.await(ctx, root, m)
	}
	return i.install(ctx, root, m, rd.File)
}

func (i *Installer) install(ctx context.Context, root *os.Root, m Manifest, staged string) error {
	i.Log.Info("installing a staged release", "version", m.Version, "installed", i.Version, "bin", i.Bin)
	tmp, err := i.copyVerified(root, staged, m)
	if err != nil {
		return i.reject(root, m.Version, err)
	}
	defer os.Remove(tmp) // gone by then on success: renamed into place
	if err := checkRuns(ctx, tmp, m.Version); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return i.reject(root, m.Version, err)
	}
	if err := copyFile(i.Bin, i.prev()); err != nil {
		return i.reject(root, m.Version, fmt.Errorf("keep the previous binary: %w", err))
	}
	if err := removeIfExists(root, HealthyFile); err != nil {
		return i.reject(root, m.Version, err)
	}
	if err := os.Rename(tmp, i.Bin); err != nil {
		return i.reject(root, m.Version, err)
	}
	i.Log.Info("new binary in place; restarting the agent", "version", m.Version, "previous", i.prev())
	if err := i.Restart(ctx); err != nil {
		return i.rollback(ctx, root, m, fmt.Sprintf("restart failed: %v", err))
	}
	return i.await(ctx, root, m)
}

// copyVerified copies the staged file next to the binary (root-owned
// directory) while hashing it, and returns the copy only if it matches the
// signed size and SHA-256. Checking the copy, not the source, means the copan
// user can't swap the file between the check and the install.
func (i *Installer) copyVerified(root *os.Root, staged string, m Manifest) (string, error) {
	src, fi, err := openRegular(root, staged)
	if err != nil {
		return "", fmt.Errorf("staged binary: %w", err)
	}
	defer src.Close()
	if fi.Size() != m.Size {
		return "", fmt.Errorf("staged binary is %d bytes, signed size %d", fi.Size(), m.Size)
	}
	dst, err := os.CreateTemp(filepath.Dir(i.Bin), "."+filepath.Base(i.Bin)+".new-*")
	if err != nil {
		return "", err
	}
	tmp := dst.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, m.Size+1))
	if err == nil {
		err = dst.Chmod(0o755)
	}
	if err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
	case n != m.Size:
		err = fmt.Errorf("staged binary changed while copying: %d bytes, signed size %d", n, m.Size)
	case HashHex(h.Sum(nil)) != m.SHA256:
		err = fmt.Errorf("sha256 mismatch: signed %s, staged %s", m.SHA256, HashHex(h.Sum(nil)))
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// await waits for the health marker of m.Version; without it in Timeout, it
// rolls back.
func (i *Installer) await(ctx context.Context, root *os.Root, m Manifest) error {
	deadline := i.Now().Add(i.Timeout)
	for {
		var h Healthy
		if err := readJSON(root, HealthyFile, &h); err == nil && h.Version == m.Version {
			return i.commit(root, m)
		}
		if !i.Now().Before(deadline) {
			return i.rollback(ctx, root, m, fmt.Sprintf("copan-agent %s did not report to the server within %s", m.Version, i.Timeout))
		}
		if err := i.Sleep(ctx, i.Poll); err != nil {
			return err // stopped: the ready file stays, the next run resumes
		}
	}
}

func (i *Installer) commit(root *os.Root, m Manifest) error {
	i.finish(root, Result{Version: m.Version, State: ResultInstalled})
	i.Log.Info("update installed; the new agent reported", "version", m.Version)
	return nil
}

func (i *Installer) rollback(ctx context.Context, root *os.Root, m Manifest, reason string) error {
	i.Log.Error("rolling back", "version", m.Version, "reason", reason)
	if _, err := os.Stat(i.prev()); err != nil {
		i.finish(root, Result{Version: m.Version, State: ResultFailed, Error: reason + "; no previous binary to roll back to"})
		return fmt.Errorf("%s; cannot roll back: %w", reason, err)
	}
	if err := os.Rename(i.prev(), i.Bin); err != nil {
		i.finish(root, Result{Version: m.Version, State: ResultFailed, Error: reason + "; rollback failed: " + err.Error()})
		return fmt.Errorf("%s; rollback failed: %w", reason, err)
	}
	// Restart even if ctx is done: never leave the agent stopped.
	if err := i.Restart(context.WithoutCancel(ctx)); err != nil {
		i.Log.Error("restart after rollback failed", "err", err)
	}
	i.finish(root, Result{Version: m.Version, State: ResultRolledBack, Error: reason})
	return fmt.Errorf("%w: %s", ErrRolledBack, reason)
}

func (i *Installer) reject(root *os.Root, version string, err error) error {
	i.Log.Error("staged release rejected; the installed binary is unchanged", "version", version, "err", err)
	if version != "" {
		i.finish(root, Result{Version: version, State: ResultFailed, Error: err.Error()})
	} else {
		i.finish(root, Result{})
	}
	return err
}

// finish records the result (if any) and clears the hand-over files.
func (i *Installer) finish(root *os.Root, r Result) {
	if r.State != "" {
		r.At = i.Now().UTC()
		if err := writeJSON(root, ResultFile, r, 0o644); err != nil {
			i.Log.Warn("cannot write the result for the agent", "err", err)
		}
	}
	removeStaged(root, "")
	if err := removeIfExists(root, ReadyFile); err != nil {
		i.Log.Warn("cannot remove the ready file", "err", err)
	}
}

// copyFile copies src to dst atomically with src's permissions. Both are in
// the binary's root-owned directory.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+"-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Chmod(fi.Mode().Perm())
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
