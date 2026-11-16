// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
)

// After a download or I/O error the next offer is tried this much later.
const defaultRetryAfter = 5 * time.Minute

// Stager runs inside the unprivileged agent. When the server offers a newer
// release it downloads the binary into Dir, checks it against the signed
// manifest, makes sure it runs, and writes ReadyFile for the root installer.
// It never touches the installed binary.
type Stager struct {
	Dir       string // DefaultDir
	ServerURL string // the release URL path is resolved against it
	Version   string // of the running agent
	Arch      string // default runtime.GOARCH
	Keys      []ed25519.PublicKey
	HTTP      *http.Client
	Log       *slog.Logger
	Now       func() time.Time
	// RetryAfter: how long to wait after a transient failure; default 5m.
	RetryAfter time.Duration

	mu        sync.Mutex
	status    *agentv1.UpdateStatus
	busy      bool
	failed    map[string]bool      // version → rejected for good (this process)
	blocked   map[string]bool      // version → rolled back on this host (ResultFile)
	retryAt   map[string]time.Time // version → transient failure, not before
	reported  bool
	startOnce sync.Once
}

// Enabled reports whether this build can verify releases at all.
func (s *Stager) Enabled() bool { return s != nil && len(s.Keys) > 0 }

func (s *Stager) init() {
	s.startOnce.Do(func() {
		if s.Arch == "" {
			s.Arch = runtime.GOARCH
		}
		if s.Log == nil {
			s.Log = slog.Default()
		}
		if s.Now == nil {
			s.Now = time.Now
		}
		if s.HTTP == nil {
			s.HTTP = &http.Client{
				Timeout: 10 * time.Minute,
				Transport: &http.Transport{
					Proxy:                 http.ProxyFromEnvironment, // as the sender: some hosts only reach out through a proxy
					TLSHandshakeTimeout:   10 * time.Second,
					ResponseHeaderTimeout: 30 * time.Second,
				},
			}
		}
		if s.RetryAfter <= 0 {
			s.RetryAfter = defaultRetryAfter
		}
		s.failed = map[string]bool{}
		s.blocked = map[string]bool{}
		s.retryAt = map[string]time.Time{}
		s.status = s.initialStatus()
	})
}

// initialStatus picks up what the installer did before this process started.
func (s *Stager) initialStatus() *agentv1.UpdateStatus {
	st := &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_IDLE, ChangedAt: timestamppb.New(s.Now())}
	root, err := openDir(s.Dir)
	if err != nil {
		return st // no update directory yet: never updated
	}
	defer root.Close()
	if r, ok := readResult(root); ok {
		at := timestamppb.New(r.At)
		switch r.State {
		case ResultInstalled:
			if r.Version == s.Version {
				st = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_INSTALLED, Version: r.Version, ChangedAt: at}
			}
		case ResultRolledBack:
			// The new binary never reported from this host: offering it again
			// would loop install → rollback. Only a newer release goes ahead.
			s.blocked[r.Version] = true
			if Newer(r.Version, s.Version) {
				st = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_ROLLED_BACK, Version: r.Version, Error: r.Error, ChangedAt: at}
			}
		case ResultFailed:
			if Newer(r.Version, s.Version) {
				st = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_FAILED, Version: r.Version, Error: r.Error, ChangedAt: at}
			}
			s.failed[r.Version] = true
		}
	}
	var rd Ready
	if err := readJSON(root, ReadyFile, &rd); err == nil && Newer(rd.Version, s.Version) {
		st = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_STAGED, Version: rd.Version, ChangedAt: timestamppb.New(s.Now())}
	}
	return st
}

// Status is sent with every report; nil when self-update is off.
func (s *Stager) Status() *agentv1.UpdateStatus {
	if !s.Enabled() {
		return nil
	}
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status.GetState() == agentv1.UpdateState_UPDATE_STATE_STAGED {
		s.checkInstaller()
	}
	return s.status
}

// checkInstaller notices the installer rejecting a staged release: it removes
// ReadyFile and leaves a result while this process keeps running. (When it
// installs, it restarts the agent instead.) Called with mu held.
func (s *Stager) checkInstaller() {
	root, err := openDir(s.Dir)
	if err != nil {
		return
	}
	defer root.Close()
	if _, err := root.Lstat(ReadyFile); err == nil {
		return
	}
	r, ok := readResult(root)
	if !ok || r.Version != s.status.GetVersion() {
		// The installer took the hand-over without a word about this version
		// (it was replacing another one): stage again on the next offer.
		s.status = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_IDLE, ChangedAt: timestamppb.New(s.Now())}
		return
	}
	switch r.State {
	case ResultFailed:
		s.failed[r.Version] = true
		s.status = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_FAILED, Version: r.Version, Error: r.Error, ChangedAt: timestamppb.New(r.At)}
	case ResultRolledBack:
		s.blocked[r.Version] = true
		s.status = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_ROLLED_BACK, Version: r.Version, Error: r.Error, ChangedAt: timestamppb.New(r.At)}
	}
}

func (s *Stager) setStatus(state agentv1.UpdateState, version, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = &agentv1.UpdateStatus{State: state, Version: version, Error: msg, ChangedAt: timestamppb.New(s.Now())}
}

// Reported is called after every accepted Report. The first one leaves the
// marker the root installer waits for before it keeps a new binary.
func (s *Stager) Reported() {
	if s == nil || s.Dir == "" {
		return
	}
	s.init()
	s.mu.Lock()
	done := s.reported
	s.reported = true
	s.mu.Unlock()
	if done {
		return
	}
	if _, err := os.Stat(s.Dir); err != nil && !s.Enabled() {
		return // no self-update here, and no installer waiting on this binary
	}
	root, err := s.openDir()
	if err != nil {
		s.Log.Warn("self-update: cannot open the update directory", "dir", s.Dir, "err", err)
		return
	}
	defer root.Close()
	if err := writeJSON(root, HealthyFile, Healthy{Version: s.Version, At: s.Now().UTC()}, 0o600); err != nil {
		s.Log.Warn("self-update: cannot write the health marker; an update in progress will be rolled back", "err", err)
	}
}

// Offer starts staging u in the background unless it is not newer, already
// staged, known bad, or something is already in progress. The server repeats
// the offer on every report, so ignoring one is always safe.
func (s *Stager) Offer(ctx context.Context, u *agentv1.AgentUpdate) {
	if !s.Enabled() || u == nil {
		return
	}
	s.init()
	v := u.GetVersion()
	if !Newer(v, s.Version) {
		return // also refuses downgrades and junk versions before any download
	}
	s.mu.Lock()
	switch {
	case s.busy, s.failed[v], s.blocked[v], s.Now().Before(s.retryAt[v]):
		s.mu.Unlock()
		return
	case s.status.GetState() == agentv1.UpdateState_UPDATE_STATE_STAGED && s.status.GetVersion() == v:
		s.mu.Unlock()
		return
	}
	s.busy = true
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.busy = false
			s.mu.Unlock()
		}()
		s.Stage(ctx, u)
	}()
}

// errPermanent marks failures retrying won't fix.
type errPermanent struct{ error }

func (e errPermanent) Unwrap() error { return e.error }

func permanent(format string, args ...any) error {
	return errPermanent{fmt.Errorf(format, args...)}
}

// Stage downloads, verifies and hands over u synchronously, and records the
// outcome in Status. Offer calls it in the background.
func (s *Stager) Stage(ctx context.Context, u *agentv1.AgentUpdate) error {
	s.init()
	v := u.GetVersion()
	s.setStatus(agentv1.UpdateState_UPDATE_STATE_DOWNLOADING, v, "")
	s.Log.Info("self-update: staging a new release", "version", v, "running", s.Version)

	err := s.stage(ctx, u)
	if err == nil {
		s.setStatus(agentv1.UpdateState_UPDATE_STATE_STAGED, v, "")
		s.Log.Info("self-update: release staged; waiting for copan-agent-update.service to install it", "version", v)
		return nil
	}
	if ctx.Err() != nil {
		s.setStatus(agentv1.UpdateState_UPDATE_STATE_IDLE, "", "")
		return err
	}
	var pe errPermanent
	if errors.As(err, &pe) {
		s.mu.Lock()
		s.failed[v] = true
		s.mu.Unlock()
		s.setStatus(agentv1.UpdateState_UPDATE_STATE_FAILED, v, err.Error())
		s.Log.Error("self-update: release rejected", "version", v, "err", err)
		return err
	}
	s.mu.Lock()
	s.retryAt[v] = s.Now().Add(s.RetryAfter)
	s.mu.Unlock()
	s.setStatus(agentv1.UpdateState_UPDATE_STATE_DOWNLOADING, v, "retrying: "+err.Error())
	s.Log.Warn("self-update: staging failed; will retry", "version", v, "err", err, "retry_in", s.RetryAfter)
	return err
}

func (s *Stager) stage(ctx context.Context, u *agentv1.AgentUpdate) error {
	// Signature first: nothing unsigned is downloaded, let alone run.
	m, err := Verify(s.Keys, u.GetManifest(), u.GetSignature())
	if err != nil {
		return errPermanent{err}
	}
	if m.Version != u.GetVersion() {
		return permanent("offered as %s, but the signed manifest says %s", u.GetVersion(), m.Version)
	}
	if err := m.Check(s.Version, s.Arch); err != nil {
		return errPermanent{err}
	}
	src, err := s.resolve(u.GetUrl())
	if err != nil {
		return errPermanent{err}
	}

	root, err := s.openDir()
	if err != nil {
		return err
	}
	defer root.Close()
	name := stagedName(m.Version)
	removeStaged(root, "") // older staged releases and half-written files
	if err := s.download(ctx, root, src, name, m); err != nil {
		root.Remove(name)
		return err
	}
	if err := checkRuns(ctx, filepath.Join(s.Dir, name), m.Version); err != nil {
		root.Remove(name)
		return errPermanent{err}
	}
	return writeJSON(root, ReadyFile, Ready{
		Version: m.Version, File: name, Manifest: u.GetManifest(), Signature: u.GetSignature(),
	}, 0o600)
}

// openDir creates the update directory on first use (the agent owns it).
func (s *Stager) openDir() (*os.Root, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	return openDir(s.Dir)
}

// resolve accepts only a path on the agent's own server: an update can never
// make the agent fetch from somewhere else.
func (s *Stager) resolve(p string) (string, error) {
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(p, "//") {
		return "", fmt.Errorf("release url %q must be a path on the server", p)
	}
	return strings.TrimRight(s.ServerURL, "/") + u.RequestURI(), nil
}

func (s *Stager) download(ctx context.Context, root *os.Root, src, name string, m Manifest) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return err
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", src, resp.Status)
	}

	f, tmp, err := createTemp(root, "."+name+"-", 0o700)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, m.Size+1))
	if err == nil {
		err = f.Chmod(0o755)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != m.Size {
		// A short read is a broken transfer; a long one is not the release.
		if n < m.Size {
			return fmt.Errorf("download truncated: %d of %d bytes", n, m.Size)
		}
		return permanent("download is larger than the signed size %d", m.Size)
	}
	if got := HashHex(h.Sum(nil)); got != m.SHA256 {
		return permanent("sha256 mismatch: signed %s, downloaded %s", m.SHA256, got)
	}
	return root.Rename(tmp, name)
}

// checkRuns runs `<bin> version` and expects exactly the release version:
// a binary for the wrong libc, a truncated file or a mislabeled build fails here.
func checkRuns(ctx context.Context, bin, want string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "version")
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	cmd.Env = []string{} // nothing from the agent's environment
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s version: %w", filepath.Base(bin), err)
	}
	if got := strings.TrimSpace(out.String()); got != want {
		return fmt.Errorf("%s version printed %q, want %q", filepath.Base(bin), got, want)
	}
	return nil
}
