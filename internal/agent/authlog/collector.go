// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package authlog reads the auth and authpriv entries of the systemd
// journal: what rsyslog would write to /var/log/auth.log (sshd, sudo, su,
// PAM, useradd and friends, systemd-logind). Every entry is sent as a line;
// the ones the agent understands also carry an Event (a login, a sudo
// command, a user added to a group).
//
// The agent reads the system journal as a member of the systemd-journal
// group (adm on Debian/Ubuntu also works); install.sh adds both.
package authlog

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	interval     = 10 * time.Second
	DefaultState = "/var/lib/copan/auth-logs.json"
	stateVersion = 1
	// Per collection: a backlog (install, an outage) is sent over several.
	maxLines = 5000
	maxBytes = 2 << 20
	maxText  = 16 << 10
	// The first run, and one after the cursor is lost, starts this far back.
	firstHistory = 24 * time.Hour
	// sshd processes remembered for deduplicating failed-login lines.
	maxSSHDs = 4096
)

// Sample is one collection: the entries since the last one, oldest first.
type Sample struct {
	Lines   []Line
	Skipped int // routine entries not sent: cron's PAM sessions
}

// Line is one journal entry.
type Line struct {
	ID       uint64 // hash of the journal cursor: stable across resends
	Time     time.Time
	Ident    string // SYSLOG_IDENTIFIER: sshd, sudo, su, useradd, systemd-logind...
	PID      int    // 0: unknown
	Priority int    // syslog 0 (emerg) … 7 (debug); -1 unknown
	Message  string
	Event    *Event // nil: nothing the agent recognizes
}

// Collector implements collect.Collector and run.Committer: the cursor
// moves on only once the sample is in the agent's queue, so a failed
// enqueue or a crash reads the same entries again (the server stores each
// once, by ID).
type Collector struct {
	Journal   Journal // default: journalctl
	StateFile string  // default DefaultState
	Log       *slog.Logger
	Now       func() time.Time
	// Paused, when it says so, skips reading: the agent's queue is full and
	// the journal is the better buffer.
	Paused func() bool

	mu      sync.Mutex
	state   *state
	pending *state
	sshd    map[int]bool // sshd pid → a failed attempt was already counted for it
	warned  map[string]bool
}

type state struct {
	Version int    `json:"version"`
	Cursor  string `json:"cursor"`
}

func (*Collector) Name() string            { return "authlogs" }
func (*Collector) Interval() time.Duration { return interval }

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Collector) log() *slog.Logger { return cmp.Or(c.Log, slog.Default()) }

func (c *Collector) stateFile() string { return cmp.Or(c.StateFile, DefaultState) }

func (c *Collector) warnOnce(msg string, args ...any) {
	if c.warned == nil {
		c.warned = map[string]bool{}
	}
	if !c.warned[msg] {
		c.warned[msg] = true
		c.log().Warn(msg, args...)
	}
}

// Collect reads the entries after the committed cursor, up to maxLines or
// maxBytes. It returns nil when there is nothing new.
func (c *Collector) Collect(ctx context.Context) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = nil
	if c.Paused != nil && c.Paused() {
		c.warnOnce("auth logs: agent queue is full, reading paused until the server takes reports again")
		return nil, nil
	}
	if c.state == nil {
		c.state = c.load()
	}
	if c.sshd == nil {
		c.sshd = map[int]bool{}
	}
	journal := c.Journal
	if journal == nil {
		journal = execJournal
	}

	st := *c.state
	r, err := journal(ctx, journalArgs(st.Cursor, c.now().Add(-firstHistory)))
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			c.warnOnce("auth logs: journalctl not found; auth logs are read from the systemd journal only")
			return nil, nil
		}
		return nil, err
	}
	var out Sample
	size := 0
	rerr := readEntries(r, func(e entry) bool {
		st.Cursor = e.Cursor
		l, ok := c.line(e)
		switch {
		case !ok:
		case skip(l):
			out.Skipped++
		default:
			out.Lines = append(out.Lines, l)
			size += len(l.Message) + len(l.Ident) + 64
		}
		return len(out.Lines) < maxLines && size < maxBytes
	})
	cerr := r.Close()
	switch {
	case errors.Is(cerr, ErrNoSystemJournal):
		c.warnOnce("auth logs: the agent can't read the system journal; run install.sh again (it adds the agent to the systemd-journal group), or add the copan user to that group and restart copan-agent")
		return nil, nil
	case errors.Is(cerr, ErrBadCursor):
		c.log().Warn("auth logs: saved journal position rejected, starting over from the last day", "err", cerr)
		c.pending = &state{Version: stateVersion}
		return nil, nil
	case cerr != nil:
		return nil, cerr
	case rerr != nil:
		return nil, rerr
	}
	if len(c.sshd) > maxSSHDs {
		clear(c.sshd)
	}
	c.pending = &st
	if len(out.Lines) == 0 && out.Skipped == 0 {
		return nil, nil
	}
	return out, nil
}

// Commit makes the last Collect's position permanent.
func (c *Collector) Commit() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		return
	}
	changed := c.state == nil || *c.pending != *c.state
	c.state, c.pending = c.pending, nil
	if !changed {
		return
	}
	if err := c.save(c.state); err != nil {
		c.warnOnce("auth log state not saved; a restart may resend entries", "file", c.stateFile(), "err", err)
	}
}

func (c *Collector) line(e entry) (Line, bool) {
	at, ok := e.time()
	if !ok {
		return Line{}, false
	}
	h := fnv.New64a()
	h.Write([]byte(e.Cursor))
	l := Line{ID: h.Sum64(), Time: at, Ident: e.ident(), PID: e.pid(), Priority: e.priority(), Message: e.message()}
	if len(l.Message) > maxText {
		l.Message = strings.ToValidUTF8(l.Message[:maxText], "")
	}
	l.Event = parse(l.Ident, l.Message)
	c.dedupe(&l)
	return l, true
}

// dedupe keeps one failed-login event per sshd process for the "closed
// while authenticating" lines: a password attempt logs "Failed password"
// and then the close, a key-only server logs only the close.
func (c *Collector) dedupe(l *Line) {
	ev := l.Event
	if ev == nil || ev.Type != SSHFailed || !isSSHD(l.Ident) || l.PID == 0 {
		return
	}
	if ev.Detail == detailPreauth && c.sshd[l.PID] {
		l.Event = nil
		return
	}
	c.sshd[l.PID] = true
}

// skip: cron's PAM session lines, two per job run (opened, closed). They
// are most of a quiet server's auth log and say nothing about access.
func skip(l Line) bool {
	switch strings.ToLower(l.Ident) {
	case "cron", "crond":
		return strings.HasPrefix(l.Message, "pam_unix(cron") || strings.HasPrefix(l.Message, "pam_unix(crond")
	}
	return false
}

func (c *Collector) load() *state {
	data, err := os.ReadFile(c.stateFile())
	if errors.Is(err, fs.ErrNotExist) {
		return &state{Version: stateVersion}
	}
	st := &state{}
	if err == nil {
		err = json.Unmarshal(data, st)
	}
	if err != nil || st.Version != stateVersion {
		c.log().Warn("auth log state unusable, starting from the last day", "file", c.stateFile(), "err", err)
		return &state{Version: stateVersion}
	}
	return st
}

// save writes the state atomically.
func (c *Collector) save(st *state) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	p := c.stateFile()
	tmp, err := os.CreateTemp(filepath.Dir(p), ".auth-logs-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}
