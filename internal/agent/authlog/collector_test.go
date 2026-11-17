// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package authlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeJournal serves entries after the cursor in args, like journalctl.
type fakeJournal struct {
	entries []map[string]any
	calls   [][]string
	err     error // returned by Close
	openErr error
	read    int // entries handed out by the last call
}

func (f *fakeJournal) journal(_ context.Context, args []string) (io.ReadCloser, error) {
	f.calls = append(f.calls, args)
	if f.openErr != nil {
		return nil, f.openErr
	}
	start := 0
	for _, a := range args {
		if c, ok := strings.CutPrefix(a, "--after-cursor="); ok {
			start = slices.IndexFunc(f.entries, func(e map[string]any) bool { return e["__CURSOR"] == c }) + 1
		}
	}
	var b strings.Builder
	b.WriteString("-- No entries --\n") // not JSON: skipped
	for _, e := range f.entries[start:] {
		j, _ := json.Marshal(e)
		b.Write(j)
		b.WriteByte('\n')
	}
	f.read = len(f.entries) - start
	return closer{strings.NewReader(b.String()), f.err}, nil
}

type closer struct {
	io.Reader
	err error
}

func (c closer) Close() error { return c.err }

func ent(i int, ident, pid, msg string) map[string]any {
	return map[string]any{
		"__CURSOR":             fmt.Sprintf("s=abc;i=%x", i),
		"__REALTIME_TIMESTAMP": fmt.Sprint(time.Date(2026, 11, 17, 10, 0, i, 0, time.UTC).UnixMicro()),
		"SYSLOG_IDENTIFIER":    ident, "_PID": pid, "PRIORITY": "6", "MESSAGE": msg,
	}
}

func newCollector(t *testing.T, j *fakeJournal) *Collector {
	return &Collector{Journal: j.journal, StateFile: filepath.Join(t.TempDir(), "auth-logs.json"),
		Now: func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) }}
}

func collect(t *testing.T, c *Collector) *Sample {
	t.Helper()
	res, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res == nil {
		return nil
	}
	s := res.(Sample)
	return &s
}

func TestCollect(t *testing.T) {
	j := &fakeJournal{entries: []map[string]any{
		ent(1, "sshd", "100", "Accepted publickey for deploy from 203.0.113.7 port 1 ssh2: ED25519 SHA256:x"),
		ent(2, "CRON", "200", "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"),
		ent(3, "sudo", "300", "deploy : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/id"),
		ent(4, "systemd-logind", "1", "New session 5 of user deploy."),
	}}
	c := newCollector(t, j)
	s := collect(t, c)
	if s == nil || len(s.Lines) != 3 || s.Skipped != 1 {
		t.Fatalf("sample = %+v", s)
	}
	if !slices.Contains(j.calls[0], "--since=@"+fmt.Sprint(time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC).Unix())) ||
		!slices.Contains(j.calls[0], "SYSLOG_FACILITY=4") || !slices.Contains(j.calls[0], "SYSLOG_FACILITY=10") {
		t.Errorf("first call = %q: the last day of auth and authpriv", j.calls[0])
	}
	l := s.Lines[0]
	if l.Ident != "sshd" || l.PID != 100 || l.Priority != 6 || !l.Time.Equal(time.Date(2026, 11, 17, 10, 0, 1, 0, time.UTC)) ||
		l.Event == nil || l.Event.Type != SSHLogin || l.ID == 0 || l.ID == s.Lines[1].ID {
		t.Errorf("line = %+v", l)
	}
	if s.Lines[2].Event != nil {
		t.Errorf("logind line event = %+v", s.Lines[2].Event)
	}

	// Not committed (enqueue failed): the same entries again.
	if s := collect(t, c); s == nil || len(s.Lines) != 3 {
		t.Fatalf("uncommitted rerun = %+v", s)
	}
	c.Commit()
	if s := collect(t, c); s != nil {
		t.Fatalf("after commit = %+v, want nothing new", s)
	}
	if last := j.calls[len(j.calls)-1]; !slices.Contains(last, "--after-cursor=s=abc;i=4") {
		t.Errorf("call after commit = %q", last)
	}

	// A restart picks up at the saved cursor.
	j.entries = append(j.entries, ent(5, "su", "400", "(to root) deploy on pts/0"))
	c2 := &Collector{Journal: j.journal, StateFile: c.StateFile, Now: c.Now}
	if s := collect(t, c2); s == nil || len(s.Lines) != 1 || s.Lines[0].Event.Type != Su {
		t.Fatalf("after restart = %+v", s)
	}
}

func TestCollectBudget(t *testing.T) {
	j := &fakeJournal{}
	for i := range maxLines + 10 {
		j.entries = append(j.entries, ent(i, "sshd", "1", "Invalid user x from 198.51.100.1 port 1"))
	}
	c := newCollector(t, j)
	if s := collect(t, c); s == nil || len(s.Lines) != maxLines {
		t.Fatalf("first = %d lines, want %d", len(s.Lines), maxLines)
	}
	c.Commit()
	if s := collect(t, c); s == nil || len(s.Lines) != 10 {
		t.Fatalf("second = %+v, want the 10 left", s)
	}
}

func TestDedupePreauth(t *testing.T) {
	j := &fakeJournal{entries: []map[string]any{
		// password server: one counted per attempt, the close is not
		ent(1, "sshd", "10", "Failed password for root from 198.51.100.4 port 1 ssh2"),
		ent(2, "sshd", "10", "Failed password for root from 198.51.100.4 port 1 ssh2"),
		ent(3, "sshd", "10", "Connection closed by authenticating user root 198.51.100.4 port 1 [preauth]"),
		// key-only server: only the close
		ent(4, "sshd-session", "11", "Connection closed by authenticating user root 198.51.100.5 port 1 [preauth]"),
		// invalid user: the Invalid line counts, the close doesn't
		ent(5, "sshd", "12", "Invalid user admin from 198.51.100.6 port 1"),
		ent(6, "sshd", "12", "Disconnected from invalid user admin 198.51.100.6 port 1 [preauth]"),
	}}
	s := collect(t, newCollector(t, j))
	var failed []string
	for _, l := range s.Lines {
		if l.Event != nil {
			failed = append(failed, fmt.Sprint(l.PID))
		}
	}
	if want := []string{"10", "10", "11", "12"}; !slices.Equal(failed, want) || len(s.Lines) != 6 {
		t.Errorf("failed events by pid = %v, want %v (lines %d, all kept)", failed, want, len(s.Lines))
	}
}

func TestCollectErrors(t *testing.T) {
	t.Run("no journalctl", func(t *testing.T) {
		c := newCollector(t, &fakeJournal{openErr: &exec.Error{Name: "journalctl", Err: exec.ErrNotFound}})
		if s := collect(t, c); s != nil {
			t.Errorf("sample = %+v", s)
		}
	})
	t.Run("not in systemd-journal", func(t *testing.T) {
		j := &fakeJournal{entries: []map[string]any{ent(1, "sshd", "1", "Invalid user x from 198.51.100.1 port 1")}, err: ErrNoSystemJournal}
		c := newCollector(t, j)
		if s := collect(t, c); s != nil {
			t.Errorf("sample = %+v, want nothing (only the agent's own journal)", s)
		}
		c.Commit()
		if c.state.Cursor != "" {
			t.Errorf("cursor moved to %q", c.state.Cursor)
		}
	})
	t.Run("bad cursor starts over", func(t *testing.T) {
		j := &fakeJournal{err: fmt.Errorf("%w: Failed to seek to cursor: Invalid argument", ErrBadCursor)}
		c := newCollector(t, j)
		c.state = &state{Version: stateVersion, Cursor: "garbage"}
		if s := collect(t, c); s != nil {
			t.Errorf("sample = %+v", s)
		}
		c.Commit()
		j.err = nil
		collect(t, c)
		if last := j.calls[len(j.calls)-1]; slices.ContainsFunc(last, func(a string) bool { return strings.HasPrefix(a, "--after-cursor") }) {
			t.Errorf("after reset = %q, want --since", last)
		}
	})
	t.Run("journalctl fails", func(t *testing.T) {
		c := newCollector(t, &fakeJournal{err: errors.New("journalctl: exit status 1: boom")})
		if _, err := c.Collect(context.Background()); err == nil {
			t.Error("no error")
		}
	})
}

func TestJournalError(t *testing.T) {
	exit := errors.New("exit status 1")
	for _, tt := range []struct {
		stderr string
		err    error
		cut    bool
		want   error
	}{
		{"", nil, false, nil},
		{"", exit, true, nil}, // killed after the budget
		{"Failed to seek to cursor: Invalid argument\n", exit, false, ErrBadCursor},
		{"Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n", nil, false, ErrNoSystemJournal},
		{"No journal files were opened due to insufficient permissions.", exit, false, ErrNoSystemJournal},
	} {
		got := journalError(tt.stderr, tt.err, tt.cut)
		if (tt.want == nil) != (got == nil) || (tt.want != nil && !errors.Is(got, tt.want)) {
			t.Errorf("journalError(%q, %v, %v) = %v, want %v", tt.stderr, tt.err, tt.cut, got, tt.want)
		}
	}
	if got := journalError("Something odd\n", exit, false); got == nil || !strings.Contains(got.Error(), "Something odd") {
		t.Errorf("other failure = %v", got)
	}
}

func TestEntryMessageBytes(t *testing.T) {
	var e entry
	if err := json.Unmarshal([]byte(`{"__CURSOR":"c","MESSAGE":[104,105,255]}`), &e); err != nil {
		t.Fatal(err)
	}
	if got := e.message(); got != "hi�" {
		t.Errorf("message = %q", got)
	}
}
