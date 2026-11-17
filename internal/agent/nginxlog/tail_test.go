// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginxlog

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// logDir is a temporary "/" with /var/log/nginx in it.
type logDir struct {
	t    *testing.T
	root string
}

func newLogDir(t *testing.T) *logDir {
	d := &logDir{t: t, root: t.TempDir()}
	if err := os.MkdirAll(filepath.Join(d.root, "var/log/nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *logDir) abs(p string) string { return filepath.Join(d.root, filepath.FromSlash(p)) }

func (d *logDir) write(p, s string) {
	d.t.Helper()
	if err := os.WriteFile(d.abs(p), []byte(s), 0o644); err != nil {
		d.t.Fatal(err)
	}
}

func (d *logDir) append(p, s string) {
	d.t.Helper()
	f, err := os.OpenFile(d.abs(p), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		d.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		d.t.Fatal(err)
	}
}

func (d *logDir) rename(from, to string) {
	d.t.Helper()
	if err := os.Rename(d.abs(from), d.abs(to)); err != nil {
		d.t.Fatal(err)
	}
}

// copytruncate does what logrotate's copytruncate does.
func (d *logDir) copytruncate(p, to string) {
	d.t.Helper()
	data, err := os.ReadFile(d.abs(p))
	if err != nil {
		d.t.Fatal(err)
	}
	d.write(to, string(data))
	if err := os.Truncate(d.abs(p), 0); err != nil {
		d.t.Fatal(err)
	}
}

// read tails p once and returns the lines.
func (d *logDir) read(p string, st fileState, known bool) (fileState, []string) {
	d.t.Helper()
	return d.readN(p, st, known, 64<<20)
}

func (d *logDir) readN(p string, st fileState, known bool, limit int64) (fileState, []string) {
	d.t.Helper()
	var lines []string
	nst, _, err := tail(os.DirFS(d.root), p, st, known, limit, func(l []byte, _ int64, _ string) { lines = append(lines, string(l)) })
	if err != nil {
		d.t.Fatal(err)
	}
	return nst, lines
}

func wantLines(t *testing.T, step string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: lines = %q, want %q", step, got, want)
	}
}

const access = "/var/log/nginx/access.log"

func TestTailReadsHistoryAndKeepsPartialLines(t *testing.T) {
	d := newLogDir(t)
	d.write(access, "old 1\nold 2\nhalf of old 3")
	st, lines := d.read(access, fileState{}, false)
	wantLines(t, "first sight", lines, "old 1", "old 2")

	d.append(access, " rest\nnew 1\nnew 2 still being writ")
	st, lines = d.read(access, st, true)
	wantLines(t, "after append", lines, "half of old 3 rest", "new 1")
	d.append(access, "ten\n")
	_, lines = d.read(access, st, true)
	wantLines(t, "completed", lines, "new 2 still being written")
}

func TestTailRotatedBacklogOverSeveralReads(t *testing.T) {
	d := newLogDir(t)
	d.write(access, "")
	st, _ := d.read(access, fileState{}, false)
	d.append(access, "a1\na2\na3\na4\n")
	d.rename(access, access+".1")
	d.write(access, "b1\n")
	var got []string
	for i := 0; i < 5; i++ {
		var lines []string
		st, lines = d.readN(access, st, true, 6) // two lines per read
		got = append(got, lines...)
	}
	wantLines(t, "drained in order", got, "a1", "a2", "a3", "a4", "b1")
	if st.Old != nil {
		t.Errorf("old file still pending: %+v", st.Old)
	}
}

func TestTailRenameRotation(t *testing.T) {
	d := newLogDir(t)
	d.write(access, "")
	st, _ := d.read(access, fileState{}, false)
	d.append(access, "a\nb\n")
	st, lines := d.read(access, st, true)
	wantLines(t, "before", lines, "a", "b")

	// nginx writes c, logrotate renames (create), nginx reopens and writes d.
	d.append(access, "c\n")
	d.rename(access, access+".1")
	d.write(access, "d\n")
	st, lines = d.read(access, st, true)
	wantLines(t, "rotation", lines, "c", "d")

	d.append(access, "e\n")
	_, lines = d.read(access, st, true)
	wantLines(t, "after", lines, "e")
}

func TestTailRotationWhileAgentDown(t *testing.T) {
	d := newLogDir(t)
	d.write(access, "1\n")
	st, lines := d.read(access, fileState{}, false)
	wantLines(t, "history", lines, "1")
	d.append(access, "2\n")
	saved, lines := d.read(access, st, true) // persisted, then the agent stops
	wantLines(t, "before", lines, "2")

	// Two rotations would lose access.log.2.gz; one is the logrotate daily case.
	d.append(access, "3\n4\n")
	d.rename(access, access+"-20261117")
	d.write(access+".2.gz", "compressed, ignored")
	d.write(access, "5\n")
	_, lines = d.read(access, saved, true)
	wantLines(t, "restart", lines, "3", "4", "5")
}

func TestTailCopyTruncate(t *testing.T) {
	d := newLogDir(t)
	d.write(access, "x\n")
	st, _ := d.read(access, fileState{}, false)
	d.append(access, "a\n")
	st, _ = d.read(access, st, true)

	d.append(access, "b\nc\n")
	d.copytruncate(access, access+".1")
	d.append(access, "d\n")
	st, lines := d.read(access, st, true)
	wantLines(t, "copytruncate", lines, "b", "c", "d")

	// Truncated and rewritten past the old size before the agent looks: the
	// first bytes differ, so it is still a new file.
	d.append(access, "e\n")
	d.copytruncate(access, access+".1")
	d.append(access, strings.Repeat("f", 40)+"\n")
	_, lines = d.read(access, st, true)
	wantLines(t, "rewritten", lines, "e", strings.Repeat("f", 40))
}

func TestTailRotatedAwayNotRecreated(t *testing.T) {
	d := newLogDir(t)
	d.write(access, "1\n")
	st, _ := d.read(access, fileState{}, false)
	d.append(access, "2\n")
	d.rename(access, access+".1") // logrotate without create; nginx not reopened yet
	st, lines := d.read(access, st, true)
	wantLines(t, "finished", lines, "2")
	if !st.noFile() || st.Old != nil {
		t.Errorf("state = %+v, want no file", st)
	}
	d.write(access, "3\n")
	_, lines = d.read(access, st, true)
	wantLines(t, "recreated", lines, "3")
}

func TestTailLongLine(t *testing.T) {
	d := newLogDir(t)
	d.write(access, "")
	st, _ := d.read(access, fileState{}, false)
	d.append(access, "ok\n"+strings.Repeat("x", 200<<10)+"\nnext\n")
	_, lines := d.read(access, st, true)
	wantLines(t, "long line skipped", lines, "ok", "next")
}
