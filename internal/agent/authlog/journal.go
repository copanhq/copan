// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package authlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Journal starts journalctl with args and streams its stdout. Close stops
// it if it is still running and returns how it ended; a run cut short by
// Close is not an error. Swapped out in tests.
type Journal func(ctx context.Context, args []string) (io.ReadCloser, error)

// ErrNoSystemJournal: journalctl ran, but as a user who sees only their own
// journal (not in the systemd-journal or adm group).
var ErrNoSystemJournal = errors.New("no access to the system journal")

// ErrBadCursor: the saved cursor is not one journalctl can seek to.
var ErrBadCursor = errors.New("journal cursor rejected")

// The fields read; journalctl adds __CURSOR and __REALTIME_TIMESTAMP.
const outputFields = "MESSAGE,SYSLOG_IDENTIFIER,_COMM,_PID,SYSLOG_PID,PRIORITY"

// journalArgs reads auth and authpriv, the syslog facilities rsyslog writes
// to /var/log/auth.log (Debian) and /var/log/secure (RHEL). Two matches on
// one field are alternatives.
func journalArgs(cursor string, since time.Time) []string {
	args := []string{"--output=json", "--no-pager", "--output-fields=" + outputFields}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--since=@"+strconv.FormatInt(since.Unix(), 10))
	}
	return append(args, "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10")
}

// entry is one JSON line of journalctl --output=json. Every value is a
// string, except a MESSAGE that is not valid UTF-8: an array of bytes.
type entry struct {
	Cursor    string          `json:"__CURSOR"`
	Realtime  string          `json:"__REALTIME_TIMESTAMP"` // µs since the epoch
	Message   json.RawMessage `json:"MESSAGE"`
	Ident     string          `json:"SYSLOG_IDENTIFIER"`
	Comm      string          `json:"_COMM"`
	PID       string          `json:"_PID"`
	SyslogPID string          `json:"SYSLOG_PID"`
	Priority  string          `json:"PRIORITY"`
}

func (e entry) time() (time.Time, bool) {
	us, err := strconv.ParseInt(e.Realtime, 10, 64)
	if err != nil || us <= 0 {
		return time.Time{}, false
	}
	return time.UnixMicro(us).UTC(), true
}

func (e entry) message() string {
	var s string
	if json.Unmarshal(e.Message, &s) == nil {
		return s
	}
	var b []byte // [104, 105]: decode as numbers, not base64
	var nums []int
	if json.Unmarshal(e.Message, &nums) == nil {
		for _, n := range nums {
			b = append(b, byte(n))
		}
		return strings.ToValidUTF8(string(b), "�")
	}
	return ""
}

func (e entry) ident() string {
	if e.Ident != "" {
		return e.Ident
	}
	return e.Comm
}

func (e entry) pid() int {
	for _, s := range []string{e.SyslogPID, e.PID} {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func (e entry) priority() int {
	if n, err := strconv.Atoi(e.Priority); err == nil && n >= 0 && n <= 7 {
		return n
	}
	return -1
}

// execJournal runs the real journalctl.
func execJournal(ctx context.Context, args []string) (io.ReadCloser, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	return &journalProc{r: out, cmd: cmd, cancel: cancel, stderr: &stderr}, nil
}

type journalProc struct {
	r      io.ReadCloser
	cmd    *exec.Cmd
	cancel context.CancelFunc
	stderr *bytes.Buffer
	done   bool // read to EOF
}

func (p *journalProc) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if err == io.EOF {
		p.done = true
	}
	return n, err
}

func (p *journalProc) Close() error {
	cut := !p.done
	if cut {
		p.cancel() // stop a journalctl that has more to give
	}
	err := p.cmd.Wait()
	p.cancel()
	return journalError(p.stderr.String(), err, cut)
}

// journalError reads how journalctl ended.
func journalError(stderr string, err error, cut bool) error {
	msg := strings.TrimSpace(stderr)
	switch {
	case strings.Contains(msg, "cursor"):
		return fmt.Errorf("%w: %s", ErrBadCursor, firstLine(msg))
	case strings.Contains(msg, "not seeing messages from other users") || strings.Contains(msg, "No journal files were opened due to insufficient permissions"):
		return ErrNoSystemJournal
	case cut:
		return nil
	case err != nil && msg != "":
		return fmt.Errorf("journalctl: %w: %s", err, firstLine(msg))
	case err != nil:
		return fmt.Errorf("journalctl: %w", err)
	}
	return nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

// readEntries decodes JSON lines until fn returns false, EOF or a read
// error. Lines that are not JSON objects ("-- No entries --") are skipped.
func readEntries(r io.Reader, fn func(entry) bool) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 && line[0] == '{' {
			var e entry
			if json.Unmarshal(line, &e) == nil && e.Cursor != "" && !fn(e) {
				return nil
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
