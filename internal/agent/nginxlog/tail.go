// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginxlog

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

const (
	fpLen       = 1024     // bytes of a file's start that identify it
	maxLine     = 64 << 10 // longer lines are skipped
	readBufSize = 64 << 10
	// A log seen for the first time is read from its start, but at most its
	// last maxHistory bytes: the agent's install sends the current file.
	maxHistory = 64 << 20
)

// fileState is where reading a log file stopped. Dev/Ino identify the file
// across renames (logrotate's default); FP, a hash of its first FPLen
// bytes, tells a truncated or replaced file from the same one grown, and
// finds the copy that logrotate's copytruncate made.
type fileState struct {
	Dev    uint64 `json:"dev,omitempty"`
	Ino    uint64 `json:"ino,omitempty"`
	Offset int64  `json:"offset"`
	FP     string `json:"fp,omitempty"`
	FPLen  int64  `json:"fp_len,omitempty"`
	// Old is the file rotated away from the path before it was read to its
	// end. It is finished first, over as many reads as the limit needs.
	Old *fileState `json:"old,omitempty"`
}

// noFile: no file is being read at the path (it was rotated away and not
// recreated yet); whatever file appears there next is read from its start.
func (s fileState) noFile() bool {
	return s.Dev == 0 && s.Ino == 0 && s.Offset == 0 && s.FP == "" && s.FPLen == 0
}

// lineFunc gets each complete line (without "\n"), its offset, and an id of
// the file it is in that survives renames (for idempotency keys).
type lineFunc func(line []byte, off int64, src string)

type readResult struct {
	EOF     bool   // everything written so far was read
	Rotated string // a rotated file the rest of the old one was read from
}

// tail reads the new lines of the log file at p, at most limit bytes. known
// is false the first time the agent sees p: it reads the file from its
// start then (up to maxHistory back), not the rotated ones.
//
// After rotation it first finishes the old file, found next to p by inode
// (rename: access.log.1, access.log-20261117) or by its first bytes
// (copytruncate), then reads the new one from the start. So lines written
// between two reads and a rotation are not lost, and a restart of the agent
// picks up at the saved offset.
func tail(fsys fs.FS, p string, st fileState, known bool, limit int64, fn lineFunc) (fileState, readResult, error) {
	var res readResult
	if st.Old != nil {
		old, used, rp := drain(fsys, p, *st.Old, limit, fn)
		st.Old, res.Rotated, limit = old, rp, limit-used
		if old != nil {
			return st, res, nil // the limit ran out inside it
		}
	}
	f, err := fsys.Open(fsName(p))
	if errors.Is(err, fs.ErrNotExist) {
		if known && !st.noFile() {
			// Renamed and not recreated yet (logrotate without create): finish it.
			old, _, rp := drain(fsys, p, st, limit, fn)
			return fileState{Old: old}, readResult{EOF: old == nil, Rotated: cmp.Or(rp, res.Rotated)}, nil
		}
		res.EOF = true
		return st, res, nil
	}
	if err != nil {
		return st, res, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return st, res, err
	}
	if !fi.Mode().IsRegular() {
		return st, res, fmt.Errorf("%s is not a regular file", p)
	}
	size := fi.Size()
	cur := identify(f, fi)

	switch {
	case !known:
		cur.Offset = max(0, size-maxHistory)
	case st.noFile():
		cur.Offset = 0
	case same(f, st, cur, size):
		cur.Offset = st.Offset
	default:
		// Rotated (another inode, other first bytes) or truncated
		// (copytruncate: same inode, smaller or rewritten).
		old, used, rp := drain(fsys, p, st, limit, fn)
		res.Rotated, limit = cmp.Or(rp, res.Rotated), limit-used
		cur.Offset = 0
		if old != nil {
			cur.Old = old
			return cur, res, nil
		}
	}

	off, eof, err := readLines(f, cur.Offset, limit, idOf(cur, p), fn)
	if err != nil {
		return st, res, err
	}
	cur.Offset, res.EOF = off, eof
	if cur.FPLen < fpLen && size > cur.FPLen {
		// The file grew past what the fingerprint covered: cover more of it.
		cur.FP, cur.FPLen = fingerprint(f, min(size, fpLen))
	}
	return cur, res, nil
}

// identify returns the file's identity, offset 0.
func identify(f fs.File, fi fs.FileInfo) fileState {
	var s fileState
	s.Dev, s.Ino, _ = fileID(fi)
	s.FP, s.FPLen = fingerprint(f, min(fi.Size(), fpLen))
	return s
}

// same reports whether f, described by cur and of the given size, is the
// file st was read from: same inode (where there are inodes), not shorter,
// same first bytes.
func same(f fs.File, st, cur fileState, size int64) bool {
	if st.Ino != 0 && cur.Ino != 0 && (st.Ino != cur.Ino || st.Dev != cur.Dev) {
		return false
	}
	if size < st.Offset {
		return false // truncated
	}
	if st.FPLen > 0 {
		if size < st.FPLen {
			return false
		}
		fp, _ := fingerprint(f, st.FPLen)
		return fp == st.FP
	}
	return true
}

// fingerprint hashes the first n bytes of f.
func fingerprint(f fs.File, n int64) (string, int64) {
	if n <= 0 {
		return "", 0
	}
	ra, ok := f.(io.ReaderAt)
	if !ok {
		return "", 0
	}
	buf := make([]byte, n)
	if _, err := ra.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
		return "", 0
	}
	h := sha256.Sum256(buf)
	return hex.EncodeToString(h[:16]), n
}

// idOf names the file for idempotency keys: its inode, which a rename
// keeps, else the path.
func idOf(s fileState, p string) string {
	if s.Ino != 0 {
		return fmt.Sprintf("%d:%d", s.Dev, s.Ino)
	}
	return p
}

// readLines reads complete lines from off, at most limit bytes, and returns
// the offset after the last complete line. A line still being written (no
// "\n" yet) is left for the next read. If off is inside a line (the first
// read of a file the agent started at its end, or a corrupt state), that
// partial line is skipped.
func readLines(f fs.File, off, limit int64, src string, fn lineFunc) (int64, bool, error) {
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		return off, false, errors.New("log file is not seekable")
	}
	skipFirst := false
	if off > 0 {
		if ra, ok := f.(io.ReaderAt); ok {
			b := make([]byte, 1)
			if _, err := ra.ReadAt(b, off-1); err == nil && b[0] != '\n' {
				skipFirst = true
			}
		}
	}
	if _, err := rs.Seek(off, io.SeekStart); err != nil {
		return off, false, err
	}
	br := bufio.NewReaderSize(rs, readBufSize)
	pos := off
	longStart := int64(-1) // start of a line longer than the buffer, being skipped
	for pos-off < limit {
		chunk, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if longStart < 0 {
				longStart = pos
			}
			pos += int64(len(chunk))
			continue
		case errors.Is(err, io.EOF):
			// An incomplete last line is left for the next read.
			if longStart >= 0 {
				return longStart, true, nil
			}
			return pos, true, nil
		case err != nil:
			return pos, false, err
		}
		start := pos
		pos += int64(len(chunk))
		switch {
		case longStart >= 0:
			longStart = -1 // the end of an overlong line
		case skipFirst:
			skipFirst = false
		case len(chunk) <= maxLine:
			fn(bytes.TrimRight(chunk, "\r\n"), start, src)
		}
	}
	// Stopped at the limit, maybe inside a long line: the next read starts
	// mid-line and skips the rest of it.
	return pos, false, nil
}

// drain reads the rest of the file old describes from where it was left,
// at most limit bytes, if it can be found next to p. It returns the state
// to continue from when the limit ran out first (nil: done, or the file is
// gone), the bytes read and the file's path. Compressed rotations are not
// read: logrotate's delaycompress (the Debian default for nginx) keeps the
// first rotation plain.
func drain(fsys fs.FS, p string, old fileState, limit int64, fn lineFunc) (*fileState, int64, string) {
	old.Old = nil
	for _, c := range rotatedCandidates(fsys, p) {
		f, err := fsys.Open(fsName(c))
		if err != nil {
			continue
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() < old.Offset {
			f.Close()
			continue
		}
		dev, ino, _ := fileID(fi)
		match := old.Ino != 0 && ino == old.Ino && dev == old.Dev
		if !match && old.FPLen > 0 && fi.Size() >= old.FPLen {
			fp, _ := fingerprint(f, old.FPLen)
			match = fp == old.FP
		}
		if !match {
			f.Close()
			continue
		}
		src := idOf(fileState{Dev: dev, Ino: ino}, p)
		if old.Ino != 0 && ino != old.Ino { // a copy: keys continue the original's
			src = idOf(old, p)
		}
		off, eof, err := readLines(f, old.Offset, limit, src, fn)
		f.Close()
		used := off - old.Offset
		if eof || err != nil {
			return nil, used, c
		}
		old.Offset = off
		return &old, used, c
	}
	return nil, 0, ""
}

// rotatedCandidates lists p.1, p.0 and p-* (dateext), uncompressed, newest first.
func rotatedCandidates(fsys fs.FS, p string) []string {
	dir, base := path.Split(p)
	entries, err := fs.ReadDir(fsys, fsName(dir))
	if err != nil {
		return nil
	}
	type cand struct {
		p   string
		mod int64
	}
	var cs []cand
	for _, e := range entries {
		n := e.Name()
		rest, ok := strings.CutPrefix(n, base)
		if !ok || (rest != ".1" && rest != ".0" && !strings.HasPrefix(rest, "-")) {
			continue
		}
		if ext := path.Ext(n); ext == ".gz" || ext == ".xz" || ext == ".bz2" || ext == ".zst" || ext == ".lz4" {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		cs = append(cs, cand{path.Join(dir, n), info.ModTime().UnixNano()})
	}
	slices.SortFunc(cs, func(a, b cand) int { return cmp.Compare(b.mod, a.mod) })
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.p
	}
	return out
}

// fsName converts an absolute path to an fs.FS name: "/var/log" → "var/log".
func fsName(p string) string {
	p = strings.TrimPrefix(path.Clean(p), "/")
	if p == "" {
		return "."
	}
	return p
}
