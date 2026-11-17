// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginxlog

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/nginx"
)

const (
	interval     = 10 * time.Second
	refreshEvery = 5 * time.Minute // re-read nginx config for new or changed log files
	// Bytes of log lines per collection, over all files: a backlog (install,
	// an outage) is sent over several, the queue stays bounded.
	budget          = 2 << 20
	closeGrace      = 10 * time.Second
	maxText         = 16 << 10 // of one line as sent
	maxField        = 2048     // uri, message
	DefaultState    = "/var/lib/copan/nginx-logs.json"
	stateVersion    = 2
	futureTolerance = time.Minute
)

// Sample is one collection: the lines read from each log file, and the
// minutes of traffic that ended since the last one.
type Sample struct {
	Traffic []Traffic
	Files   []File
}

// Traffic is one minute of one virtual host's access log lines.
type Traffic struct {
	VHost                                   string
	Minute                                  time.Time
	Requests, S2xx, S3xx, S4xx, S5xx, Bytes uint64
	RequestTime, UpstreamTime               *Latency
}

type Latency struct {
	Count         uint64
	P50, P95, P99 float64 // ms
}

// File is the lines read from one log file, in file order.
type File struct {
	Path, Kind string
	Lines      []Line
}

// Line is one log line as written, and what the agent made of it.
type Line struct {
	ID    uint64 // the file (inode) and offset: stable across resends
	Time  time.Time
	Text  string
	VHost string

	// Access lines; Status 0: the line doesn't fit the file's log_format.
	RemoteAddr, Method, URI string
	Status                  int
	Bytes                   int64
	HasBytes                bool
	RequestMS, UpstreamMS   *float64

	// Error lines. A line that isn't an error_log entry (the continuation
	// of a multi-line "FastCGI sent in stderr") has the entry's time, level
	// and vhost, and no message.
	Level, Message string
}

func (s Sample) empty() bool { return len(s.Traffic) == 0 && len(s.Files) == 0 }

// Collector tails every log file of the nginx configuration. It implements
// collect.Collector and run.Committer: what it read counts as consumed only
// once the sample is in the agent's queue, so a failed enqueue or a crash
// rereads the same lines instead of losing them.
type Collector struct {
	FS        fs.FS
	NginxConf string // default discover.DefaultNginxConf
	StateFile string // default DefaultState
	Log       *slog.Logger
	Now       func() time.Time
	Loc       *time.Location // of error_log timestamps; default time.Local
	// Paused, when it says so, skips reading: the queue is full (server
	// unreachable), and the log files are a better buffer than dropping.
	Paused func() bool

	mu          sync.Mutex
	state       *state // committed
	pending     *state // read by the last Collect, waiting for Commit
	targets     []*target
	refreshedAt time.Time
	round       int
	warned      map[string]bool
}

func (*Collector) Name() string            { return "nginxlogs" }
func (*Collector) Interval() time.Duration { return interval }

// state is what survives restarts, in StateFile.
type state struct {
	Version int                  `json:"version"`
	Files   map[string]fileState `json:"files"` // by "access:/path", "error:/path"
	// Minutes still open, per vhost, by Unix minute start.
	Open map[string]map[int64]*bucket `json:"open"`
	// The last minute sent per vhost. A line for a minute already sent
	// counts in the next open one: each minute is sent once.
	Sent map[string]int64 `json:"sent"`
}

type bucket struct {
	Requests uint64 `json:"n"`
	S2xx     uint64 `json:"s2,omitempty"`
	S3xx     uint64 `json:"s3,omitempty"`
	S4xx     uint64 `json:"s4,omitempty"`
	S5xx     uint64 `json:"s5,omitempty"`
	Bytes    uint64 `json:"b,omitempty"`
	Req      Hist   `json:"rt,omitempty"`
	Up       Hist   `json:"ut,omitempty"`
}

func newState() *state {
	return &state{Version: stateVersion, Files: map[string]fileState{}, Open: map[string]map[int64]*bucket{}, Sent: map[string]int64{}}
}

func (s *state) clone() *state {
	c := newState()
	for k, f := range s.Files {
		if f.Old != nil {
			o := *f.Old
			f.Old = &o
		}
		c.Files[k] = f
	}
	maps.Copy(c.Sent, s.Sent)
	for k, m := range s.Open {
		cm := make(map[int64]*bucket, len(m))
		for t, b := range m {
			nb := *b
			nb.Req, nb.Up = maps.Clone(b.Req), maps.Clone(b.Up)
			cm[t] = &nb
		}
		c.Open[k] = cm
	}
	return c
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Collector) stateFile() string { return cmp.Or(c.StateFile, DefaultState) }

func (c *Collector) log() *slog.Logger {
	if c.Log == nil {
		return slog.Default()
	}
	return c.Log
}

// warnOnce logs msg the first time only, so a 10s loop doesn't flood the journal.
func (c *Collector) warnOnce(msg string, args ...any) {
	if c.warned == nil {
		c.warned = map[string]bool{}
	}
	if c.warned[msg] {
		return
	}
	c.warned[msg] = true
	c.log().Warn(msg, args...)
}

// Collect reads what was appended to every log file since the last
// committed collection, up to budget bytes. It returns nil (nothing to
// send) when there are no new lines and no minute ended.
func (c *Collector) Collect(ctx context.Context) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = nil
	if c.Paused != nil && c.Paused() {
		c.warnOnce("nginx logs: agent queue is full, reading paused until the server takes reports again")
		return nil, nil
	}
	if c.state == nil {
		c.state = c.load()
	}
	now := c.now()
	if c.targets == nil || now.Sub(c.refreshedAt) >= refreshEvery {
		if err := c.refresh(); err != nil {
			return nil, err
		}
		c.refreshedAt = now
	}

	st := c.state.clone()
	agg := &aggregator{st: st, now: now, loc: cmp.Or(c.Loc, time.Local)}
	var out Sample
	water := map[string]time.Time{} // vhost → lines up to here have been read
	hold := func(t *target, at time.Time) {
		for _, v := range append(slices.Clone(t.vhosts), "") {
			if w, ok := water[v]; !ok || at.Before(w) {
				water[v] = at
			}
		}
	}
	live := map[string]bool{}
	for _, t := range c.targets {
		live[t.kind+":"+t.path] = true
	}
	left := int64(budget)
	// Start where the last collection did, so with a backlog every file gets
	// its turn at the budget.
	c.round++
	for i := range c.targets {
		t := c.targets[(c.round+i)%len(c.targets)]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if left <= 0 {
			if t.kind == kindAccess {
				hold(t, time.Time{}) // not read: its vhosts' minutes stay open
			}
			continue
		}
		key := t.kind + ":" + t.path
		fst, known := st.Files[key]
		f := File{Path: t.path, Kind: t.kind}
		var fc fileCtx
		nfst, res, err := tail(c.FS, t.path, fst, known, left, func(raw []byte, off int64, src string) {
			f.Lines = append(f.Lines, agg.line(t, &fc, raw, off, src))
			left -= int64(len(raw) + 1)
		})
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				c.warnOnce("nginx log not readable", "path", t.path, "hint", readHint(c.FS, t.path))
			} else {
				c.warnOnce("nginx log: "+err.Error(), "path", t.path)
			}
			continue
		}
		if res.Rotated != "" {
			c.log().Debug("nginx log rotated", "path", t.path, "finished", res.Rotated)
		}
		st.Files[key] = nfst
		if len(f.Lines) > 0 {
			out.Files = append(out.Files, f)
		}
		if t.kind == kindAccess && !res.EOF {
			// A backlog: minutes after the last line read may still get lines.
			hold(t, fc.time)
		}
	}
	// Forget files no longer in the config.
	for k := range st.Files {
		if !live[k] {
			delete(st.Files, k)
		}
	}

	out.Traffic = closeMinutes(st, water, now.Add(-closeGrace))
	c.pending = st
	if out.empty() {
		return nil, nil
	}
	return out, nil
}

// Commit makes the last Collect's reading permanent: run.Agent calls it
// after the sample is queued.
func (c *Collector) Commit() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		return
	}
	c.state, c.pending = c.pending, nil
	if err := c.save(c.state); err != nil {
		c.warnOnce("nginx log state not saved; a restart may resend or skip lines", "file", c.stateFile(), "err", err)
	}
}

func (c *Collector) refresh() error {
	conf := cmp.Or(c.NginxConf, discover.DefaultNginxConf)
	dirs, _, err := nginx.Parse(c.FS, conf)
	if errors.Is(err, fs.ErrNotExist) {
		c.targets = []*target{}
		return nil
	}
	if err != nil {
		return err
	}
	cfg, _ := nginx.Extract(dirs) // config warnings are the inventory's to report
	ts, warns := targets(cfg)
	for _, w := range warns {
		c.warnOnce(w)
	}
	c.targets = ts
	return nil
}

func (c *Collector) load() *state {
	data, err := os.ReadFile(c.stateFile())
	if errors.Is(err, fs.ErrNotExist) {
		return newState()
	}
	st := newState()
	if err == nil {
		err = json.Unmarshal(data, st)
	}
	if err != nil || st.Version != stateVersion {
		c.log().Warn("nginx log state unusable, starting at the end of each log", "file", c.stateFile(), "err", err)
		return newState()
	}
	if st.Files == nil {
		st.Files = map[string]fileState{}
	}
	if st.Open == nil {
		st.Open = map[string]map[int64]*bucket{}
	}
	if st.Sent == nil {
		st.Sent = map[string]int64{}
	}
	return st
}

// save writes the state atomically: a crash leaves the old or the new one.
func (c *Collector) save(st *state) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	p := c.stateFile()
	tmp, err := os.CreateTemp(filepath.Dir(p), ".nginx-logs-*")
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

// aggregator turns lines into Lines and folds access lines into the
// state's open minutes.
type aggregator struct {
	st  *state
	now time.Time
	loc *time.Location
}

// fileCtx carries the last entry of a file being read, for the lines that
// have no time or level of their own.
type fileCtx struct {
	time         time.Time
	level, vhost string
}

func (a *aggregator) when(t time.Time, fc *fileCtx) time.Time {
	switch {
	case t.IsZero() && !fc.time.IsZero():
		return fc.time
	case t.IsZero(), t.After(a.now.Add(futureTolerance)):
		return a.now
	}
	return t
}

func (a *aggregator) line(t *target, fc *fileCtx, raw []byte, off int64, src string) Line {
	l := Line{ID: lineID(src, off), Text: clean(string(raw), maxText)}
	if t.kind == kindError {
		e, ok := ParseError(raw, a.loc)
		if !ok {
			l.Time, l.Level, l.VHost = a.when(time.Time{}, fc), fc.level, fc.vhost
			return l
		}
		l.Time, l.Level, l.Message = a.when(e.Time, fc), e.Level, clean(e.Message, maxField)
		l.VHost = t.vhost(e.Server, e.Host)
		fc.time, fc.level, fc.vhost = l.Time, l.Level, l.VHost
		return l
	}
	e, ok := t.format.Parse(raw)
	if !ok {
		l.Time, l.VHost = a.when(time.Time{}, fc), t.vhost()
		return l
	}
	l.Time, l.VHost = a.when(e.Time, fc), t.vhost(e.Host)
	fc.time = l.Time
	l.RemoteAddr, l.Method, l.URI = clean(e.RemoteAddr, 64), clean(e.Method, 32), clean(e.URI, maxField)
	l.Status, l.Bytes, l.HasBytes = e.Status, e.Bytes, e.HasBytes
	if e.HasRequestTime {
		v := e.RequestMS
		l.RequestMS = &v
	}
	if e.HasUpstreamTime {
		v := e.UpstreamMS
		l.UpstreamMS = &v
	}
	a.addRequest(l.VHost, e, l.Time)
	return l
}

func (a *aggregator) addRequest(vhost string, e Entry, ts time.Time) {
	m := ts.Truncate(time.Minute).Unix()
	if sent, ok := a.st.Sent[vhost]; ok && m <= sent {
		m = sent + 60
	}
	open := a.st.Open[vhost]
	if open == nil {
		open = map[int64]*bucket{}
		a.st.Open[vhost] = open
	}
	b := open[m]
	if b == nil {
		b = &bucket{}
		open[m] = b
	}
	b.Requests++
	switch e.Status / 100 {
	case 2:
		b.S2xx++
	case 3:
		b.S3xx++
	case 4:
		b.S4xx++
	case 5:
		b.S5xx++
	}
	if e.HasBytes {
		b.Bytes += uint64(e.Bytes)
	}
	if e.HasRequestTime {
		if b.Req == nil {
			b.Req = Hist{}
		}
		b.Req.Add(e.RequestMS)
	}
	if e.HasUpstreamTime {
		if b.Up == nil {
			b.Up = Hist{}
		}
		b.Up.Add(e.UpstreamMS)
	}
}

// closeMinutes takes the minutes that ended before the watermark out of the
// open set: before `before`, or before the last line read from a log of the
// vhost that still has a backlog.
func closeMinutes(st *state, water map[string]time.Time, before time.Time) []Traffic {
	var out []Traffic
	for _, k := range slices.Sorted(maps.Keys(st.Open)) {
		limit := before
		if w, ok := water[k]; ok && w.Before(limit) {
			limit = w
		}
		open := st.Open[k]
		for _, m := range slices.Sorted(maps.Keys(open)) {
			if time.Unix(m+60, 0).After(limit) {
				break
			}
			b := open[m]
			out = append(out, Traffic{
				VHost: k, Minute: time.Unix(m, 0).UTC(),
				Requests: b.Requests, S2xx: b.S2xx, S3xx: b.S3xx, S4xx: b.S4xx, S5xx: b.S5xx, Bytes: b.Bytes,
				RequestTime: latency(b.Req), UpstreamTime: latency(b.Up),
			})
			delete(open, m)
			st.Sent[k] = max(st.Sent[k], m)
		}
		if len(open) == 0 {
			delete(st.Open, k)
		}
	}
	return out
}

func latency(h Hist) *Latency {
	n := h.Count()
	if n == 0 {
		return nil
	}
	return &Latency{Count: n, P50: h.Quantile(0.50), P95: h.Quantile(0.95), P99: h.Quantile(0.99)}
}

// lineID identifies a log line across resends: the file (inode) and offset.
func lineID(src string, off int64) uint64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s@%d", src, off)
	return h.Sum64()
}

// clean makes s fit a protobuf string and a Postgres text: valid UTF-8, no
// NUL, at most n bytes.
func clean(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.ReplaceAll(s, "\x00", "")
}
