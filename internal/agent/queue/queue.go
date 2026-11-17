// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package queue is the agent's disk buffer: envelopes wait here until the
// server has acknowledged them, so an outage or a restart loses nothing.
//
// One file per envelope, named "<ulid>.<kind>.pb": ULIDs sort by time, so
// directory order is send order, and the kind lets the drop policy pick
// metrics without decoding. Files are written to a temp name and renamed,
// so a crash never leaves a half-written envelope behind.
package queue

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
)

const (
	DefaultMaxBytes = 50 << 20
	DefaultMaxAge   = 7 * 24 * time.Hour

	suffix    = ".pb"
	tmpPrefix = ".tmp-"
)

// Kind of payload, encoded in the file name.
type kind byte

const (
	kindMetrics   kind = 'm'
	kindHost      kind = 'h'
	kindInventory kind = 'i'
	kindAppHealth kind = 'a'
	kindNginxLogs kind = 'l'
	kindAuthLogs  kind = 'u'
)

type Options struct {
	MaxBytes int64         // total size of queued files; 0 = DefaultMaxBytes
	MaxAge   time.Duration // older envelopes are dropped; 0 = DefaultMaxAge
	Now      func() time.Time
}

type Stats struct {
	Len     int   `json:"len"`
	Bytes   int64 `json:"bytes"`
	Dropped int64 `json:"dropped"` // since Open: over the limits or unreadable
}

type Queue struct {
	dir    string
	opts   Options
	notify chan struct{}

	mu      sync.Mutex
	entries []entry // sorted by name = by ULID = by time
	bytes   int64
	dropped int64
}

type entry struct {
	name string
	id   string
	kind kind
	size int64
	at   time.Time // from the ULID
}

// Open creates dir (0700) if needed, removes temp files left by a crash and
// indexes what's queued.
func Open(dir string, opts Options) (*Queue, error) {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	// MkdirAll keeps the mode of an existing dir; queued inventories are
	// nobody else's business.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	q := &Queue{dir: dir, opts: opts, notify: make(chan struct{}, 1)}

	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	for _, de := range des {
		name := de.Name()
		if strings.HasPrefix(name, tmpPrefix) {
			_ = os.Remove(filepath.Join(dir, name)) // interrupted write
			continue
		}
		e, ok := parseName(name)
		if !ok || !de.Type().IsRegular() {
			continue // not ours; leave it alone
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		e.size = info.Size()
		q.entries = append(q.entries, e)
		q.bytes += e.size
	}
	slices.SortFunc(q.entries, func(a, b entry) int { return strings.Compare(a.name, b.name) })

	q.mu.Lock()
	q.enforce()
	q.mu.Unlock()
	if len(q.entries) > 0 {
		q.signal()
	}
	return q, nil
}

// Put stores env durably. env.Id must be a ULID (wire.Envelope makes one).
func (q *Queue) Put(env *agentv1.Envelope) error {
	id, err := ulid.ParseStrict(env.GetId())
	if err != nil {
		return fmt.Errorf("queue: envelope id %q is not a ULID: %w", env.GetId(), err)
	}
	k, err := kindOf(env)
	if err != nil {
		return err
	}
	data, err := proto.Marshal(env)
	if err != nil {
		return fmt.Errorf("queue: marshal: %w", err)
	}
	name := fmt.Sprintf("%s.%c%s", id, k, suffix)
	if err := writeFileAtomic(q.dir, name, data); err != nil {
		return fmt.Errorf("queue: %w", err)
	}

	q.mu.Lock()
	e := entry{name: name, id: id.String(), kind: k, size: int64(len(data)), at: ulid.Time(id.Time())}
	i, found := slices.BinarySearchFunc(q.entries, name, func(e entry, n string) int { return strings.Compare(e.name, n) })
	if !found {
		q.entries = slices.Insert(q.entries, i, e)
		q.bytes += e.size
	}
	q.enforce()
	q.mu.Unlock()

	q.signal()
	return nil
}

// Peek returns the oldest envelopes, at most max of them and about maxBytes
// in total (always at least one, however big). Unreadable files are dropped.
func (q *Queue) Peek(max int, maxBytes int64) ([]*agentv1.Envelope, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	var out []*agentv1.Envelope
	var total int64
	for i := 0; i < len(q.entries) && len(out) < max; {
		e := q.entries[i]
		if len(out) > 0 && total+e.size > maxBytes {
			break
		}
		data, err := os.ReadFile(filepath.Join(q.dir, e.name))
		var env agentv1.Envelope
		if err == nil {
			err = proto.Unmarshal(data, &env)
		}
		if err != nil {
			q.removeAt(i) // corrupt or vanished: it can never be sent
			q.dropped++
			continue
		}
		out = append(out, &env)
		total += e.size
		i++
	}
	return out, nil
}

// Ack deletes acknowledged envelopes. Unknown ids are ignored: the server may
// acknowledge an envelope that was already dropped.
func (q *Queue) Ack(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	var errs []error
	for i := 0; i < len(q.entries); {
		if !set[q.entries[i].id] {
			i++
			continue
		}
		if err := q.removeAt(i); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Notify is signalled after Put; the sender waits on it when the queue is empty.
func (q *Queue) Notify() <-chan struct{} { return q.notify }

func (q *Queue) Stats() Stats {
	q.mu.Lock()
	defer q.mu.Unlock()
	return Stats{Len: len(q.entries), Bytes: q.bytes, Dropped: q.dropped}
}

func (q *Queue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// removeAt deletes entry i from disk and the index. Must hold q.mu.
func (q *Queue) removeAt(i int) error {
	e := q.entries[i]
	q.entries = slices.Delete(q.entries, i, i+1)
	q.bytes -= e.size
	if err := os.Remove(filepath.Join(q.dir, e.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("queue: %w", err)
	}
	return nil
}

// enforce applies MaxAge and MaxBytes. Must hold q.mu.
//
// The newest host and newest inventory snapshot are never dropped: they are
// what the server needs most after an outage, and they are small. Over the
// size limit, the oldest metrics go first, then older (superseded) snapshots.
func (q *Queue) enforce() {
	keep := q.latestSnapshots()

	cutoff := q.opts.Now().Add(-q.opts.MaxAge)
	for i := 0; i < len(q.entries); {
		if e := q.entries[i]; e.at.Before(cutoff) && !keep[e.name] {
			_ = q.removeAt(i)
			q.dropped++
			continue
		}
		i++
	}

	// Over budget: drop app health first (only the latest answer matters),
	// then nginx log aggregates, then metrics, then auth logs (the security
	// record), then older snapshots.
	for _, k := range []kind{kindAppHealth, kindNginxLogs, kindMetrics, kindAuthLogs, kindHost, kindInventory} {
		for i := 0; q.bytes > q.opts.MaxBytes && i < len(q.entries); {
			if e := q.entries[i]; e.kind == k && !keep[e.name] {
				_ = q.removeAt(i)
				q.dropped++
				continue
			}
			i++
		}
	}
}

func (q *Queue) latestSnapshots() map[string]bool {
	keep := map[string]bool{}
	var host, inv string
	for _, e := range q.entries {
		switch e.kind {
		case kindHost:
			host = e.name
		case kindInventory:
			inv = e.name
		}
	}
	for _, n := range []string{host, inv} {
		if n != "" {
			keep[n] = true
		}
	}
	return keep
}

func kindOf(env *agentv1.Envelope) (kind, error) {
	switch env.GetPayload().(type) {
	case *agentv1.Envelope_Metrics:
		return kindMetrics, nil
	case *agentv1.Envelope_Host:
		return kindHost, nil
	case *agentv1.Envelope_Inventory:
		return kindInventory, nil
	case *agentv1.Envelope_AppHealth:
		return kindAppHealth, nil
	case *agentv1.Envelope_NginxLogs:
		return kindNginxLogs, nil
	case *agentv1.Envelope_AuthLogs:
		return kindAuthLogs, nil
	}
	return 0, fmt.Errorf("queue: envelope %s has no payload", env.GetId())
}

// parseName reads "<ulid>.<kind>.pb".
func parseName(name string) (entry, bool) {
	base, ok := strings.CutSuffix(name, suffix)
	if !ok || len(base) != ulid.EncodedSize+2 || base[ulid.EncodedSize] != '.' {
		return entry{}, false
	}
	id, err := ulid.ParseStrict(base[:ulid.EncodedSize])
	if err != nil {
		return entry{}, false
	}
	k := kind(base[ulid.EncodedSize+1])
	switch k {
	case kindMetrics, kindHost, kindInventory, kindAppHealth, kindNginxLogs, kindAuthLogs:
	default:
		return entry{}, false
	}
	return entry{name: name, id: id.String(), kind: k, at: ulid.Time(id.Time())}, true
}

// writeFileAtomic writes dir/name via a temp file + fsync + rename, then
// fsyncs the directory so the rename itself survives a power loss.
func writeFileAtomic(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, name))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
