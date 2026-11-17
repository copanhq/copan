// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package run

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/collect"
	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/host"
)

type fakeCollector struct {
	name     string
	interval time.Duration
	calls    atomic.Int32
	fail     func(n int32) error // error for call n (1-based)
	panicOn  int32
}

func (f *fakeCollector) Name() string            { return f.name }
func (f *fakeCollector) Interval() time.Duration { return f.interval }
func (f *fakeCollector) Collect(context.Context) (any, error) {
	n := f.calls.Add(1)
	if n == f.panicOn {
		panic("boom")
	}
	if f.fail != nil {
		if err := f.fail(n); err != nil {
			return nil, err
		}
	}
	return host.Host{Hostname: f.name}, nil
}

type fakeQueue struct {
	mu   sync.Mutex
	envs []*agentv1.Envelope
	err  error
}

func (q *fakeQueue) Put(e *agentv1.Envelope) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err != nil {
		return q.err
	}
	q.envs = append(q.envs, e)
	return nil
}

func (q *fakeQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.envs)
}

type fakeSender struct {
	ran      atomic.Bool
	flushed  atomic.Bool
	flushCtx error // ctx.Err() seen by Flush
}

func (s *fakeSender) Run(ctx context.Context) error { s.ran.Store(true); <-ctx.Done(); return nil }
func (s *fakeSender) Flush(ctx context.Context) error {
	s.flushCtx = ctx.Err()
	s.flushed.Store(true)
	return nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// start runs a in the background; stop cancels and waits for Run to return.
func start(t *testing.T, a *Agent) (stop func()) {
	t.Helper()
	if a.Log == nil {
		a.Log = quiet()
	}
	if a.MinInterval == 0 {
		a.MinInterval = time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run did not return after cancel")
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestCollectsAtStartAndOnInterval(t *testing.T) {
	slow := &fakeCollector{name: "host", interval: time.Hour}
	fast := &fakeCollector{name: "metrics", interval: 5 * time.Millisecond}
	q := &fakeQueue{}
	stop := start(t, &Agent{Collectors: []collect.Collector{slow, fast}, Queue: q})
	waitFor(t, "repeated metrics", func() bool { return fast.calls.Load() >= 3 })
	stop()
	if slow.calls.Load() != 1 {
		t.Errorf("hourly collector ran %d times; want exactly once, right at start", slow.calls.Load())
	}
	if q.len() < 4 {
		t.Errorf("queued %d envelopes", q.len())
	}
}

func TestErrorsAndPanicsDontStopTheLoop(t *testing.T) {
	c := &fakeCollector{name: "x", interval: time.Millisecond, panicOn: 2,
		fail: func(n int32) error {
			if n == 1 {
				return errors.New("transient")
			}
			return nil
		}}
	q := &fakeQueue{}
	stop := start(t, &Agent{Collectors: []collect.Collector{c}, Queue: q})
	waitFor(t, "recovery after error and panic", func() bool { return q.len() >= 2 })
	stop()
}

func TestEnqueueFailureKeepsCollecting(t *testing.T) {
	c := &fakeCollector{name: "x", interval: time.Millisecond}
	stop := start(t, &Agent{Collectors: []collect.Collector{c}, Queue: &fakeQueue{err: errors.New("disk full")}})
	waitFor(t, "more collections", func() bool { return c.calls.Load() >= 3 })
	stop()
}

func TestMinIntervalFloor(t *testing.T) {
	c := &fakeCollector{name: "x", interval: 0} // a bug, or a bad override: must not spin
	stop := start(t, &Agent{Collectors: []collect.Collector{c}, Queue: &fakeQueue{}, MinInterval: time.Hour})
	time.Sleep(30 * time.Millisecond)
	stop()
	if n := c.calls.Load(); n != 1 {
		t.Errorf("collected %d times with a zero interval; the floor must hold", n)
	}
}

func TestSenderRunsAndFlushesWithLiveContext(t *testing.T) {
	s := &fakeSender{}
	stop := start(t, &Agent{Collectors: nil, Queue: &fakeQueue{}, Sender: s, FlushTimeout: time.Second})
	waitFor(t, "sender start", s.ran.Load)
	stop()
	if !s.flushed.Load() || s.flushCtx != nil {
		t.Errorf("flushed=%v ctx err=%v; Flush must run after shutdown with a usable context", s.flushed.Load(), s.flushCtx)
	}
}

func TestInstructions(t *testing.T) {
	inv := &fakeCollector{name: "inventory", interval: time.Hour}
	met := &fakeCollector{name: "metrics", interval: time.Hour}
	in := make(chan *agentv1.Instructions, 1)
	a := &Agent{Collectors: []collect.Collector{inv, met}, Queue: &fakeQueue{}, Instructions: in}
	stop := start(t, a)
	defer stop()
	waitFor(t, "first collection", func() bool { return inv.calls.Load() == 1 && met.calls.Load() == 1 })

	in <- &agentv1.Instructions{SendInventoryNow: true}
	waitFor(t, "inventory on request", func() bool { return inv.calls.Load() == 2 })

	in <- &agentv1.Instructions{MetricsIntervalSeconds: 1} // clamped up to 10s
	waitFor(t, "interval override", func() bool { return a.interval(met) == minMetricsInterval })
	in <- &agentv1.Instructions{MetricsIntervalSeconds: 60}
	waitFor(t, "interval override", func() bool { return a.interval(met) == time.Minute })
	if met.calls.Load() != 1 {
		t.Errorf("an interval change must not trigger an extra collection")
	}
	a.Trigger("no-such-collector", "test") // ignored, no panic
}

type fakeUpdater struct {
	got atomic.Pointer[agentv1.AgentUpdate]
}

func (f *fakeUpdater) Offer(_ context.Context, u *agentv1.AgentUpdate) { f.got.Store(u) }

func TestUpdateOffer(t *testing.T) {
	in := make(chan *agentv1.Instructions, 1)
	u := &fakeUpdater{}
	stop := start(t, &Agent{Queue: &fakeQueue{}, Instructions: in, Updater: u})
	defer stop()
	in <- &agentv1.Instructions{Update: &agentv1.AgentUpdate{Version: "0.2.0"}}
	waitFor(t, "offer", func() bool { return u.got.Load().GetVersion() == "0.2.0" })
}

func TestInventoryCollector(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", "testdata", "web-laravel"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	res, err := (&Inventory{FS: root.FS()}).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := res.(discover.Result)
	var pkgs int
	for _, s := range r.Sites {
		pkgs += len(s.Packages)
	}
	if len(r.Sites) != 4 || pkgs == 0 {
		t.Errorf("sites=%d packages=%d; inventory must read lock files", len(r.Sites), pkgs)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&Inventory{FS: root.FS()}).Collect(ctx); err == nil {
		t.Error("cancelled ctx must not start a scan")
	}
}

// committing returns nil (nothing to send) on odd calls and counts commits.
type committing struct {
	fakeCollector
	commits atomic.Int32
}

func (c *committing) Collect(ctx context.Context) (any, error) {
	if c.calls.Load()%2 == 0 {
		c.calls.Add(1)
		return nil, nil
	}
	return c.fakeCollector.Collect(ctx)
}

func (c *committing) Commit() { c.commits.Add(1) }

func TestCommitAfterEnqueue(t *testing.T) {
	c := &committing{fakeCollector: fakeCollector{name: "logs", interval: time.Millisecond}}
	q := &fakeQueue{}
	stop := start(t, &Agent{Collectors: []collect.Collector{c}, Queue: q, MinInterval: time.Millisecond})
	waitFor(t, "collections", func() bool { return c.calls.Load() >= 6 })
	stop()
	// Every collection commits: queued ones after Put, empty ones directly;
	// an empty one queues nothing.
	if got, calls := c.commits.Load(), c.calls.Load(); got < calls-1 || q.len() > int(calls+1)/2 {
		t.Errorf("%d calls, %d commits, %d queued", calls, got, q.len())
	}

	failing := &committing{fakeCollector: fakeCollector{name: "logs", interval: time.Millisecond}}
	stop = start(t, &Agent{Collectors: []collect.Collector{failing}, Queue: &fakeQueue{err: errors.New("disk full")}, MinInterval: time.Millisecond})
	waitFor(t, "collections", func() bool { return failing.calls.Load() >= 6 })
	stop()
	// Only the empty collections commit: a failed Put must leave the input unread.
	if got, calls := failing.commits.Load(), failing.calls.Load(); got > (calls+1)/2 {
		t.Errorf("enqueue failing: %d calls, %d commits", calls, got)
	}
}
