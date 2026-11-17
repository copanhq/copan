// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package run

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"runtime/debug"
	"sync"
	"time"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/collect"
	"github.com/copanhq/copan/internal/agent/wire"
)

const (
	defaultMinInterval  = 5 * time.Second
	defaultFlushTimeout = 10 * time.Second

	// Bounds for a metrics interval set by the server.
	minMetricsInterval = 10 * time.Second
	maxMetricsInterval = 10 * time.Minute
)

type Queue interface {
	Put(*agentv1.Envelope) error
}

// ChangeDetector is implemented by collectors that can cheaply tell, between
// their regular runs, that a new collection is due (Inventory: a deploy).
type ChangeDetector interface {
	CheckInterval() time.Duration
	Changed(ctx context.Context) (changed bool, reason string)
}

// Committer is implemented by collectors that consume their input (log
// tailing): Commit is called once the result is safely in the queue, or
// when there was nothing to send. Without it, the next Collect rereads.
type Committer interface {
	Commit()
}

func commit(c collect.Collector) {
	if cm, ok := c.(Committer); ok {
		cm.Commit()
	}
}

// Updater stages a release the server offers (update.Stager).
type Updater interface {
	Offer(ctx context.Context, u *agentv1.AgentUpdate)
}

// Sender delivers what the collectors queued (sender.Sender).
type Sender interface {
	Run(ctx context.Context) error
	Flush(ctx context.Context) error
}

type Agent struct {
	Collectors []collect.Collector
	Queue      Queue
	// Sender is optional: without it the agent only collects into the queue.
	Sender Sender
	// Instructions from server responses (send_inventory_now, metrics interval).
	Instructions <-chan *agentv1.Instructions
	// Updater is optional: without it update offers are ignored.
	Updater Updater
	Log     *slog.Logger

	MinInterval  time.Duration // floor for any collector interval; default 5s
	FlushTimeout time.Duration // how long shutdown may spend sending; default 10s

	mu        sync.Mutex
	overrides map[string]time.Duration // collector name → interval set by the server
	triggers  map[string]chan struct{} // collector name → "collect now"
}

// Run blocks until ctx is done, then gives the sender FlushTimeout to deliver
// what's queued. Whatever doesn't make it stays on disk for the next start.
func (a *Agent) Run(ctx context.Context) error {
	if a.Log == nil {
		a.Log = slog.Default()
	}
	if a.MinInterval <= 0 {
		a.MinInterval = defaultMinInterval
	}
	if a.FlushTimeout <= 0 {
		a.FlushTimeout = defaultFlushTimeout
	}
	a.mu.Lock()
	a.overrides = map[string]time.Duration{}
	a.triggers = map[string]chan struct{}{}
	for _, c := range a.Collectors {
		a.triggers[c.Name()] = make(chan struct{}, 1)
	}
	a.mu.Unlock()

	var wg sync.WaitGroup
	for _, c := range a.Collectors {
		wg.Go(func() { a.loop(ctx, c, a.triggers[c.Name()]) })
		if d, ok := c.(ChangeDetector); ok {
			wg.Go(func() { a.watch(ctx, c, d) })
		}
	}
	if a.Sender != nil {
		wg.Go(func() {
			if err := a.Sender.Run(ctx); err != nil {
				a.Log.Error("sender stopped", "err", err)
			}
		})
	}
	if a.Instructions != nil {
		wg.Go(func() { a.handleInstructions(ctx) })
	}
	wg.Wait()

	if a.Sender != nil {
		// ctx is cancelled by now; the flush needs its own deadline.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.FlushTimeout)
		defer cancel()
		if err := a.Sender.Flush(fctx); err != nil {
			a.Log.Warn("shutdown flush incomplete; the rest stays queued for the next start", "err", err)
		}
	}
	return nil
}

func (a *Agent) loop(ctx context.Context, c collect.Collector, trigger <-chan struct{}) {
	t := time.NewTimer(0)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-trigger:
		}

		res, err := a.collectOnce(ctx, c)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			a.Log.Warn("collect failed", "collector", c.Name(), "err", err)
		case res == nil: // nothing new to send
			commit(c)
		default:
			env, err := wire.Envelope(res, time.Now())
			if err == nil {
				err = a.Queue.Put(env)
			}
			if err != nil {
				a.Log.Error("enqueue failed", "collector", c.Name(), "err", err)
			} else {
				commit(c)
			}
		}
		t.Reset(jitter(a.interval(c)))
	}
}

func (a *Agent) collectOnce(ctx context.Context, c collect.Collector) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()

	return c.Collect(ctx)
}

// interval is the collector's own interval, unless the server set one,
// never below MinInterval.
func (a *Agent) interval(c collect.Collector) time.Duration {
	a.mu.Lock()
	d, ok := a.overrides[c.Name()]
	a.mu.Unlock()
	if !ok {
		d = c.Interval()
	}
	return max(d, a.MinInterval)
}

func (a *Agent) handleInstructions(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case in := <-a.Instructions:
			if in.GetSendInventoryNow() {
				a.Trigger("inventory", "requested by server")
			}
			if u := in.GetUpdate(); u != nil && a.Updater != nil {
				a.Updater.Offer(ctx, u) // non-blocking; repeated offers are ignored while busy
			}
			if s := in.GetMetricsIntervalSeconds(); s > 0 {
				d := min(max(time.Duration(s)*time.Second, minMetricsInterval), maxMetricsInterval)
				a.mu.Lock()
				changed := a.overrides["metrics"] != d
				a.overrides["metrics"] = d
				a.mu.Unlock()
				if changed {
					a.Log.Info("metrics interval set by server", "interval", d)
				}
			}
		}
	}
}

// Trigger makes the named collector run now instead of at its next tick.
// Unknown names are ignored; repeated triggers before it runs collapse into one.
func (a *Agent) Trigger(name, reason string) {
	a.mu.Lock()
	ch := a.triggers[name]
	a.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
		a.Log.Info("collecting now", "collector", name, "reason", reason)
	default:
	}
}

// watch polls d and triggers c when it reports a change.
func (a *Agent) watch(ctx context.Context, c collect.Collector, d ChangeDetector) {
	t := time.NewTicker(max(d.CheckInterval(), a.MinInterval))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if changed, reason := d.Changed(ctx); changed {
			a.Trigger(c.Name(), reason)
		}
	}
}

func jitter(d time.Duration) time.Duration {
	return d + time.Duration((rand.Float64()*0.2-0.1)*float64(d))
}
