// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package sender

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
)

const (
	defaultBatch      = 200
	defaultBatchBytes = 1 << 20
	driftLimit        = time.Minute
)

// Queue is the part of queue.Queue the sender uses.
type Queue interface {
	Peek(max int, maxBytes int64) ([]*agentv1.Envelope, error)
	Ack(ids []string) error
	Notify() <-chan struct{}
}

type Options struct {
	Client    *Client
	Queue     Queue
	MachineID string
	Hostname  string
	Log       *slog.Logger
	// Instructions from the server (e.g. send_inventory_now) are offered here
	// without blocking; nil discards them.
	Instructions chan<- *agentv1.Instructions
	// UpdateStatus, when set, is sent with every report (self-update progress).
	UpdateStatus func() *agentv1.UpdateStatus
	// Reported, when set, is called after every report the server accepted.
	Reported func()

	MaxBatch      int           // envelopes per request; default 200
	MaxBatchBytes int64         // default 1 MiB (before gzip)
	MinBackoff    time.Duration // default 1s
	MaxBackoff    time.Duration // default 5m; also the retry interval for auth failures
	Now           func() time.Time
}

type Sender struct {
	o       Options
	backoff time.Duration

	// Poison isolation: after InvalidArgument the batch size drops to 1 until
	// the rejected envelope is found and dropped.
	isolating bool
	singles   int

	lastDriftWarn time.Time
}

func New(o Options) *Sender {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.MaxBatch <= 0 {
		o.MaxBatch = defaultBatch
	}
	if o.MaxBatchBytes <= 0 {
		o.MaxBatchBytes = defaultBatchBytes
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 5 * time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Sender{o: o, backoff: o.MinBackoff}
}

// Run registers if needed, then delivers queued envelopes until ctx is done.
// It never gives up on its own: auth failures are logged and retried every
// MaxBackoff, so fixing the token file on the server recovers without a restart.
func (s *Sender) Run(ctx context.Context) error {
	for {
		done, err := s.o.Client.EnsureRegistered(ctx, s.o.MachineID, s.o.Hostname)
		if err == nil {
			if done {
				s.o.Log.Info("registered with server; token saved")
			}
			break
		}
		if !s.retry(ctx, "register", err) {
			return nil
		}
	}

	s.backoff = s.o.MinBackoff
	for {
		n, err := s.sendBatch(ctx)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			if !s.retry(ctx, "report", err) {
				return nil
			}
		case n > 0:
			s.backoff = s.o.MinBackoff
			continue // drain a backlog without waiting
		default:
			select { // queue empty
			case <-ctx.Done():
				return nil
			case <-s.o.Queue.Notify():
			}
		}
	}
}

// Flush sends until the queue is empty or a send fails. For shutdown: pass a
// fresh context with a short timeout, the Run context is already cancelled.
func (s *Sender) Flush(ctx context.Context) error {
	for {
		n, err := s.sendBatch(ctx)
		if err != nil || n == 0 {
			return err
		}
	}
}

var errNothingAccepted = errors.New("server accepted none of the batch")

// sendBatch sends one batch and acknowledges what the server accepted. It
// returns how many envelopes left the queue.
func (s *Sender) sendBatch(ctx context.Context) (int, error) {
	limit := s.o.MaxBatch
	if s.isolating {
		limit = 1
	}
	batch, err := s.o.Queue.Peek(limit, s.o.MaxBatchBytes)
	if err != nil || len(batch) == 0 {
		return 0, err
	}

	req := &agentv1.ReportRequest{
		AgentVersion: s.o.Client.version,
		MachineId:    s.o.MachineID,
		Envelopes:    batch,
	}
	if s.o.UpdateStatus != nil {
		req.UpdateStatus = s.o.UpdateStatus()
	}
	resp, err := s.o.Client.Report(ctx, req)
	if err != nil {
		if connect.CodeOf(err) == connect.CodeInvalidArgument {
			return s.rejected(batch, err)
		}
		return 0, err
	}

	accepted := resp.GetAcceptedIds()
	if err := s.o.Queue.Ack(accepted); err != nil {
		s.o.Log.Error("ack failed; envelopes may be sent twice (the server dedupes)", "err", err)
	}
	s.checkDrift(resp)
	if s.o.Reported != nil && len(accepted) > 0 {
		s.o.Reported()
	}
	s.offer(resp.GetInstructions())

	if s.isolating {
		if s.singles++; s.singles >= defaultBatch {
			s.isolating = false // the whole request was the problem, not one envelope
		}
	}
	if len(accepted) == 0 {
		return 0, errNothingAccepted // don't spin on a server that stores nothing
	}
	return len(accepted), nil
}

// rejected handles InvalidArgument: the server refuses the request as
// malformed. One bad envelope must not block the queue forever, so narrow it
// down to a single envelope, then drop that one.
func (s *Sender) rejected(batch []*agentv1.Envelope, err error) (int, error) {
	if len(batch) > 1 {
		s.o.Log.Warn("server rejected a batch; sending one by one to find the bad envelope", "size", len(batch), "err", err)
		s.isolating, s.singles = true, 0
		return 1, nil // progress of a kind: retry immediately, smaller
	}
	env := batch[0]
	s.o.Log.Error("server rejected an envelope; dropping it", "id", env.GetId(), "collected_at", env.GetCollectedAt().AsTime(), "err", err)
	if aerr := s.o.Queue.Ack([]string{env.GetId()}); aerr != nil {
		return 0, aerr
	}
	s.isolating = false
	return 1, nil
}

// retry logs err and waits: exponential backoff with full jitter for transient
// errors, MaxBackoff for auth problems. It returns false when ctx is done.
func (s *Sender) retry(ctx context.Context, what string, err error) bool {
	wait := s.backoff
	switch code := connect.CodeOf(err); {
	case errors.Is(err, errToken), code == connect.CodeUnauthenticated, code == connect.CodePermissionDenied:
		wait = s.o.MaxBackoff
		s.o.Log.Error(what+" failed: not authorized; check the token file and the server", "err", err, "retry_in", wait)
	default:
		s.o.Log.Warn(what+" failed", "err", err, "retry_in", wait)
		s.backoff = min(s.backoff*2, s.o.MaxBackoff)
	}
	t := time.NewTimer(time.Duration(rand.Int64N(int64(wait)) + 1)) // full jitter: 0..wait
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (s *Sender) checkDrift(resp *agentv1.ReportResponse) {
	if resp.GetServerTime() == nil {
		return
	}
	now := s.o.Now()
	drift := now.Sub(resp.GetServerTime().AsTime())
	if drift.Abs() <= driftLimit || now.Sub(s.lastDriftWarn) < time.Hour {
		return
	}
	s.lastDriftWarn = now
	s.o.Log.Warn("clock differs from the server; metrics timestamps will be off (is NTP running?)", "drift", drift.Round(time.Second))
}

func (s *Sender) offer(in *agentv1.Instructions) {
	if s.o.Instructions == nil || in == nil || proto.Size(in) == 0 {
		return
	}
	select {
	case s.o.Instructions <- in:
	default: // the consumer is busy; the server repeats instructions on the next report
	}
}
