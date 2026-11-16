// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package sender

import (
	"bytes"
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/gen/copan/agent/v1/agentv1connect"
	"github.com/copanhq/copan/internal/agent/queue"
)

// fakeServer is a scriptable AgentService.
type fakeServer struct {
	agentv1connect.UnimplementedAgentServiceHandler

	mu         sync.Mutex
	token      string                       // accepted bearer token
	enrollTok  string                       // accepted enrollment token
	issue      string                       // token Register hands out
	failNext   int                          // fail this many Reports with Unavailable
	reject     func(*agentv1.Envelope) bool // InvalidArgument when the batch holds such an envelope
	accept     func(*agentv1.Envelope) bool // which envelopes to acknowledge (nil = all)
	serverTime time.Time
	instr      *agentv1.Instructions

	got      []string // envelope ids stored, in arrival order
	requests []*agentv1.ReportRequest
	auths    []string
	uas      []string
}

func (f *fakeServer) Register(ctx context.Context, req *agentv1.RegisterRequest) (*agentv1.RegisterResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.GetEnrollToken() != f.enrollTok || f.enrollTok == "" {
		return nil, connect.NewError(connect.CodeUnauthenticated, "bad enrollment token")
	}
	f.token = f.issue
	return &agentv1.RegisterResponse{Token: f.issue}, nil
}

func (f *fakeServer) Report(ctx context.Context, req *agentv1.ReportRequest) (*agentv1.ReportResponse, error) {
	info, _ := connect.CallInfoForServerContext(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auths = append(f.auths, info.RequestHeader().Get("Authorization"))
	f.uas = append(f.uas, info.RequestHeader().Get("User-Agent"))
	f.requests = append(f.requests, req)

	if info.RequestHeader().Get("Authorization") != "Bearer "+f.token {
		return nil, connect.NewError(connect.CodeUnauthenticated, "bad token")
	}
	if f.failNext > 0 {
		f.failNext--
		return nil, connect.NewError(connect.CodeUnavailable, "database is restarting")
	}
	if f.reject != nil && slices.ContainsFunc(req.GetEnvelopes(), f.reject) {
		return nil, connect.NewError(connect.CodeInvalidArgument, "bad envelope")
	}
	resp := &agentv1.ReportResponse{Instructions: f.instr}
	if !f.serverTime.IsZero() {
		resp.ServerTime = timestamppb.New(f.serverTime)
	}
	for _, e := range req.GetEnvelopes() {
		if f.accept == nil || f.accept(e) {
			if !slices.Contains(f.got, e.GetId()) {
				f.got = append(f.got, e.GetId())
			}
			resp.AcceptedIds = append(resp.AcceptedIds, e.GetId())
		}
	}
	return resp, nil
}

func (f *fakeServer) set(fn func(*fakeServer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeServer) stored() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

type env struct {
	t   *testing.T
	srv *fakeServer
	q   *queue.Queue
	s   *Sender
	tok string // token file path
	log *lockedWriter
}

func setup(t *testing.T, token string) *env {
	t.Helper()
	f := &fakeServer{token: "copan_secret"}
	cs := connect.NewServer()
	agentv1connect.RegisterAgentServiceHandler(cs, f)
	mux := http.NewServeMux()
	connecthttp.Mount(mux, cs)
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)

	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(ClientOptions{ServerURL: hs.URL, TokenFile: tokFile, Version: "1.2.3", HTTPClient: hs.Client()})
	if err != nil {
		t.Fatal(err)
	}
	q, err := queue.Open(filepath.Join(dir, "queue"), queue.Options{})
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedWriter{w: &bytes.Buffer{}}
	s := New(Options{
		Client: c, Queue: q, MachineID: "m-1", Hostname: "web-01",
		Log:        slog.New(slog.NewTextHandler(log, nil)),
		MinBackoff: time.Millisecond, MaxBackoff: 20 * time.Millisecond,
		MaxBatch: 3,
	})
	return &env{t: t, srv: f, q: q, s: s, tok: tokFile, log: log}
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// String is safe while the sender is still logging.
func (l *lockedWriter) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.String()
}

func (e *env) put(n int, mk func(i int) *agentv1.Envelope) []string {
	e.t.Helper()
	var ids []string
	base := time.Now().Add(-time.Minute)
	for i := range n {
		var m *agentv1.Envelope
		if mk != nil {
			m = mk(i)
		} else {
			m = &agentv1.Envelope{Payload: &agentv1.Envelope_Metrics{Metrics: &agentv1.MetricsSample{}}}
		}
		m.Id = ulid.MustNew(ulid.Timestamp(base.Add(time.Duration(i)*time.Millisecond)), rand.Reader).String()
		if err := e.q.Put(m); err != nil {
			e.t.Fatal(err)
		}
		ids = append(ids, m.Id)
	}
	return ids
}

// run starts the sender and returns a stop func that waits for Run to return.
func (e *env) run() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.s.Run(ctx); close(done) }()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			e.t.Fatal("Run did not return after cancel")
		}
	}
}

func (e *env) waitEmpty() {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for e.q.Stats().Len > 0 {
		if time.Now().After(deadline) {
			e.t.Fatalf("queue not drained: %+v; log:\n%s", e.q.Stats(), e.log.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDeliversInOrderInBatches(t *testing.T) {
	e := setup(t, "copan_secret")
	want := e.put(7, nil)
	stop := e.run()
	e.waitEmpty()
	stop()

	if got := e.srv.stored(); !slices.Equal(got, want) {
		t.Errorf("stored %v, want %v", got, want)
	}
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	if len(e.srv.requests) != 3 { // 7 envelopes, MaxBatch 3
		t.Errorf("%d requests, want 3", len(e.srv.requests))
	}
	r := e.srv.requests[0]
	if r.GetAgentVersion() != "1.2.3" || r.GetMachineId() != "m-1" || e.srv.auths[0] != "Bearer copan_secret" {
		t.Errorf("request metadata: version=%q machine=%q auth=%q", r.GetAgentVersion(), r.GetMachineId(), e.srv.auths[0])
	}
	if !strings.HasPrefix(e.srv.uas[0], "copan-agent/1.2.3") {
		t.Errorf("User-Agent = %q", e.srv.uas[0])
	}
}

func TestSendsNewEnvelopesAfterIdle(t *testing.T) {
	e := setup(t, "copan_secret")
	stop := e.run()
	defer stop()
	time.Sleep(20 * time.Millisecond) // sender is now waiting on Notify
	want := e.put(2, nil)
	e.waitEmpty()
	if got := e.srv.stored(); !slices.Equal(got, want) {
		t.Errorf("stored %v, want %v", got, want)
	}
}

func TestRetriesTransientErrors(t *testing.T) {
	e := setup(t, "copan_secret")
	e.srv.set(func(f *fakeServer) { f.failNext = 4 })
	want := e.put(2, nil)
	stop := e.run()
	e.waitEmpty()
	stop()
	if got := e.srv.stored(); !slices.Equal(got, want) {
		t.Errorf("stored %v", got)
	}
	if n := strings.Count(e.log.String(), "report failed"); n != 4 {
		t.Errorf("logged %d retries, want 4:\n%s", n, e.log.String())
	}
}

func TestPartialAcceptKeepsTheRest(t *testing.T) {
	e := setup(t, "copan_secret")
	ids := e.put(3, nil)
	calls := 0
	e.srv.set(func(f *fakeServer) {
		f.accept = func(env *agentv1.Envelope) bool { calls++; return calls > 1 } // the first one fails once
	})
	stop := e.run()
	e.waitEmpty()
	stop()
	if got := e.srv.stored(); len(got) != 3 || !slices.Contains(got, ids[0]) {
		t.Errorf("stored %v, want all of %v", got, ids)
	}
}

func TestPoisonEnvelopeIsIsolatedAndDropped(t *testing.T) {
	e := setup(t, "copan_secret")
	ids := e.put(5, func(i int) *agentv1.Envelope {
		name := "ok"
		if i == 2 {
			name = "poison"
		}
		return &agentv1.Envelope{Payload: &agentv1.Envelope_Host{Host: &agentv1.Host{Hostname: name}}}
	})
	e.srv.set(func(f *fakeServer) {
		f.reject = func(env *agentv1.Envelope) bool { return env.GetHost().GetHostname() == "poison" }
	})
	stop := e.run()
	e.waitEmpty()
	stop()

	want := []string{ids[0], ids[1], ids[3], ids[4]}
	if got := e.srv.stored(); !slices.Equal(got, want) {
		t.Errorf("stored %v, want %v (everything but the poison envelope)", got, want)
	}
	if !strings.Contains(e.log.String(), "dropping it") || !strings.Contains(e.log.String(), ids[2]) {
		t.Errorf("drop not logged with the id:\n%s", e.log.String())
	}
}

func TestUnauthenticatedKeepsQueueAndRecovers(t *testing.T) {
	e := setup(t, "copan_wrong")
	want := e.put(2, nil)
	stop := e.run()
	defer stop()

	time.Sleep(60 * time.Millisecond)
	if e.q.Stats().Len != 2 || len(e.srv.stored()) != 0 {
		t.Fatalf("envelopes must stay queued while unauthorized: %+v", e.q.Stats())
	}
	if !strings.Contains(e.log.String(), "not authorized") {
		t.Errorf("auth failure not logged:\n%s", e.log.String())
	}

	// An admin fixes the token file; no restart needed.
	if err := os.WriteFile(e.tok, []byte("copan_secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(e.tok, time.Now(), time.Now().Add(time.Second)) // make sure mtime differs on coarse filesystems
	e.waitEmpty()
	if got := e.srv.stored(); !slices.Equal(got, want) {
		t.Errorf("stored %v", got)
	}
}

func TestEnrollment(t *testing.T) {
	e := setup(t, "enroll_once")
	e.srv.set(func(f *fakeServer) { f.enrollTok, f.issue, f.token = "enroll_once", "copan_issued", "" })
	want := e.put(1, nil)
	stop := e.run()
	e.waitEmpty()
	stop()

	data, _ := os.ReadFile(e.tok)
	fi, _ := os.Stat(e.tok)
	if strings.TrimSpace(string(data)) != "copan_issued" || fi.Mode().Perm() != 0o600 {
		t.Errorf("token file = %q mode %v", data, fi.Mode().Perm())
	}
	e.srv.mu.Lock()
	auth := e.srv.auths[0]
	e.srv.mu.Unlock()
	if auth != "Bearer copan_issued" || !slices.Equal(e.srv.stored(), want) {
		t.Errorf("auth %q, stored %v", auth, e.srv.stored())
	}
	if !strings.Contains(e.log.String(), "registered with server") {
		t.Errorf("log:\n%s", e.log.String())
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(e.tok), ".token-*"))
	if len(leftovers) != 0 {
		t.Errorf("temp token files left: %v", leftovers)
	}
}

func TestBadEnrollmentTokenRetries(t *testing.T) {
	e := setup(t, "enroll_expired")
	e.srv.set(func(f *fakeServer) { f.enrollTok = "enroll_other" })
	stop := e.run()
	time.Sleep(50 * time.Millisecond)
	stop()
	if !strings.Contains(e.log.String(), "register failed: not authorized") {
		t.Errorf("log:\n%s", e.log.String())
	}
	if data, _ := os.ReadFile(e.tok); strings.TrimSpace(string(data)) != "enroll_expired" {
		t.Errorf("token file changed: %q", data)
	}
}

func TestInstructionsAndDrift(t *testing.T) {
	e := setup(t, "copan_secret")
	ch := make(chan *agentv1.Instructions, 1)
	e.s.o.Instructions = ch
	e.srv.set(func(f *fakeServer) {
		f.instr = &agentv1.Instructions{SendInventoryNow: true}
		f.serverTime = time.Now().Add(-5 * time.Minute)
	})
	e.put(1, nil)
	stop := e.run()
	e.waitEmpty()
	stop()

	select {
	case in := <-ch:
		if !in.GetSendInventoryNow() {
			t.Errorf("instructions = %v", in)
		}
	default:
		t.Error("instructions not forwarded")
	}
	if !strings.Contains(e.log.String(), "clock differs from the server") {
		t.Errorf("drift not logged:\n%s", e.log.String())
	}
}

func TestUpdateStatusAndReported(t *testing.T) {
	e := setup(t, "copan_secret")
	var reported atomic.Int32
	e.s.o.UpdateStatus = func() *agentv1.UpdateStatus {
		return &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_STAGED, Version: "0.2.0"}
	}
	e.s.o.Reported = func() { reported.Add(1) }
	e.srv.set(func(f *fakeServer) { f.failNext = 1 })
	e.put(1, nil)
	stop := e.run()
	e.waitEmpty()
	stop()

	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	for _, r := range e.srv.requests {
		if r.GetUpdateStatus().GetVersion() != "0.2.0" {
			t.Errorf("request without update status: %v", r)
		}
	}
	if n := reported.Load(); n != 1 {
		t.Errorf("Reported called %d times, want 1 (the failed attempt must not count)", n)
	}
}

func TestFlush(t *testing.T) {
	e := setup(t, "copan_secret")
	want := e.put(5, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := e.s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.srv.stored(); !slices.Equal(got, want) || e.q.Stats().Len != 0 {
		t.Errorf("stored %v, queue %+v", got, e.q.Stats())
	}

	e.srv.set(func(f *fakeServer) { f.failNext = 1 })
	e.put(1, nil)
	if err := e.s.Flush(ctx); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("Flush must return the send error, got %v", err)
	}
}

func TestNewClientChecksTokenFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "token")
	for name, tc := range map[string]struct {
		data string
		mode os.FileMode
		want string
	}{
		"missing":        {"", 0, "no such file"},
		"world-readable": {"copan_x", 0o644, "must not be readable by group or others"},
		"empty":          {"\n", 0o600, "is empty"},
	} {
		t.Run(name, func(t *testing.T) {
			os.Remove(p)
			if tc.mode != 0 {
				os.WriteFile(p, []byte(tc.data), tc.mode)
				os.Chmod(p, tc.mode) // umask may have narrowed it
			}
			_, err := NewClient(ClientOptions{ServerURL: "https://example.com", TokenFile: p})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
