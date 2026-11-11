// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/gen/copan/agent/v1/agentv1connect"
	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/queue"
)

// ingest is a minimal server: Register hands out a token, Report stores everything.
type ingest struct {
	agentv1connect.UnimplementedAgentServiceHandler
	mu       sync.Mutex
	token    string
	kinds    map[string]int
	reqs     []*agentv1.ReportRequest
	register *agentv1.RegisterRequest
}

func (s *ingest) Register(_ context.Context, req *agentv1.RegisterRequest) (*agentv1.RegisterResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.GetEnrollToken() != "enroll_e2e" {
		return nil, connect.NewError(connect.CodeUnauthenticated, "bad enrollment token")
	}
	s.register = req
	s.token = "copan_e2e"
	return &agentv1.RegisterResponse{Token: s.token}, nil
}

func (s *ingest) Report(ctx context.Context, req *agentv1.ReportRequest) (*agentv1.ReportResponse, error) {
	info, _ := connect.CallInfoForServerContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if info.RequestHeader().Get("Authorization") != "Bearer "+s.token {
		return nil, connect.NewError(connect.CodeUnauthenticated, "bad token")
	}
	s.reqs = append(s.reqs, req)
	resp := &agentv1.ReportResponse{}
	for _, e := range req.GetEnvelopes() {
		switch e.GetPayload().(type) {
		case *agentv1.Envelope_Metrics:
			s.kinds["metrics"]++
		case *agentv1.Envelope_Host:
			s.kinds["host"]++
		case *agentv1.Envelope_Inventory:
			s.kinds["inventory"]++
		}
		resp.AcceptedIds = append(resp.AcceptedIds, e.GetId())
	}
	return resp, nil
}

func (s *ingest) count(kind string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kinds[kind]
}

// TestRunEndToEnd runs the real agent (live collectors on this machine)
// against an in-process server: enrollment, all three payload kinds, and a
// clean shutdown that leaves the queue empty.
func TestRunEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("runs live collectors")
	}
	srv := &ingest{kinds: map[string]int{}}
	cs := connect.NewServer()
	agentv1connect.RegisterAgentServiceHandler(cs, srv)
	mux := http.NewServeMux()
	connecthttp.Mount(mux, cs)
	hs := httptest.NewServer(mux)
	defer hs.Close()

	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("enroll_e2e\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte("server_url: " + hs.URL + "\ntoken_file: " + tokFile + "\nqueue_dir: " + filepath.Join(dir, "queue") + "\n"))
	if err != nil {
		t.Fatal(err)
	}

	var logs safeBuffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, cfg, log) }()

	deadline := time.Now().Add(30 * time.Second)
	for srv.count("metrics") < 1 || srv.count("host") < 1 || srv.count("inventory") < 1 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("server got %v; log:\n%s", srv.kinds, logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runAgent: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runAgent did not stop after cancel")
	}

	data, _ := os.ReadFile(tokFile)
	if strings.TrimSpace(string(data)) != "copan_e2e" {
		t.Errorf("token file after enrollment = %q", data)
	}
	srv.mu.Lock()
	reg, first := srv.register, srv.reqs[0]
	srv.mu.Unlock()
	if reg.GetHostname() == "" || first.GetAgentVersion() != version || first.GetMachineId() != reg.GetMachineId() {
		t.Errorf("identity: register=%v report version=%q machine=%q", reg, first.GetAgentVersion(), first.GetMachineId())
	}

	q, err := queue.Open(cfg.QueueDir, queue.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if st := q.Stats(); st.Len != 0 {
		t.Errorf("queue not empty after shutdown: %+v", st)
	}
	for _, want := range []string{"copan-agent starting", "registered with server", "copan-agent stopped"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
	t.Logf("server received %v in %d requests", srv.kinds, len(srv.reqs))
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
