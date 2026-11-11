// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package sender delivers queued envelopes to copan-server: it owns the
// Connect client (TLS, auth, timeouts), enrollment and the retry loop.
package sender

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/gen/copan/agent/v1/agentv1connect"
)

// Request size cap. An inventory with thousands of npm packages per site
// gets big; gzip shrinks it ~10x on the wire, the server limits decoded size.
const maxSendBytes = 16 << 20

type ClientOptions struct {
	ServerURL string // https://monitor.company.tm
	TokenFile string
	Version   string // agent version, sent in User-Agent and ReportRequest
	// HTTPClient overrides the default (timeouts, proxy from environment).
	HTTPClient *http.Client
}

type Client struct {
	rpc     agentv1connect.AgentServiceClient
	tokens  *tokenSource
	version string
}

// NewClient fails fast on a missing or world-readable token file, so a broken
// install shows up at start, not on the first send.
func NewClient(opts ClientOptions) (*Client, error) {
	ts := &tokenSource{path: opts.TokenFile}
	if _, err := ts.Token(); err != nil {
		return nil, err
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = defaultHTTPClient()
	}
	transport := connecthttp.NewTransport(hc, opts.ServerURL,
		connecthttp.WithSendGzip(),
		connecthttp.WithSendMaxBytes(maxSendBytes),
	)
	cc := connect.NewClient(transport, headers(ts, "copan-agent/"+opts.Version))
	return &Client{rpc: agentv1connect.NewAgentServiceClient(cc), tokens: ts, version: opts.Version}, nil
}

func defaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second, // whole request: a hung server must not freeze the sender
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment, // some servers only reach out through a proxy
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   1,
			ForceAttemptHTTP2:     true,
		},
	}
}

// headers sets User-Agent on every call and the bearer token on every call
// except Register, which authenticates with the enrollment token in its body.
func headers(ts *tokenSource, ua string) connect.ClientInterceptor {
	return func(next connect.ClientFunc) connect.ClientFunc {
		return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
			info, ok := connect.CallInfoForClientContext(ctx)
			if !ok {
				ctx, info = connect.NewClientContext(ctx)
			}
			h := info.RequestHeader()
			h.Set("User-Agent", ua)
			if spec.Procedure != agentv1connect.AgentServiceRegisterProcedure {
				tok, err := ts.Token()
				if err != nil {
					return nil, err
				}
				if IsEnrollment(tok) {
					return nil, fmt.Errorf("%w: still an enrollment token; Register first", errToken)
				}
				h.Set("Authorization", "Bearer "+tok)
			}
			return next(ctx, spec)
		}
	}
}

func (c *Client) Report(ctx context.Context, req *agentv1.ReportRequest) (*agentv1.ReportResponse, error) {
	return c.rpc.Report(ctx, req)
}

// EnsureRegistered exchanges an enrollment token for a server token when the
// token file holds one, and reports whether it did. It's a no-op afterwards.
func (c *Client) EnsureRegistered(ctx context.Context, machineID, hostname string) (bool, error) {
	tok, err := c.tokens.Token()
	if err != nil || !IsEnrollment(tok) {
		return false, err
	}
	resp, err := c.rpc.Register(ctx, &agentv1.RegisterRequest{EnrollToken: tok, MachineId: machineID, Hostname: hostname})
	if err != nil {
		return false, err
	}
	newTok := resp.GetToken()
	if newTok == "" || IsEnrollment(newTok) {
		return false, connect.Errorf(connect.CodeInternal, "register: server returned an unusable token")
	}
	if err := c.tokens.replace(newTok); err != nil {
		return false, fmt.Errorf("register: save token: %w", err)
	}
	return true, nil
}
