// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package apphealth polls the health endpoints the framework libraries add
// to each app (docs/app-health.md): every site in agent.yaml with a
// health_url, once a minute.
package apphealth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/copanhq/copan/internal/agent/config"
)

// Statuses, as in the contract plus "unreachable" for no usable answer.
const (
	OK          = "ok"
	Warn        = "warn"
	Fail        = "fail"
	Unreachable = "unreachable"
)

const (
	interval    = time.Minute
	timeout     = 5 * time.Second
	maxBody     = 256 << 10
	concurrency = 8
)

type Target struct {
	Path, Domain string // which site, as in agent.yaml
	URL, Token   string
}

type Check struct {
	Name     string
	Status   string
	Message  string
	Duration time.Duration
}

type Result struct {
	Path, Domain, URL string
	Status            string
	HTTPStatus        int
	Latency           time.Duration
	Error             string // why Unreachable

	Checks             []Check
	FailedJobs         *int64
	QueueSize          *int64
	SchedulerLastRunAt *time.Time
	PendingMigrations  *int64
	Debug              bool
	Environment        string
}

// Sample is one polling round.
type Sample struct{ Sites []Result }

// Poller is a collector (collect.Collector) over the configured sites.
type Poller struct {
	Targets   []Target
	UserAgent string
	Client    *http.Client
}

// New returns a Poller for the sites with a health_url, or nil if none has one.
func New(sites []config.Site, version string) *Poller {
	var ts []Target
	for _, s := range sites {
		if s.HealthURL != "" {
			ts = append(ts, Target{Path: s.Path, Domain: s.Domain, URL: s.HealthURL, Token: s.HealthToken})
		}
	}
	if len(ts) == 0 {
		return nil
	}
	return &Poller{Targets: ts, UserAgent: "copan-agent/" + version, Client: &http.Client{
		Timeout: timeout,
		// Health URLs are local: never through HTTPS_PROXY.
		Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 2, IdleConnTimeout: 2 * interval},
		// A redirect is a misconfigured URL (a login page, http→https):
		// report it instead of following it somewhere else with the token.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (*Poller) Name() string            { return "apphealth" }
func (*Poller) Interval() time.Duration { return interval }

func (p *Poller) Collect(ctx context.Context) (any, error) {
	out := Sample{Sites: make([]Result, len(p.Targets))}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, t := range p.Targets {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			out.Sites[i] = p.poll(ctx, t)
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// response is the JSON of docs/app-health.md.
type response struct {
	Status string `json:"status"`
	Checks []struct {
		Name       string `json:"name"`
		Status     string `json:"status"`
		Message    string `json:"message"`
		DurationMS int64  `json:"duration_ms"`
	} `json:"checks"`
	FailedJobs         *int64     `json:"failed_jobs"`
	QueueSize          *int64     `json:"queue_size"`
	SchedulerLastRunAt *time.Time `json:"scheduler_last_run_at"`
	PendingMigrations  *int64     `json:"pending_migrations"`
	Debug              bool       `json:"debug"`
	Environment        string     `json:"environment"`
}

func validStatus(s string) bool { return s == OK || s == Warn || s == Fail }

func (p *Poller) poll(ctx context.Context, t Target) Result {
	r := Result{Path: t.Path, Domain: t.Domain, URL: t.URL, Status: Unreachable}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", p.UserAgent)
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	start := time.Now()
	resp, err := p.Client.Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) { // drop "Get <url>:", keep the cause
			err = ue.Unwrap()
		}
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	r.Latency, r.HTTPStatus = time.Since(start), resp.StatusCode
	switch {
	case err != nil:
		r.Error = "reading the answer: " + err.Error()
		return r
	case len(body) > maxBody:
		r.Error = fmt.Sprintf("answer larger than %d KiB", maxBody>>10)
		return r
	}

	var h response
	if json.Unmarshal(body, &h) != nil || !validStatus(h.Status) {
		switch {
		case resp.StatusCode >= 500:
			r.Status, r.Error = Fail, fmt.Sprintf("HTTP %d without the health JSON", resp.StatusCode)
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			r.Error = fmt.Sprintf("HTTP %d redirect to %s: point health_url at the endpoint itself", resp.StatusCode, resp.Header.Get("Location"))
		case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			r.Error = fmt.Sprintf("HTTP %d: wrong health_url, library not installed, or health_token not accepted", resp.StatusCode)
		default:
			r.Error = fmt.Sprintf("HTTP %d, not the health JSON (docs/app-health.md)", resp.StatusCode)
		}
		return r
	}
	r.Status = h.Status
	for _, c := range h.Checks {
		st := c.Status
		if !validStatus(st) {
			st = Warn // a library bug shouldn't hide the check
		}
		r.Checks = append(r.Checks, Check{Name: c.Name, Status: st, Message: c.Message, Duration: time.Duration(c.DurationMS) * time.Millisecond})
	}
	r.FailedJobs, r.QueueSize, r.PendingMigrations = h.FailedJobs, h.QueueSize, h.PendingMigrations
	r.SchedulerLastRunAt, r.Debug, r.Environment = h.SchedulerLastRunAt, h.Debug, h.Environment
	return r
}
