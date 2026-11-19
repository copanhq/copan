// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package notify delivers alert messages to channels an admin configures:
// Telegram, Slack, email, and webhooks (generic JSON, PagerDuty, Opsgenie).
//
// A channel type is a name plus a factory that validates its JSON config and
// returns a Channel. Adding a type means adding a file that calls Register in
// init; alerting, storage (alert_channels) and the CLI need no changes.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Events.
const (
	EventOpened = "opened"
	// EventEscalated: an open alert reached a higher stage (SSL expiry at
	// 10 days after 15). Channels render it like EventOpened.
	EventEscalated = "escalated"
	EventResolved  = "resolved"
	EventTest      = "test"
)

// Severities, lowest first.
const (
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Message is channel-agnostic; each channel renders it in its own format.
type Message struct {
	// The alert, for services that track incidents by key (PagerDuty's
	// dedup_key, Opsgenie's alias) and for email threading. 0 for a test.
	AlertID    int64
	Rule       string // "site_down"
	Subject    string // "check:17"
	Event      string
	Severity   string
	Stage      int    // escalation stage of the alert; 0 for rules without stages
	Title      string // "Site down: shop.example.com"
	Detail     string // "HTTP 502 in 120ms (2 checks in a row)"
	OpenedAt   time.Time
	ResolvedAt *time.Time
	URL        string // dashboard link, when there is one
}

// Channel sends messages to one configured destination.
type Channel interface {
	Send(ctx context.Context, m Message) error
}

// Factory builds a Channel from its stored config, rejecting invalid config
// with a message an admin can act on.
type Factory func(config json.RawMessage) (Channel, error)

type channelType struct {
	factory Factory
	example string // sample config for help output
}

var (
	mu    sync.RWMutex
	types = map[string]channelType{}
)

// Register makes a channel type available. Call it from init.
func Register(name string, f Factory, exampleConfig string) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := types[name]; dup {
		panic("notify: channel type registered twice: " + name)
	}
	types[name] = channelType{factory: f, example: exampleConfig}
}

// New validates config and returns a Channel of the given type.
func New(typ string, config json.RawMessage) (Channel, error) {
	mu.RLock()
	t, ok := types[typ]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown channel type %q (known: %s)", typ, strings.Join(Types(), ", "))
	}
	return t.factory(config)
}

// Types lists registered channel types, sorted.
func Types() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(types))
	for n := range types {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ExampleConfig returns a sample config for a type, for help output.
func ExampleConfig(typ string) string {
	mu.RLock()
	defer mu.RUnlock()
	return types[typ].example
}

// Accepts reports whether a channel with minSeverity gets a message of severity.
func Accepts(minSeverity, severity string) bool {
	rank := []string{SeverityWarning, SeverityCritical}
	return slices.Index(rank, severity) >= slices.Index(rank, minSeverity)
}

// ---- delivery errors ----

// PermanentError means retrying won't help (bad token, chat not found):
// the delivery is marked failed and not retried.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

func Permanent(err error) error { return &PermanentError{Err: err} }

func IsPermanent(err error) bool {
	var p *PermanentError
	return errors.As(err, &p)
}

// RetryAfterError asks the caller to retry no sooner than After (rate limits).
type RetryAfterError struct {
	After time.Duration
	Err   error
}

func (e *RetryAfterError) Error() string { return e.Err.Error() }
func (e *RetryAfterError) Unwrap() error { return e.Err }

// ---- text rendering shared by plain-text channels ----

// Text renders m as plain text: a headline and details.
func Text(m Message) (headline, body string) {
	switch m.Event {
	case EventResolved:
		headline = "RESOLVED · " + m.Title
		if m.ResolvedAt != nil {
			body = "after " + Since(m.OpenedAt, *m.ResolvedAt)
		}
	case EventTest:
		headline = "Test message from Çopan"
		body = m.Detail
	default:
		headline = strings.ToUpper(m.Severity) + " · " + m.Title
		body = m.Detail
	}
	return headline, body
}

// Since formats a duration for humans: "45s", "14m", "3h 5m", "2d 4h".
func Since(from, to time.Time) string {
	d := to.Sub(from).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
}
