// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func init() {
	Register("webhook", newWebhook, `{"url": "https://example.com/hooks/copan", "secret": "optional, signs each request"}`)
}

// Webhook presets: the body and endpoint each service expects.
const (
	PresetGeneric   = "generic"   // Çopan's JSON, optionally signed
	PresetPagerDuty = "pagerduty" // Events API v2
	PresetOpsgenie  = "opsgenie"  // Alert API v2
)

// WebhookConfig is stored in alert_channels.config for type "webhook".
type WebhookConfig struct {
	Preset string `json:"preset,omitempty"` // default generic
	// generic: where to POST (required). pagerduty, opsgenie: another API
	// host, e.g. https://events.eu.pagerduty.com/v2/enqueue or
	// https://api.eu.opsgenie.com.
	URL string `json:"url,omitempty"`
	// generic: signs each request with HMAC-SHA256 (X-Copan-Signature).
	Secret string `json:"secret,omitempty"`
	// pagerduty: the Events API v2 integration key of a service.
	RoutingKey string `json:"routing_key,omitempty"`
	// opsgenie: an API integration's key.
	APIKey string `json:"api_key,omitempty"`
}

var (
	pagerDutyKey = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
	opsgenieKey  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

type webhook struct {
	cfg WebhookConfig
	now func() time.Time
}

func newWebhook(raw json.RawMessage) (Channel, error) {
	var cfg WebhookConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("webhook config: %w", err)
	}
	if cfg.Preset == "" {
		cfg.Preset = PresetGeneric
	}
	// Each preset's own fields only: a routing_key on a generic webhook is
	// a mistake worth reporting, not ignoring.
	unused := func(name, v string) error {
		if v != "" {
			return fmt.Errorf("webhook config: %s is not used by preset %s", name, cfg.Preset)
		}
		return nil
	}
	var err error
	switch cfg.Preset {
	case PresetGeneric:
		if cfg.URL == "" {
			return nil, errors.New("webhook config: url is required")
		}
		err = errors.Join(unused("routing_key", cfg.RoutingKey), unused("api_key", cfg.APIKey))
	case PresetPagerDuty:
		if !pagerDutyKey.MatchString(cfg.RoutingKey) {
			return nil, errors.New("webhook config: routing_key must be a PagerDuty Events API v2 integration key (32 characters)")
		}
		if cfg.URL == "" {
			cfg.URL = "https://events.pagerduty.com/v2/enqueue"
		}
		err = errors.Join(unused("secret", cfg.Secret), unused("api_key", cfg.APIKey))
	case PresetOpsgenie:
		if !opsgenieKey.MatchString(cfg.APIKey) {
			return nil, errors.New("webhook config: api_key must be an Opsgenie API integration key (a UUID)")
		}
		if cfg.URL == "" {
			cfg.URL = "https://api.opsgenie.com"
		}
		cfg.URL = strings.TrimRight(cfg.URL, "/")
		err = errors.Join(unused("secret", cfg.Secret), unused("routing_key", cfg.RoutingKey))
	default:
		return nil, fmt.Errorf("webhook config: preset must be %s, %s or %s", PresetGeneric, PresetPagerDuty, PresetOpsgenie)
	}
	if err != nil {
		return nil, err
	}
	if cfg.URL, err = checkURL("webhook config: url", cfg.URL); err != nil {
		return nil, err
	}
	return &webhook{cfg: cfg, now: time.Now}, nil
}

func (w *webhook) Send(ctx context.Context, m Message) error {
	switch w.cfg.Preset {
	case PresetPagerDuty:
		return w.pagerDuty(ctx, m)
	case PresetOpsgenie:
		return w.opsgenie(ctx, m)
	}
	return w.generic(ctx, m)
}

// incidentKey identifies one alert to services that deduplicate: its
// trigger and its resolve carry the same key.
func incidentKey(m Message, now time.Time) string {
	if m.AlertID == 0 {
		return "copan-test-" + strconv.FormatInt(now.UnixNano(), 10)
	}
	return "copan-alert-" + strconv.FormatInt(m.AlertID, 10)
}

// ---- generic ----

// WebhookPayload is the body of a generic webhook.
type WebhookPayload struct {
	Event   string        `json:"event"`   // opened, escalated, resolved, test
	Message string        `json:"message"` // one line, for chat tools that show text
	Alert   *WebhookAlert `json:"alert"`   // null for a test
	SentAt  time.Time     `json:"sent_at"`
}

type WebhookAlert struct {
	ID         int64      `json:"id"`
	Rule       string     `json:"rule"`
	Subject    string     `json:"subject"`
	Severity   string     `json:"severity"`
	Title      string     `json:"title"`
	Detail     string     `json:"detail"`
	OpenedAt   time.Time  `json:"opened_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
	URL        string     `json:"url,omitempty"`
}

// Signature is the X-Copan-Signature value for a body sent at ts:
// "sha256=" + hex(HMAC-SHA256(secret, ts + "." + body)). Receivers
// recompute it, and reject old timestamps to stop replays.
func Signature(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (w *webhook) generic(ctx context.Context, m Message) error {
	now := w.now()
	headline, _ := Text(m)
	p := WebhookPayload{Event: m.Event, Message: headline, SentAt: now.UTC()}
	if m.Event != EventTest {
		p.Alert = &WebhookAlert{
			ID: m.AlertID, Rule: m.Rule, Subject: m.Subject, Severity: m.Severity, Title: m.Title,
			Detail: m.Detail, OpenedAt: m.OpenedAt, ResolvedAt: m.ResolvedAt, URL: m.URL,
		}
	}
	body, _ := json.Marshal(p)
	h := http.Header{}
	if w.cfg.Secret != "" {
		ts := now.Unix()
		h.Set("X-Copan-Timestamp", strconv.FormatInt(ts, 10))
		h.Set("X-Copan-Signature", Signature(w.cfg.Secret, ts, body))
	}
	return postJSON(ctx, "webhook", w.cfg.URL, h, body)
}

// ---- PagerDuty Events API v2 ----

func (w *webhook) pagerDuty(ctx context.Context, m Message) error {
	key := incidentKey(m, w.now())
	send := func(action string) error {
		ev := map[string]any{"routing_key": w.cfg.RoutingKey, "event_action": action, "dedup_key": key}
		if action == "trigger" {
			severity := map[string]string{SeverityCritical: "critical", SeverityWarning: "warning"}[m.Severity]
			summary := m.Title
			if m.Event == EventTest {
				severity, summary = "info", "Test message from Çopan"
			}
			if severity == "" {
				severity = "warning"
			}
			ev["client"] = "Çopan"
			ev["payload"] = map[string]any{
				"summary":   cut(summary, 1024),
				"source":    "copan",
				"severity":  severity,
				"timestamp": m.OpenedAt.UTC().Format(time.RFC3339),
				"component": m.Subject,
				"group":     m.Rule,
				"custom_details": map[string]string{
					"detail": m.Detail, "rule": m.Rule, "subject": m.Subject,
				},
			}
			if m.URL != "" {
				ev["client_url"] = m.URL
			}
		}
		body, _ := json.Marshal(ev)
		return postJSON(ctx, "pagerduty", w.cfg.URL, nil, body)
	}
	switch m.Event {
	case EventResolved:
		return send("resolve")
	case EventTest:
		// Check the key works without leaving an incident open.
		if err := send("trigger"); err != nil {
			return err
		}
		return send("resolve")
	}
	return send("trigger")
}

// ---- Opsgenie Alert API ----

func (w *webhook) opsgenie(ctx context.Context, m Message) error {
	alias := incidentKey(m, w.now())
	h := http.Header{"Authorization": {"GenieKey " + w.cfg.APIKey}}
	create := func() error {
		priority := map[string]string{SeverityCritical: "P1", SeverityWarning: "P3"}[m.Severity]
		message, description := m.Title, m.Detail
		if m.Event == EventTest {
			priority, message = "P5", "Test message from Çopan"
		}
		if priority == "" {
			priority = "P3"
		}
		tags := []string{"copan"}
		if m.Rule != "" {
			tags = append(tags, m.Rule)
		}
		body, _ := json.Marshal(map[string]any{
			"message":     cut(message, 130),
			"alias":       alias,
			"description": cut(description, 15000),
			"priority":    priority,
			"source":      "Çopan",
			"tags":        tags,
			"details":     map[string]string{"rule": m.Rule, "subject": m.Subject},
		})
		return postJSON(ctx, "opsgenie", w.cfg.URL+"/v2/alerts", h, body)
	}
	closeAlert := func(note string) error {
		body, _ := json.Marshal(map[string]string{"source": "Çopan", "note": note})
		return postJSON(ctx, "opsgenie", w.cfg.URL+"/v2/alerts/"+url.PathEscape(alias)+"/close?identifierType=alias", h, body)
	}
	switch m.Event {
	case EventResolved:
		note := "Resolved in Çopan"
		if m.ResolvedAt != nil {
			note += " after " + Since(m.OpenedAt, *m.ResolvedAt)
		}
		return closeAlert(note)
	case EventTest:
		if err := create(); err != nil {
			return err
		}
		return closeAlert("Test message, closed right away")
	}
	return create()
}
