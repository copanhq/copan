// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

func init() {
	Register("slack", newSlack, `{"webhook_url": "https://hooks.slack.com/services/T000/B000/XXXX"}`)
}

// SlackConfig is stored in alert_channels.config for type "slack".
type SlackConfig struct {
	// An incoming webhook (Slack app → Incoming Webhooks): it posts to the
	// channel chosen when it was created. Mattermost's compatible ones work.
	WebhookURL string `json:"webhook_url"`
}

type slack struct{ url string }

func newSlack(raw json.RawMessage) (Channel, error) {
	var cfg SlackConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("slack config: %w", err)
	}
	if cfg.WebhookURL == "" {
		return nil, fmt.Errorf("slack config: webhook_url is required (https://hooks.slack.com/services/…)")
	}
	u, err := checkURL("slack config: webhook_url", cfg.WebhookURL)
	if err != nil {
		return nil, err
	}
	return &slack{url: u}, nil
}

func (s *slack) Send(ctx context.Context, m Message) error {
	body, _ := json.Marshal(renderSlack(m))
	// A revoked webhook or archived channel is a 4xx (no_service,
	// channel_is_archived): permanent. Rate limits are 429.
	return postJSON(ctx, "slack", s.url, nil, body)
}

// slackEscape escapes the three characters Slack's mrkdwn treats as markup,
// so alert text can't produce links or mentions.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func renderSlack(m Message) map[string]any {
	headline, _ := Text(m) // plain, for notifications and clients without blocks
	title, detail := slackEscape.Replace(cut(m.Title, 300)), slackEscape.Replace(cut(m.Detail, 2500))
	var text, context string
	switch m.Event {
	case EventResolved:
		text = "✅ *RESOLVED* · " + title
		if m.ResolvedAt != nil {
			context = "after " + Since(m.OpenedAt, *m.ResolvedAt)
		}
	case EventTest:
		text = "🧪 *Test message from Çopan*"
		if detail != "" {
			text += "\n" + detail
		}
	default:
		icon := "🟠"
		if m.Severity == SeverityCritical {
			icon = "🔴"
		}
		text = fmt.Sprintf("%s *%s* · %s", icon, strings.ToUpper(m.Severity), title)
		if detail != "" {
			text += "\n" + detail
		}
		if !m.OpenedAt.IsZero() {
			context = "since " + m.OpenedAt.UTC().Format("2006-01-02 15:04") + " UTC"
		}
	}
	if m.URL != "" {
		text += "\n<" + slackEscape.Replace(m.URL) + "|Open in Çopan>"
	}
	blocks := []any{map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}}}
	if context != "" {
		blocks = append(blocks, map[string]any{"type": "context", "elements": []any{map[string]string{"type": "mrkdwn", "text": context}}})
	}
	return map[string]any{"text": cut(headline, 300), "blocks": blocks}
}
