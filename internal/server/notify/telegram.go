// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

func init() {
	Register("telegram", newTelegram, `{"bot_token": "123456789:AA...", "chat_id": "-1001234567890"}`)
}

// TelegramConfig is stored in alert_channels.config for type "telegram".
type TelegramConfig struct {
	BotToken string `json:"bot_token"` // from @BotFather
	ChatID   string `json:"chat_id"`   // numeric id (groups: -100…) or @channelname
	// APIURL overrides https://api.telegram.org (a local Bot API server, tests).
	APIURL string `json:"api_url,omitempty"`
}

var botToken = regexp.MustCompile(`^\d{5,}:[A-Za-z0-9_-]{30,}$`)

type telegram struct {
	cfg  TelegramConfig
	http *http.Client
}

func newTelegram(raw json.RawMessage) (Channel, error) {
	var cfg TelegramConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("telegram config: %w", err)
	}
	cfg.ChatID = strings.TrimSpace(cfg.ChatID)
	switch {
	case !botToken.MatchString(cfg.BotToken):
		return nil, errors.New("telegram config: bot_token must look like 123456789:AA… (from @BotFather)")
	case cfg.ChatID == "":
		return nil, errors.New("telegram config: chat_id is required (a numeric id such as -1001234567890, or @channelname)")
	}
	if cfg.APIURL == "" {
		cfg.APIURL = "https://api.telegram.org"
	}
	cfg.APIURL = strings.TrimRight(cfg.APIURL, "/")
	return &telegram{cfg: cfg, http: &http.Client{Timeout: 15 * time.Second}}, nil
}

func (t *telegram) Send(ctx context.Context, m Message) error {
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  t.cfg.ChatID,
		"text":                     renderTelegram(m),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	url := t.cfg.APIURL + "/bot" + t.cfg.BotToken + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return Permanent(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.http.Do(req)
	if err != nil {
		// Never include the URL: it contains the bot token.
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) {
			err = ue.Unwrap()
		}
		return fmt.Errorf("telegram: %w", err)
	}
	defer resp.Body.Close()

	var r struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(data, &r); err != nil {
		return fmt.Errorf("telegram: HTTP %d, unreadable response", resp.StatusCode)
	}
	if r.OK {
		return nil
	}
	err = fmt.Errorf("telegram: %d %s", r.ErrorCode, r.Description)
	switch {
	case r.ErrorCode == http.StatusTooManyRequests:
		return &RetryAfterError{After: time.Duration(max(r.Parameters.RetryAfter, 1)) * time.Second, Err: err}
	case r.ErrorCode >= 400 && r.ErrorCode < 500:
		// 400 chat not found / bad request, 401 bad token, 403 bot kicked: an admin must fix the channel.
		return Permanent(err)
	}
	return err
}

func renderTelegram(m Message) string {
	// Shorten the free text, not the rendered HTML: cutting markup or a UTF-8
	// sequence makes Telegram reject the whole message.
	if r := []rune(m.Detail); len(r) > 3000 {
		m.Detail = string(r[:3000]) + "…"
	}
	if r := []rune(m.Title); len(r) > 300 {
		m.Title = string(r[:300]) + "…"
	}
	icon := map[string]string{SeverityCritical: "🔴", SeverityWarning: "🟠"}[m.Severity]
	if icon == "" {
		icon = "🟠"
	}
	var b strings.Builder
	switch m.Event {
	case EventResolved:
		fmt.Fprintf(&b, "✅ <b>RESOLVED</b> · %s", html.EscapeString(m.Title))
		if m.ResolvedAt != nil {
			fmt.Fprintf(&b, "\n<i>after %s</i>", Since(m.OpenedAt, *m.ResolvedAt))
		}
	case EventTest:
		b.WriteString("🧪 <b>Test message from Çopan</b>")
		if m.Detail != "" {
			fmt.Fprintf(&b, "\n%s", html.EscapeString(m.Detail))
		}
	default:
		fmt.Fprintf(&b, "%s <b>%s</b> · %s", icon, strings.ToUpper(html.EscapeString(m.Severity)), html.EscapeString(m.Title))
		if m.Detail != "" {
			fmt.Fprintf(&b, "\n%s", html.EscapeString(m.Detail))
		}
		if !m.OpenedAt.IsZero() {
			fmt.Fprintf(&b, "\n<i>since %s UTC</i>", m.OpenedAt.UTC().Format("2006-01-02 15:04"))
		}
	}
	if m.URL != "" {
		fmt.Fprintf(&b, "\n<a href=\"%s\">Open in Çopan</a>", html.EscapeString(m.URL))
	}
	return b.String()
}
