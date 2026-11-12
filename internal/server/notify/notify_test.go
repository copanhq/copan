// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const token = "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-ra"

type fakeTelegram struct {
	mu    sync.Mutex
	paths []string
	sent  []map[string]any
	reply func() (int, string)
}

func (f *fakeTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var m map[string]any
	json.Unmarshal(body, &m)
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.sent = append(f.sent, m)
	reply := f.reply
	f.mu.Unlock()
	code, resp := 200, `{"ok": true, "result": {}}`
	if reply != nil {
		code, resp = reply()
	}
	w.WriteHeader(code)
	fmt.Fprint(w, resp)
}

func newTG(t *testing.T, f *fakeTelegram) Channel {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	ch, err := New("telegram", json.RawMessage(fmt.Sprintf(`{"bot_token": %q, "chat_id": "-1001234567890", "api_url": %q}`, token, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

var opened = time.Date(2026, 11, 10, 12, 1, 0, 0, time.UTC)

func TestTelegramSend(t *testing.T) {
	f := &fakeTelegram{}
	ch := newTG(t, f)
	err := ch.Send(context.Background(), Message{
		Event: EventOpened, Severity: SeverityCritical, Title: "Site down: shop.example.com",
		Detail: "HTTP 502 <bad gateway> & co (2 checks in a row)", OpenedAt: opened,
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.paths[0] != "/bot"+token+"/sendMessage" {
		t.Errorf("path = %s", f.paths[0])
	}
	m := f.sent[0]
	text := m["text"].(string)
	want := "🔴 <b>CRITICAL</b> · Site down: shop.example.com\nHTTP 502 &lt;bad gateway&gt; &amp; co (2 checks in a row)\n<i>since 2026-11-10 12:01 UTC</i>"
	if m["chat_id"] != "-1001234567890" || m["parse_mode"] != "HTML" || text != want {
		t.Errorf("sent %v\ntext:\n%s\nwant:\n%s", m, text, want)
	}

	resolved := opened.Add(14 * time.Minute)
	ch.Send(context.Background(), Message{Event: EventResolved, Severity: SeverityCritical, Title: "Site down: shop.example.com", OpenedAt: opened, ResolvedAt: &resolved})
	if got := f.sent[1]["text"]; got != "✅ <b>RESOLVED</b> · Site down: shop.example.com\n<i>after 14m</i>" {
		t.Errorf("resolved text = %q", got)
	}
}

func TestTelegramErrors(t *testing.T) {
	f := &fakeTelegram{}
	ch := newTG(t, f)
	msg := Message{Event: EventOpened, Severity: SeverityWarning, Title: "x"}

	f.reply = func() (int, string) {
		return 429, `{"ok": false, "error_code": 429, "description": "Too Many Requests: retry after 7", "parameters": {"retry_after": 7}}`
	}
	var ra *RetryAfterError
	if err := ch.Send(context.Background(), msg); !errors.As(err, &ra) || ra.After != 7*time.Second {
		t.Errorf("429: %v", err)
	}

	f.reply = func() (int, string) {
		return 400, `{"ok": false, "error_code": 400, "description": "Bad Request: chat not found"}`
	}
	if err := ch.Send(context.Background(), msg); !IsPermanent(err) || !strings.Contains(err.Error(), "chat not found") {
		t.Errorf("400 must be permanent: %v", err)
	}
	f.reply = func() (int, string) { return 401, `{"ok": false, "error_code": 401, "description": "Unauthorized"}` }
	if err := ch.Send(context.Background(), msg); !IsPermanent(err) {
		t.Errorf("401 must be permanent: %v", err)
	}
	f.reply = func() (int, string) { return 502, `{"ok": false, "error_code": 502, "description": "Bad Gateway"}` }
	if err := ch.Send(context.Background(), msg); err == nil || IsPermanent(err) {
		t.Errorf("502 must be retryable: %v", err)
	}
	f.reply = func() (int, string) { return 502, `<html>nginx</html>` }
	if err := ch.Send(context.Background(), msg); err == nil || IsPermanent(err) || strings.Contains(err.Error(), token) {
		t.Errorf("non-JSON 502: %v", err)
	}
}

func TestTelegramNetworkErrorHidesToken(t *testing.T) {
	ch, _ := New("telegram", json.RawMessage(fmt.Sprintf(`{"bot_token": %q, "chat_id": "1", "api_url": "http://127.0.0.1:1"}`, token)))
	err := ch.Send(context.Background(), Message{Event: EventTest})
	if err == nil || strings.Contains(err.Error(), token) || IsPermanent(err) {
		t.Errorf("err = %v (must be retryable and must not leak the bot token)", err)
	}
}

func TestTelegramConfig(t *testing.T) {
	for cfg, want := range map[string]string{
		`{"bot_token": "nope", "chat_id": "1"}`:                        "bot_token must look like",
		`{"bot_token": "` + token + `"}`:                               "chat_id is required",
		`{"bot_token": "` + token + `", "chat_id": "1", "typo": true}`: "unknown field",
		`not json`: "telegram config",
	} {
		if _, err := New("telegram", json.RawMessage(cfg)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", cfg, err, want)
		}
	}
	if _, err := New("pager", nil); err == nil || !strings.Contains(err.Error(), "known: ") || !strings.Contains(err.Error(), "telegram") {
		t.Errorf("unknown type: %v", err)
	}
}

func TestTelegramTruncatesSafely(t *testing.T) {
	m := renderTelegram(Message{Event: EventOpened, Severity: SeverityWarning, Title: "t", Detail: strings.Repeat("ç<", 4000)})
	// Telegram's 4096 limit counts text after parsing the HTML: entities are one character.
	visible := html.UnescapeString(regexp.MustCompile(`<[^>]+>`).ReplaceAllString(m, ""))
	if !strings.HasSuffix(strings.Split(m, "\n")[1], "…") || strings.Count(m, "<b>") != 1 || len([]rune(visible)) > 4096 {
		t.Errorf("long message not truncated safely (%d visible runes)", len([]rune(visible)))
	}
}

func TestAcceptsAndSince(t *testing.T) {
	if !Accepts(SeverityWarning, SeverityCritical) || !Accepts(SeverityWarning, SeverityWarning) ||
		Accepts(SeverityCritical, SeverityWarning) || !Accepts(SeverityCritical, SeverityCritical) {
		t.Error("Accepts")
	}
	base := time.Unix(0, 0)
	for d, want := range map[time.Duration]string{
		45 * time.Second: "45s", 14 * time.Minute: "14m", 3*time.Hour + 5*time.Minute: "3h 5m", 52 * time.Hour: "2d 4h",
	} {
		if got := Since(base, base.Add(d)); got != want {
			t.Errorf("Since(%v) = %q, want %q", d, got, want)
		}
	}
}
