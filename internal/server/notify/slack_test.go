// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestSlackSend(t *testing.T) {
	f := &recorder{}
	ch := channel(t, "slack", `{"webhook_url": "`+endpoint(t, f)+`/services/T0/B0/X"}`)
	ctx := context.Background()
	m := alertMsg
	m.Detail = "HTTP 502 <script> & <@here>" // mrkdwn markup must not survive
	for _, msg := range []Message{m, resolvedMsg, testMsg} {
		if err := ch.Send(ctx, msg); err != nil {
			t.Fatal(err)
		}
	}
	type block struct {
		Type     string
		Text     struct{ Text string }
		Elements []struct{ Text string }
	}
	var opened, resolved, test struct {
		Text   string
		Blocks []block
	}
	json.Unmarshal(f.reqs[0].raw, &opened)
	json.Unmarshal(f.reqs[1].raw, &resolved)
	json.Unmarshal(f.reqs[2].raw, &test)

	if f.reqs[0].path != "/services/T0/B0/X" || opened.Text != "CRITICAL · Site down: shop.example.com" {
		t.Errorf("opened = %s", f.reqs[0].raw)
	}
	sec := opened.Blocks[0].Text.Text
	if !strings.HasPrefix(sec, "🔴 *CRITICAL* · Site down: shop.example.com\n") ||
		!strings.Contains(sec, "HTTP 502 &lt;script&gt; &amp; &lt;@here&gt;") || strings.Contains(sec, "<@here>") {
		t.Errorf("opened section = %q", sec)
	}
	if len(opened.Blocks) != 2 || opened.Blocks[1].Elements[0].Text != "since 2026-11-10 12:01 UTC" {
		t.Errorf("opened context = %+v", opened.Blocks)
	}
	if resolved.Blocks[0].Text.Text != "✅ *RESOLVED* · Site down: shop.example.com" || resolved.Blocks[1].Elements[0].Text != "after 14m" {
		t.Errorf("resolved = %s", f.reqs[1].raw)
	}
	if !strings.HasPrefix(test.Blocks[0].Text.Text, "🧪 *Test message from Çopan*") || len(test.Blocks) != 1 {
		t.Errorf("test = %s", f.reqs[2].raw)
	}

	// Slack's answer to a revoked webhook: permanent.
	f.reply = func() (int, string) { return 404, "no_service" }
	if err := ch.Send(ctx, m); !IsPermanent(err) || !strings.Contains(err.Error(), "no_service") {
		t.Errorf("revoked webhook: %v", err)
	}
}

func TestSlackConfig(t *testing.T) {
	for _, bad := range []string{`{}`, `{"webhook_url": "hooks.slack.com/services/x"}`, `{"webhook_url": "http://hooks.slack.com/services/x"}`, `{"webhook_url": "https://hooks.slack.com/x", "channel": "#ops"}`} {
		if _, err := New("slack", json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := New("slack", json.RawMessage(`{"webhook_url": "https://hooks.slack.com/services/T000/B000/XXXX"}`)); err != nil {
		t.Error(err)
	}
}
