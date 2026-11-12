// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type recorded struct {
	path, query string
	header      http.Header
	body        map[string]any
	raw         []byte
}

// recorder is an HTTP endpoint that keeps every request and answers 202
// unless reply says otherwise.
type recorder struct {
	mu    sync.Mutex
	reqs  []recorded
	reply func() (int, string)
}

func (f *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	json.Unmarshal(raw, &body)
	f.mu.Lock()
	f.reqs = append(f.reqs, recorded{r.URL.Path, r.URL.RawQuery, r.Header.Clone(), body, raw})
	reply := f.reply
	f.mu.Unlock()
	code, resp := http.StatusAccepted, `{"status": "success"}`
	if reply != nil {
		code, resp = reply()
	}
	if code == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "12")
	}
	w.WriteHeader(code)
	fmt.Fprint(w, resp)
}

func endpoint(t *testing.T, f http.Handler) string {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv.URL
}

func channel(t *testing.T, typ, config string) Channel {
	t.Helper()
	ch, err := New(typ, json.RawMessage(config))
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

var (
	resolvedAt = opened.Add(14 * time.Minute)
	alertMsg   = Message{AlertID: 7, Rule: "site_down", Subject: "check:3", Event: EventOpened, Severity: SeverityCritical,
		Title: "Site down: shop.example.com", Detail: "HTTP 502 (2 checks in a row)", OpenedAt: opened}
	resolvedMsg = Message{AlertID: 7, Rule: "site_down", Subject: "check:3", Event: EventResolved, Severity: SeverityCritical,
		Title: "Site down: shop.example.com", OpenedAt: opened, ResolvedAt: &resolvedAt}
	testMsg = Message{Event: EventTest, Detail: "Sent from the Çopan dashboard."}
)

func TestWebhookGeneric(t *testing.T) {
	f := &recorder{}
	url := endpoint(t, f) + "/hooks/copan"
	signed := channel(t, "webhook", fmt.Sprintf(`{"url": %q, "secret": "s3cret"}`, url)).(*webhook)
	signed.now = func() time.Time { return opened.Add(time.Minute) }
	if err := signed.Send(context.Background(), alertMsg); err != nil {
		t.Fatal(err)
	}
	r := f.reqs[0]
	if r.path != "/hooks/copan" || r.body["event"] != "opened" || r.body["message"] != "CRITICAL · Site down: shop.example.com" {
		t.Errorf("request = %s %s", r.path, r.raw)
	}
	var p WebhookPayload
	json.Unmarshal(r.raw, &p)
	if p.Alert == nil || p.Alert.ID != 7 || p.Alert.Rule != "site_down" || p.Alert.Subject != "check:3" || !p.Alert.OpenedAt.Equal(opened) {
		t.Errorf("alert = %+v", p.Alert)
	}
	ts, _ := strconv.ParseInt(r.header.Get("X-Copan-Timestamp"), 10, 64)
	if ts != opened.Add(time.Minute).Unix() || r.header.Get("X-Copan-Signature") != Signature("s3cret", ts, r.raw) {
		t.Errorf("signature headers = %v", r.header)
	}
	if Signature("other", ts, r.raw) == r.header.Get("X-Copan-Signature") || Signature("s3cret", ts+1, r.raw) == r.header.Get("X-Copan-Signature") {
		t.Error("signature doesn't depend on the secret and timestamp")
	}

	plain := channel(t, "webhook", fmt.Sprintf(`{"url": %q}`, url))
	if err := plain.Send(context.Background(), testMsg); err != nil {
		t.Fatal(err)
	}
	r = f.reqs[1]
	if r.header.Get("X-Copan-Signature") != "" || r.body["event"] != "test" || r.body["alert"] != nil {
		t.Errorf("unsigned test = %v %s", r.header, r.raw)
	}
}

func TestWebhookPagerDuty(t *testing.T) {
	f := &recorder{}
	cfg := fmt.Sprintf(`{"preset": "pagerduty", "routing_key": "R0ut1ngKeyR0ut1ngKeyR0ut1ngKey12", "url": %q}`, endpoint(t, f)+"/v2/enqueue")
	ch := channel(t, "webhook", cfg)
	ctx := context.Background()
	for _, m := range []Message{alertMsg, resolvedMsg, testMsg} {
		if err := ch.Send(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.reqs) != 4 {
		t.Fatalf("requests = %d, want trigger, resolve, and trigger+resolve for the test", len(f.reqs))
	}
	trig, res := f.reqs[0].body, f.reqs[1].body
	payload, _ := trig["payload"].(map[string]any)
	if trig["event_action"] != "trigger" || trig["dedup_key"] != "copan-alert-7" || trig["routing_key"] != "R0ut1ngKeyR0ut1ngKeyR0ut1ngKey12" ||
		payload["severity"] != "critical" || payload["summary"] != "Site down: shop.example.com" || payload["source"] != "copan" {
		t.Errorf("trigger = %s", f.reqs[0].raw)
	}
	if res["event_action"] != "resolve" || res["dedup_key"] != "copan-alert-7" || res["payload"] != nil {
		t.Errorf("resolve = %s", f.reqs[1].raw)
	}
	tt, tr := f.reqs[2].body, f.reqs[3].body
	tp, _ := tt["payload"].(map[string]any)
	if tp["severity"] != "info" || tr["event_action"] != "resolve" || tt["dedup_key"] != tr["dedup_key"] || !strings.HasPrefix(tt["dedup_key"].(string), "copan-test-") {
		t.Errorf("test = %s then %s", f.reqs[2].raw, f.reqs[3].raw)
	}
}

func TestWebhookOpsgenie(t *testing.T) {
	f := &recorder{}
	const key = "eb243592-faa2-4ba2-a551q-1afdf565c889"
	if _, err := New("webhook", json.RawMessage(`{"preset": "opsgenie", "api_key": "`+key+`"}`)); err == nil {
		t.Error("malformed api_key accepted")
	}
	ch := channel(t, "webhook", fmt.Sprintf(`{"preset": "opsgenie", "api_key": "eb243592-faa2-4ba2-a551-1afdf565c889", "url": %q}`, endpoint(t, f)))
	ctx := context.Background()
	for _, m := range []Message{alertMsg, resolvedMsg} {
		if err := ch.Send(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	c, cl := f.reqs[0], f.reqs[1]
	if c.path != "/v2/alerts" || c.header.Get("Authorization") != "GenieKey eb243592-faa2-4ba2-a551-1afdf565c889" ||
		c.body["alias"] != "copan-alert-7" || c.body["priority"] != "P1" || c.body["message"] != "Site down: shop.example.com" {
		t.Errorf("create = %s %v %s", c.path, c.header, c.raw)
	}
	if cl.path != "/v2/alerts/copan-alert-7/close" || cl.query != "identifierType=alias" || cl.body["note"] != "Resolved in Çopan after 14m" {
		t.Errorf("close = %s?%s %s", cl.path, cl.query, cl.raw)
	}
}

func TestWebhookErrors(t *testing.T) {
	f := &recorder{}
	ch := channel(t, "webhook", fmt.Sprintf(`{"url": %q}`, endpoint(t, f)))
	ctx := context.Background()
	for _, tc := range []struct {
		code      int
		permanent bool
		retry     time.Duration
	}{
		{400, true, 0}, {404, true, 0}, {429, false, 12 * time.Second}, {500, false, 0}, {503, false, 0},
	} {
		f.reply = func() (int, string) { return tc.code, "nope" }
		err := ch.Send(ctx, alertMsg)
		var ra *RetryAfterError
		if err == nil || IsPermanent(err) != tc.permanent || (tc.retry > 0) != errors.As(err, &ra) || (ra != nil && ra.After != tc.retry) {
			t.Errorf("HTTP %d: err = %v (permanent %v)", tc.code, err, IsPermanent(err))
		}
	}

	// Unreachable: retried, and the URL (often the secret) isn't in the error.
	ch = channel(t, "webhook", `{"url": "http://127.0.0.1:1/hooks/T0K3N-in-the-path?token=T0K3N"}`)
	err := ch.Send(ctx, alertMsg)
	if err == nil || IsPermanent(err) || strings.Contains(err.Error(), "T0K3N") {
		t.Errorf("network error = %v", err)
	}
}

func TestWebhookConfig(t *testing.T) {
	for _, bad := range []string{
		`{}`,
		`{"url": "ftp://example.com/x"}`,
		`{"url": "http://hooks.example.com/x"}`, // clear text, not local
		`{"url": "https://example.com", "routing_key": "R0ut1ngKeyR0ut1ngKeyR0ut1ngKey12"}`,
		`{"preset": "pagerduty", "routing_key": "short"}`,
		`{"preset": "pagerduty", "routing_key": "R0ut1ngKeyR0ut1ngKeyR0ut1ngKey12", "secret": "x"}`,
		`{"preset": "opsgenie"}`,
		`{"preset": "victorops", "url": "https://example.com"}`,
		`{"url": "https://example.com", "headers": {}}`,
	} {
		if _, err := New("webhook", json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, good := range []string{
		`{"url": "https://example.com/hook"}`,
		`{"url": "http://127.0.0.1:9000/hook", "secret": "x"}`,
		`{"preset": "pagerduty", "routing_key": "R0ut1ngKeyR0ut1ngKeyR0ut1ngKey12"}`,
		`{"preset": "pagerduty", "routing_key": "R0ut1ngKeyR0ut1ngKeyR0ut1ngKey12", "url": "https://events.eu.pagerduty.com/v2/enqueue"}`,
		`{"preset": "opsgenie", "api_key": "eb243592-faa2-4ba2-a551-1afdf565c889", "url": "https://api.eu.opsgenie.com"}`,
	} {
		if _, err := New("webhook", json.RawMessage(good)); err != nil {
			t.Errorf("rejected %s: %v", good, err)
		}
	}
}
