// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is just enough of an SMTP server: EHLO, STARTTLS, AUTH PLAIN,
// MAIL, RCPT, DATA, QUIT.
type fakeSMTP struct {
	addr     string
	cert     tls.Certificate
	roots    *x509.CertPool
	starttls bool // offer STARTTLS
	rcptCode int  // answer RCPT with this instead of 250
	mu       sync.Mutex
	mails    []sentMail
	logins   []string // "user:password", and whether TLS was on
}

type sentMail struct {
	from string
	to   []string
	data string
	tls  bool
}

// testCert borrows httptest's self-signed certificate (valid for 127.0.0.1).
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv.TLS.Certificates[0], roots
}

func newFakeSMTP(t *testing.T, implicitTLS bool) *fakeSMTP {
	f := &fakeSMTP{starttls: true}
	f.cert, f.roots = testCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if implicitTLS {
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{f.cert}})
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, implicitTLS)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn, inTLS bool) {
	defer c.Close()
	tp := textproto.NewConn(c)
	tp.PrintfLine("220 fake ESMTP")
	var m sentMail
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(cmd) {
		case "EHLO", "HELO":
			ext := []string{"250-fake", "250-AUTH PLAIN"}
			if f.starttls && !inTLS {
				ext = append(ext, "250-STARTTLS")
			}
			for _, e := range ext {
				tp.PrintfLine("%s", e)
			}
			tp.PrintfLine("250 8BITMIME")
		case "STARTTLS":
			tp.PrintfLine("220 go ahead")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			c, tp, inTLS = tc, textproto.NewConn(tc), true
		case "AUTH":
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(arg, "PLAIN "))
			parts := strings.Split(string(raw), "\x00")
			f.mu.Lock()
			f.logins = append(f.logins, fmt.Sprintf("%s:%s tls=%v", parts[1], parts[2], inTLS))
			f.mu.Unlock()
			if parts[2] != "app-password" {
				tp.PrintfLine("535 5.7.8 bad credentials")
				continue
			}
			tp.PrintfLine("235 ok")
		case "MAIL":
			m = sentMail{from: arg, tls: inTLS}
			tp.PrintfLine("250 ok")
		case "RCPT":
			if f.rcptCode != 0 {
				tp.PrintfLine("%d no", f.rcptCode)
				continue
			}
			m.to = append(m.to, arg)
			tp.PrintfLine("250 ok")
		case "DATA":
			tp.PrintfLine("354 go on")
			data, _ := tp.ReadDotBytes()
			m.data = string(data)
			f.mu.Lock()
			f.mails = append(f.mails, m)
			f.mu.Unlock()
			tp.PrintfLine("250 queued")
		case "QUIT":
			tp.PrintfLine("221 bye")
			return
		default:
			tp.PrintfLine("502 what")
		}
	}
}

func (f *fakeSMTP) channel(t *testing.T, extra string) *email {
	t.Helper()
	host, port, _ := net.SplitHostPort(f.addr)
	ch := channel(t, "email", fmt.Sprintf(`{"host": %q, "port": %s, "username": "alerts@example.com", "password": "app-password",
		"from": "Çopan <alerts@example.com>", "to": ["ops@example.com", "Dev Team <dev@example.com>"]%s}`, host, port, extra)).(*email)
	ch.roots = f.roots
	ch.now = func() time.Time { return opened.Add(time.Minute) }
	return ch
}

// parse reads a received message: decoded subject, headers, text and HTML.
func parse(t *testing.T, data string) (subject string, h mail.Header, text, htmlPart string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ = new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	_, params, _ := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(p) // multipart decodes quoted-printable
		if strings.HasPrefix(p.Header.Get("Content-Type"), "text/html") {
			htmlPart = string(b)
		} else {
			text = string(b)
		}
	}
	return subject, msg.Header, text, htmlPart
}

func TestEmailSTARTTLS(t *testing.T) {
	f := newFakeSMTP(t, false)
	ch := f.channel(t, "")
	ctx := context.Background()
	m := alertMsg
	m.Detail = "HTTP 502 <b>not bold</b>"
	for _, msg := range []Message{m, resolvedMsg} {
		if err := ch.Send(ctx, msg); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.logins) != 2 || f.logins[0] != "alerts@example.com:app-password tls=true" {
		t.Errorf("logins = %q (must be over TLS)", f.logins)
	}
	sent := f.mails[0]
	if !sent.tls || !strings.HasPrefix(sent.from, "FROM:<alerts@example.com>") || len(sent.to) != 2 || sent.to[1] != "TO:<dev@example.com>" {
		t.Errorf("envelope = %+v", sent)
	}
	subject, h, text, htmlPart := parse(t, sent.data)
	if subject != "[Çopan] CRITICAL · Site down: shop.example.com" || h.Get("Message-Id") != "<copan-alert-7@example.com>" ||
		h.Get("Auto-Submitted") != "auto-generated" || !strings.Contains(h.Get("From"), "alerts@example.com") {
		t.Errorf("headers: subject %q, %v", subject, h)
	}
	if !strings.Contains(text, "HTTP 502 <b>not bold</b>") || !strings.Contains(text, "Since 2026-11-10 12:01 UTC") {
		t.Errorf("text part = %q", text)
	}
	if !strings.Contains(htmlPart, "HTTP 502 &lt;b&gt;not bold&lt;/b&gt;") || strings.Contains(htmlPart, "<b>not bold") {
		t.Errorf("html part not escaped: %q", htmlPart)
	}
	subject, h, text, _ = parse(t, f.mails[1].data)
	if subject != "[Çopan] RESOLVED · Site down: shop.example.com" || h.Get("In-Reply-To") != "<copan-alert-7@example.com>" ||
		h.Get("Message-Id") != "<copan-alert-7-resolved@example.com>" || !strings.Contains(text, "after 14m") {
		t.Errorf("resolved: %q %v %q", subject, h, text)
	}
}

func TestEmailImplicitTLS(t *testing.T) {
	f := newFakeSMTP(t, true)
	if err := f.channel(t, `, "security": "tls"`).Send(context.Background(), testMsg); err != nil {
		t.Fatal(err)
	}
	if len(f.mails) != 1 || !f.mails[0].tls {
		t.Errorf("mails = %+v", f.mails)
	}
}

func TestEmailErrors(t *testing.T) {
	ctx := context.Background()

	// STARTTLS hidden (an attacker on the path, or a misconfigured
	// server): fail, and never send the password in clear text.
	f := newFakeSMTP(t, false)
	f.starttls = false
	err := f.channel(t, "").Send(ctx, alertMsg)
	if !IsPermanent(err) || !strings.Contains(err.Error(), "STARTTLS") || len(f.logins) != 0 {
		t.Errorf("no STARTTLS: err %v, logins %q", err, f.logins)
	}

	// Wrong password: 535, permanent.
	f = newFakeSMTP(t, false)
	ch := f.channel(t, "")
	ch.cfg.Password = "wrong"
	if err := ch.Send(ctx, alertMsg); !IsPermanent(err) || strings.Contains(err.Error(), "wrong") {
		t.Errorf("bad login: %v", err)
	}
	// Rejected recipient: 550 permanent, 451 retried.
	f.rcptCode = 550
	if err := f.channel(t, "").Send(ctx, alertMsg); !IsPermanent(err) {
		t.Errorf("550: %v", err)
	}
	f.rcptCode = 451
	if err := f.channel(t, "").Send(ctx, alertMsg); err == nil || IsPermanent(err) {
		t.Errorf("451: %v", err)
	}
	// Certificate the server's name doesn't match: refused.
	f.rcptCode = 0
	ch = f.channel(t, "")
	ch.roots = nil // system roots don't know the test certificate
	logins := len(f.logins)
	if err := ch.Send(ctx, alertMsg); err == nil || len(f.logins) != logins {
		t.Errorf("untrusted certificate: err %v, logins %q", err, f.logins)
	}
	// A server that hangs up before greeting (it expects TLS from the
	// start): say so instead of a bare "EOF". Retried.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	ch = channel(t, "email", fmt.Sprintf(`{"host": %q, "port": %s, "from": "a@example.com", "to": ["b@example.com"]}`, host, port)).(*email)
	if err := ch.Send(ctx, alertMsg); err == nil || IsPermanent(err) || !strings.Contains(err.Error(), `"security": "tls"`) || !strings.Contains(err.Error(), "EOF") {
		t.Errorf("hang-up before greeting: %v", err)
	}
	// Implicit-TLS server reached with STARTTLS: both sides wait; the hint again.
	f = newFakeSMTP(t, true)
	short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := f.channel(t, `, "security": "starttls"`).Send(short, alertMsg); err == nil || !strings.Contains(err.Error(), `"security": "tls"`) {
		t.Errorf("STARTTLS to an implicit-TLS port: %v", err)
	}
	// Errors name the step: a rejected login says it was the login.
	f = newFakeSMTP(t, false)
	ch = f.channel(t, "")
	ch.cfg.Password = "wrong"
	if err := ch.Send(ctx, alertMsg); err == nil || !strings.Contains(err.Error(), "login as alerts@example.com") {
		t.Errorf("login step: %v", err)
	}

	// Nothing listening: retried.
	ch = channel(t, "email", `{"host": "127.0.0.1", "port": 1, "from": "a@example.com", "to": ["b@example.com"]}`).(*email)
	if err := ch.Send(ctx, alertMsg); err == nil || IsPermanent(err) {
		t.Errorf("unreachable: %v", err)
	}
}

func TestEmailConfig(t *testing.T) {
	for _, bad := range []string{
		`{}`,
		`{"host": "smtp.example.com", "from": "a@example.com", "to": []}`,
		`{"host": "smtp.example.com", "from": "not an address", "to": ["b@example.com"]}`,
		`{"host": "smtp.example.com", "from": "a@example.com", "to": ["nope"]}`,
		`{"host": "smtp.example.com", "security": "none", "from": "a@example.com", "to": ["b@example.com"]}`,
		`{"host": "smtp.example.com", "security": "ssl", "from": "a@example.com", "to": ["b@example.com"]}`,
		`{"host": "smtp.example.com", "username": "a", "from": "a@example.com", "to": ["b@example.com"]}`,
		`{"host": "smtp.example.com", "from": "a@example.com", "to": ["b@example.com"], "cc": ["c@example.com"]}`,
	} {
		if _, err := New("email", json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for good, port := range map[string]int{
		`{"host": "smtp.example.com", "from": "a@example.com", "to": ["b@example.com"]}`:                    587,
		`{"host": "smtp.example.com", "security": "tls", "from": "a@example.com", "to": ["b@example.com"]}`: 465,
		`{"host": "localhost", "security": "none", "from": "a@example.com", "to": ["b@example.com"]}`:       25,
		`{"host": "smtp.example.com", "port": 2525, "from": "a@example.com", "to": ["b@example.com"]}`:      2525,
		`{"host": "smtp.example.com", "port": 465, "from": "a@example.com", "to": ["b@example.com"]}`:       465,
	} {
		ch, err := New("email", json.RawMessage(good))
		if err != nil {
			t.Errorf("rejected %s: %v", good, err)
			continue
		}
		if p := ch.(*email).cfg.Port; p != port {
			t.Errorf("%s: port %d, want %d", good, p, port)
		}
		if sec := ch.(*email).cfg.Security; port == 465 && sec != SecurityTLS {
			t.Errorf("%s: security %s; port 465 means tls", good, sec)
		}
	}
}

func TestEmailEscalationThreads(t *testing.T) {
	ch := newFakeSMTP(t, false).channel(t, "")
	m := alertMsg
	m.Event, m.Stage, m.Title = EventEscalated, 3, "SSL certificate expires in 5 days: shop.example.com"
	subject, h, text, _ := parse(t, string(ch.render(m)))
	if subject != "[Çopan] CRITICAL · SSL certificate expires in 5 days: shop.example.com" ||
		h.Get("Message-Id") != "<copan-alert-7-stage3@example.com>" || h.Get("In-Reply-To") != "<copan-alert-7@example.com>" ||
		!strings.Contains(text, "SSL certificate expires in 5 days") {
		t.Errorf("escalated: %q %v %q", subject, h, text)
	}
}
