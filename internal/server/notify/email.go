// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"
)

func init() {
	Register("email", newEmail, `{"host": "smtp.example.com", "port": 587, "username": "alerts@example.com", "password": "…", "from": "Çopan <alerts@example.com>", "to": ["ops@example.com"]}`)
}

// Email security modes.
const (
	SecuritySTARTTLS = "starttls" // plain connection upgraded to TLS; port 587
	SecurityTLS      = "tls"      // TLS from the start; port 465
	SecurityNone     = "none"     // only to a mail server on this machine
)

// EmailConfig is stored in alert_channels.config for type "email".
type EmailConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port,omitempty"`     // default 587, or 465 with tls, 25 with none
	Security string   `json:"security,omitempty"` // default starttls
	Username string   `json:"username,omitempty"` // empty: no login (a local relay)
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"` // "Çopan <alerts@example.com>"
	To       []string `json:"to"`
}

type email struct {
	cfg   EmailConfig
	from  *mail.Address
	to    []*mail.Address
	now   func() time.Time
	roots *x509.CertPool // nil: the system's; tests set their own
}

func newEmail(raw json.RawMessage) (Channel, error) {
	var cfg EmailConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("email config: %w", err)
	}
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Security == "" {
		// Port 465 is TLS from the start (RFC 8314); STARTTLS there gets no
		// greeting and the server hangs up ("EOF").
		cfg.Security = SecuritySTARTTLS
		if cfg.Port == 465 {
			cfg.Security = SecurityTLS
		}
	}
	switch {
	case cfg.Host == "":
		return nil, errors.New("email config: host is required (your SMTP server)")
	case cfg.Security != SecuritySTARTTLS && cfg.Security != SecurityTLS && cfg.Security != SecurityNone:
		return nil, errors.New("email config: security must be starttls, tls or none")
	case cfg.Security == SecurityNone && !isLoopback(cfg.Host):
		return nil, errors.New("email config: security none is allowed only for a mail server on localhost; use starttls or tls")
	case (cfg.Username == "") != (cfg.Password == ""):
		return nil, errors.New("email config: username and password go together")
	case cfg.Port < 0 || cfg.Port > 65535:
		return nil, errors.New("email config: port must be 1-65535")
	}
	if cfg.Port == 0 {
		cfg.Port = map[string]int{SecuritySTARTTLS: 587, SecurityTLS: 465, SecurityNone: 25}[cfg.Security]
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("email config: from: %w", err)
	}
	if len(cfg.To) == 0 || len(cfg.To) > 50 {
		return nil, errors.New("email config: to must list 1 to 50 addresses")
	}
	e := &email{cfg: cfg, from: from, now: time.Now}
	for _, t := range cfg.To {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return nil, fmt.Errorf("email config: to %q: %w", t, err)
		}
		e.to = append(e.to, a)
	}
	return e, nil
}

func (e *email) Send(ctx context.Context, m Message) error {
	msg := e.render(m)
	if err := e.deliver(ctx, msg); err != nil {
		var tp *textproto.Error
		switch {
		case errors.As(err, &tp) && tp.Code >= 500:
			return Permanent(fmt.Errorf("email: %w", err)) // bad login, rejected address
		case IsPermanent(err):
			return err
		}
		return fmt.Errorf("email: %w", err) // 4xx, network: retried
	}
	return nil
}

// smtpStep names the SMTP step an error came from: a bare "EOF" says only
// that the server hung up, not when.
func smtpStep(step string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", step, err)
}

func (e *email) deliver(ctx context.Context, msg []byte) error {
	addr := net.JoinHostPort(e.cfg.Host, strconv.Itoa(e.cfg.Port))
	tlsCfg := &tls.Config{ServerName: e.cfg.Host, MinVersion: tls.VersionTLS12, RootCAs: e.roots}
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if e.cfg.Security == SecurityTLS {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return smtpStep("connect to "+addr, err)
	}
	deadline := time.Now().Add(time.Minute)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, e.cfg.Host)
	if err != nil {
		conn.Close()
		var ne net.Error
		if e.cfg.Security != SecurityTLS && (errors.Is(err, io.EOF) || errors.As(err, &ne) && ne.Timeout()) {
			// Expecting a TLS handshake, the server never greets a plain connection.
			return fmt.Errorf("no greeting from %s (%w): if it uses TLS from the start (usually port 465), set \"security\": \"tls\"", addr, err)
		}
		return smtpStep("greeting from "+addr, err)
	}
	defer c.Close()
	if host, err := os.Hostname(); err == nil {
		if err := c.Hello(host); err != nil {
			return smtpStep("EHLO", err)
		}
	}
	if e.cfg.Security == SecuritySTARTTLS {
		// Never fall back to clear text: that is what an attacker on the
		// path would ask for by hiding STARTTLS.
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return Permanent(errors.New("email: the server doesn't offer STARTTLS; set security to tls (port 465) if it uses TLS from the start"))
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return smtpStep("STARTTLS", err)
		}
	}
	if e.cfg.Username != "" {
		// PlainAuth refuses to send the password unencrypted to anything
		// but localhost.
		if err := c.Auth(smtp.PlainAuth("", e.cfg.Username, e.cfg.Password, e.cfg.Host)); err != nil {
			return smtpStep("login as "+e.cfg.Username, err)
		}
	}
	if err := c.Mail(e.from.Address); err != nil {
		return smtpStep("MAIL FROM "+e.from.Address, err)
	}
	for _, t := range e.to {
		if err := c.Rcpt(t.Address); err != nil {
			return smtpStep("RCPT TO "+t.Address, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return smtpStep("DATA", err)
	}
	if _, err := w.Write(msg); err != nil {
		return smtpStep("DATA", err)
	}
	if err := w.Close(); err != nil {
		return smtpStep("DATA", err)
	}
	return smtpStep("QUIT", c.Quit())
}

// render builds the message: text and HTML alternatives, threaded so a
// resolution is a reply to its alert.
func (e *email) render(m Message) []byte {
	now := e.now()
	headline, body := Text(m)
	domain := e.from.Address[strings.LastIndexByte(e.from.Address, '@')+1:]
	id := func(suffix string) string { return "<" + incidentKey(m, now) + suffix + "@" + domain + ">" }

	var b bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	h("From", e.from.String())
	tos := make([]string, len(e.to))
	for i, t := range e.to {
		tos[i] = t.String()
	}
	h("To", strings.Join(tos, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", "[Çopan] "+cut(headline, 200)))
	h("Date", now.Format(time.RFC1123Z))
	switch m.Event {
	case EventResolved:
		h("Message-ID", id("-resolved"))
		h("In-Reply-To", id(""))
		h("References", id(""))
	case EventEscalated: // same thread as the first message
		h("Message-ID", id(fmt.Sprintf("-stage%d", m.Stage)))
		h("In-Reply-To", id(""))
		h("References", id(""))
	default:
		h("Message-ID", id(""))
	}
	// Keep vacation responders and Outlook's auto-replies quiet.
	h("Auto-Submitted", "auto-generated")
	h("X-Auto-Response-Suppress", "All")
	h("MIME-Version", "1.0")

	mp := multipart.NewWriter(&b)
	h("Content-Type", `multipart/alternative; boundary="`+mp.Boundary()+`"`)
	b.WriteString("\r\n")

	text := headline + "\r\n"
	if body != "" {
		text += "\r\n" + body + "\r\n"
	}
	if m.Event == EventOpened && !m.OpenedAt.IsZero() {
		text += "\r\nSince " + m.OpenedAt.UTC().Format("2006-01-02 15:04") + " UTC\r\n"
	}
	if m.URL != "" {
		text += "\r\n" + m.URL + "\r\n"
	}
	part := func(contentType, content string) {
		w, _ := mp.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {contentType + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		qp := quotedprintable.NewWriter(w)
		qp.Write([]byte(content))
		qp.Close()
	}
	part("text/plain", text)
	part("text/html", emailHTML(m, headline, body))
	mp.Close()
	return b.Bytes()
}

func emailHTML(m Message, headline, body string) string {
	color := map[string]string{SeverityCritical: "#c0392b", SeverityWarning: "#d68910"}[m.Severity]
	switch {
	case m.Event == EventResolved:
		color = "#1e8449"
	case color == "" || m.Event == EventTest:
		color = "#0F1F1A"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<div style="font-family:system-ui,sans-serif;font-size:14px;color:#0F1F1A">`)
	fmt.Fprintf(&b, `<p style="font-size:16px;font-weight:600;color:%s;margin:0 0 12px">%s</p>`, color, html.EscapeString(headline))
	if body != "" {
		fmt.Fprintf(&b, `<pre style="white-space:pre-wrap;font-family:inherit;margin:0 0 12px">%s</pre>`, html.EscapeString(body))
	}
	if m.Event == EventOpened && !m.OpenedAt.IsZero() {
		fmt.Fprintf(&b, `<p style="color:#667;margin:0 0 12px">Since %s UTC</p>`, m.OpenedAt.UTC().Format("2006-01-02 15:04"))
	}
	if m.URL != "" {
		fmt.Fprintf(&b, `<p><a href="%s">Open in Çopan</a></p>`, html.EscapeString(m.URL))
	}
	b.WriteString(`</div>`)
	return b.String()
}
