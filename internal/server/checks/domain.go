// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package checks

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Domain finds when the registration of domain (a registrable name like
// example.com) expires: RDAP when the TLD's registry offers it (most gTLDs and
// many ccTLDs), WHOIS otherwise.
//
//	fail: expired
//	warn: expires within DomainWarn (30 days)
//	unknown: the registry doesn't publish an expiry date we can read
func (c *Checker) Domain(ctx context.Context, domain string) Result {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	exp, registrar, source, err := c.rdap(ctx, domain)
	if errors.Is(err, errNoRDAP) {
		exp, source, err = c.whois(ctx, domain)
	}
	if err != nil {
		var nf errNotFound
		if errors.As(err, &nf) {
			return Result{Status: StatusFail, Message: "domain not found at the registry", Detail: map[string]any{"source": source, "error": err.Error()}}
		}
		return Result{Status: StatusUnknown, Message: err.Error(), Detail: map[string]any{"source": source}}
	}

	now := c.Now()
	days := daysLeft(exp, now)
	detail := map[string]any{"expires": exp.UTC().Format(time.RFC3339), "days_left": days, "source": source}
	if registrar != "" {
		detail["registrar"] = registrar
	}
	when := fmt.Sprintf("%s (%s)", exp.UTC().Format("2006-01-02"), plural(days, "day"))
	switch {
	case !now.Before(exp):
		return Result{Status: StatusFail, Message: "registration expired " + exp.UTC().Format("2006-01-02"), Detail: detail}
	case exp.Sub(now) < c.DomainWarn:
		return Result{Status: StatusWarn, Message: "registration expires " + when, Detail: detail}
	}
	return Result{Status: StatusOK, Message: "registered until " + when, Detail: detail}
}

var errNoRDAP = errors.New("no RDAP service for this TLD")

type errNotFound struct{ source string }

func (e errNotFound) Error() string { return "not found (" + e.source + ")" }

// ---- RDAP ----

type rdapBootstrap struct {
	Services [][][]string `json:"services"` // [[tlds], [base urls]]
}

func (c *Checker) rdapBase(ctx context.Context, tld string) (string, error) {
	c.mu.Lock()
	b, at := c.bootstrap, c.bootAt
	c.mu.Unlock()
	if b == nil || c.Now().Sub(at) > 24*time.Hour {
		var fresh rdapBootstrap
		if err := c.getJSON(ctx, c.RDAPBootstrapURL, &fresh); err != nil {
			if b == nil {
				return "", fmt.Errorf("RDAP bootstrap: %w", err)
			}
		} else {
			b = &fresh
			c.mu.Lock()
			c.bootstrap, c.bootAt = b, c.Now()
			c.mu.Unlock()
		}
	}
	for _, svc := range b.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		for _, t := range svc[0] {
			if strings.EqualFold(t, tld) {
				base := svc[1][0]
				for _, u := range svc[1] { // prefer https
					if strings.HasPrefix(u, "https://") {
						base = u
						break
					}
				}
				return strings.TrimSuffix(base, "/") + "/", nil
			}
		}
	}
	return "", errNoRDAP
}

type rdapDomain struct {
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []struct {
		Roles      []string        `json:"roles"`
		VCardArray json.RawMessage `json:"vcardArray"`
	} `json:"entities"`
}

func (c *Checker) rdap(ctx context.Context, domain string) (exp time.Time, registrar, source string, err error) {
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	base, err := c.rdapBase(ctx, tld)
	if err != nil {
		return time.Time{}, "", "rdap", err
	}
	source = base + "domain/" + domain
	var d rdapDomain
	if err := c.getJSON(ctx, source, &d); err != nil {
		return time.Time{}, "", source, err
	}
	for _, e := range d.Events {
		if e.Action == "expiration" {
			if t, err := time.Parse(time.RFC3339, e.Date); err == nil {
				exp = t
			}
		}
	}
	for _, ent := range d.Entities {
		for _, r := range ent.Roles {
			if r == "registrar" {
				registrar = vcardFN(ent.VCardArray)
			}
		}
	}
	if exp.IsZero() {
		return exp, registrar, source, errors.New("registry has no expiration date for this domain (RDAP)")
	}
	return exp, registrar, source, nil
}

// vcardFN pulls the "fn" property out of a jCard: ["vcard", [["fn", {}, "text", "Name"], ...]].
func vcardFN(raw json.RawMessage) string {
	var v []json.RawMessage
	if json.Unmarshal(raw, &v) != nil || len(v) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(v[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		var name, val string
		if len(p) >= 4 && json.Unmarshal(p[0], &name) == nil && name == "fn" && json.Unmarshal(p[3], &val) == nil {
			return val
		}
	}
	return ""
}

func (c *Checker) getJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound{source: url}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v)
}

// ---- WHOIS ----

// Expiry lines as registries actually write them.
var whoisExpiry = regexp.MustCompile(`(?im)^\s*(?:registry expiry date|registrar registration expiration date|expiration date|expiry date|expiration time|expire date|expires on|expires|expiry|paid-till|renewal date|valid until)\s*[:.]+\s*(.+?)\s*$`)

var whoisLayouts = []string{
	time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02T15:04:05", "2006-01-02 15:04:05",
	"2006-01-02 15:04:05 MST", "2006-01-02", "2006.01.02", "2006/01/02", "02-Jan-2006", "02.01.2006",
	"02/01/2006", "January 2 2006", "Mon Jan 2 15:04:05 MST 2006",
}

func (c *Checker) whois(ctx context.Context, domain string) (time.Time, string, error) {
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	server, err := c.whoisServer(ctx, tld)
	if err != nil {
		return time.Time{}, "whois", err
	}
	source := "whois://" + server
	out, err := c.whoisQuery(ctx, server, domain)
	if err != nil {
		return time.Time{}, source, err
	}
	low := strings.ToLower(out)
	for _, nf := range []string{"no match", "not found", "no entries found", "no data found", "status: free", "is available"} {
		if strings.Contains(low, nf) {
			return time.Time{}, source, errNotFound{source: source}
		}
	}
	for _, m := range whoisExpiry.FindAllStringSubmatch(out, -1) {
		if t, ok := parseWhoisDate(m[1]); ok {
			return t, source, nil
		}
	}
	return time.Time{}, source, fmt.Errorf("WHOIS for .%s has no expiry date we can read", tld)
}

func parseWhoisDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "."))
	candidates := []string{s}
	if f := strings.Fields(s); len(f) > 0 {
		candidates = append(candidates, f[0])
	}
	for _, cand := range candidates {
		for _, l := range whoisLayouts {
			if t, err := time.Parse(l, cand); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// whoisServer asks IANA which WHOIS server serves a TLD (cached).
func (c *Checker) whoisServer(ctx context.Context, tld string) (string, error) {
	c.mu.Lock()
	s, ok := c.whoisRefs[tld]
	c.mu.Unlock()
	if ok {
		return s, nil
	}
	out, err := c.whoisQuery(ctx, c.WHOISRootServer, tld)
	if err != nil {
		return "", fmt.Errorf("WHOIS referral for .%s: %w", tld, err)
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "whois:"); ok && strings.TrimSpace(v) != "" {
			s = strings.TrimSpace(v)
			if !strings.Contains(s, ":") {
				s += ":43"
			}
			c.mu.Lock()
			c.whoisRefs[tld] = s
			c.mu.Unlock()
			return s, nil
		}
	}
	return "", fmt.Errorf("no RDAP and no WHOIS server for .%s", tld)
}

func (c *Checker) whoisQuery(ctx context.Context, server, q string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := c.Dial(ctx, "tcp", server)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if _, err := io.WriteString(conn, q+"\r\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil && !errors.Is(err, net.ErrClosed) && len(b) == 0 {
		return "", err
	}
	return string(b), nil
}
