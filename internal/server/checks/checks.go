// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package checks runs external checks from the server against every live
// site domain: uptime (HTTP), SSL certificate validity and expiry, domain
// registration expiry (RDAP, WHOIS fallback) and DNS records (dns.go).
//
// Checks only observe and record; deciding what is an alert is package alerts.
package checks

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"github.com/copanhq/copan/internal/server/db"
)

// Check types, as stored in checks.type.
const (
	TypeUptime  = "uptime"
	TypeSSL     = "ssl"
	TypeDomain  = "domain"
	TypeDNS     = "dns"      // a hostname's CNAME or A/AAAA records
	TypeDNSZone = "dns_zone" // a registrable domain's delegation, MX, SPF, DMARC, CAA
)

// Result statuses, as stored in checks.status.
const (
	StatusOK      = "ok"
	StatusWarn    = "warn"
	StatusFail    = "fail"
	StatusUnknown = "unknown" // couldn't tell: no TLS on 443, no RDAP/WHOIS data
	StatusPending = "pending" // never run
)

type Result struct {
	Status     string
	Message    string         // one line for humans: "HTTP 502 in 120ms", "expires 2027-01-05 (56 days)"
	Detail     map[string]any // stored as checks.detail
	Latency    time.Duration  // uptime only
	HTTPStatus int            // uptime only
}

// Checker runs checks. The zero value is not usable; use New.
type Checker struct {
	// Dial opens TCP connections; tests point it at local servers.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Roots verifies certificates; nil means the system pool.
	Roots *x509.CertPool
	// HTTP is used for RDAP lookups.
	HTTP *http.Client
	Now  func() time.Time

	UptimeTimeout time.Duration
	SSLWarn       time.Duration // cert expiring within this is "warn"
	DomainWarn    time.Duration // registration expiring within this is "warn"

	RDAPBootstrapURL string
	WHOISRootServer  string // host:port of the IANA WHOIS server, for TLD referral

	// DNS checks (dns.go). New wires them to the network; tests replace them.
	DNSExchange func(ctx context.Context, m *dns.Msg, server string) (*dns.Msg, error) // one query to "ip:port"
	DNSAddrs    func(ctx context.Context, host string) ([]string, error)               // a nameserver's "ip:port" addresses
	DNSTLD      func(ctx context.Context, tld string) ([]string, error)                // a TLD's nameservers as "ip:port"
	NameExists  func(ctx context.Context, host string) (bool, error)                   // does a name resolve at all (recursive)
	ZoneNS      func(ctx context.Context, zone string) (bool, error)                   // does the zone have NS records (recursive)

	mu          sync.Mutex
	bootstrap   *rdapBootstrap
	bootAt      time.Time
	whoisRefs   map[string]string // tld → whois server
	delegations map[string]delegationCache
}

// DefaultSSLWarn: a certificate expiring within this is "warn", the first
// of the default reminders (internal/server/alerts.DefaultSSLReminders). The
// check worker passes the first reminder set in the dashboard instead.
const DefaultSSLWarn = 20 * 24 * time.Hour

func New() *Checker {
	d := &net.Dialer{Timeout: 10 * time.Second}
	c := &Checker{
		Dial:             d.DialContext,
		HTTP:             &http.Client{Timeout: 20 * time.Second},
		Now:              time.Now,
		UptimeTimeout:    15 * time.Second,
		SSLWarn:          DefaultSSLWarn,
		DomainWarn:       30 * 24 * time.Hour,
		RDAPBootstrapURL: "https://data.iana.org/rdap/dns.json",
		WHOISRootServer:  "whois.iana.org:43",
		whoisRefs:        map[string]string{},
		delegations:      map[string]delegationCache{},
	}
	c.dnsDefaults()
	return c
}

// Run dispatches on the check type.
func (c *Checker) Run(ctx context.Context, typ, target string) Result {
	switch typ {
	case TypeUptime:
		return c.Uptime(ctx, target)
	case TypeSSL:
		return c.SSL(ctx, target)
	case TypeDomain:
		return c.Domain(ctx, target)
	case TypeDNS:
		return c.DNSHost(ctx, target)
	case TypeDNSZone:
		return c.DNSZone(ctx, target)
	}
	return Result{Status: StatusUnknown, Message: "unknown check type " + typ}
}

// Interval is how often a check runs; problems are re-checked sooner.
func Interval(typ, status string) time.Duration {
	healthy := status == StatusOK
	switch typ {
	case TypeUptime:
		return time.Minute
	case TypeSSL:
		if healthy {
			return 6 * time.Hour
		}
		return time.Hour
	case TypeDomain:
		if healthy {
			return 24 * time.Hour
		}
		return 6 * time.Hour
	case TypeDNS, TypeDNSZone:
		if healthy || status == StatusWarn {
			return 15 * time.Minute
		}
		return 5 * time.Minute // "broken" needs two failures in a row: confirm soon
	}
	return time.Hour
}

// Due reports whether a check should run now.
func Due(c db.Check, now time.Time) bool {
	if c.CheckedAt == nil {
		return true
	}
	// A little slack so a 1-minute schedule doesn't skip a beat on jitter.
	return !now.Before(c.CheckedAt.Add(Interval(c.Type, c.Status) - 5*time.Second))
}

// Targets turns site domains into check targets: uptime, ssl and dns for
// every public hostname, domain expiry and dns_zone once per registrable domain. Names outside
// the public DNS (legacy.internal, *.local, localhost) are skipped: the
// server can't reach them and no registry knows them.
func Targets(domains []string) (targets, types []string) {
	seen := map[[2]string]bool{}
	add := func(t, typ string) {
		if k := [2]string{t, typ}; !seen[k] {
			seen[k] = true
			targets, types = append(targets, t), append(types, typ)
		}
	}
	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" || net.ParseIP(d) != nil || strings.ContainsAny(d, "*~ /") {
			continue
		}
		if _, icann := publicsuffix.PublicSuffix(d); !icann {
			continue
		}
		reg, err := publicsuffix.EffectiveTLDPlusOne(d)
		if err != nil {
			continue // d is itself a public suffix
		}
		add(d, TypeUptime)
		add(d, TypeSSL)
		add(reg, TypeDomain)
		add(d, TypeDNS)
		add(reg, TypeDNSZone)
	}
	return targets, types
}

// Sync makes the checks table match the live sites: new domains get checks,
// checks for domains no site uses are deactivated (kept for history).
func Sync(ctx context.Context, q *db.Queries) (active int, err error) {
	domains, err := q.ListLiveDomains(ctx)
	if err != nil {
		return 0, err
	}
	targets, types := Targets(domains)
	if len(targets) > 0 {
		if err := q.UpsertCheckTargets(ctx, db.UpsertCheckTargetsParams{Targets: targets, Types: types}); err != nil {
			return 0, err
		}
	}
	if _, err := q.DeactivateChecks(ctx, db.DeactivateChecksParams{Targets: nonNil(targets), Types: nonNil(types)}); err != nil {
		return 0, err
	}
	return len(targets), nil
}

// Store records a result: the check's current state and a history row.
func Store(ctx context.Context, q *db.Queries, check db.Check, r Result, at time.Time) error {
	detail, err := json.Marshal(r.Detail)
	if err != nil || r.Detail == nil {
		detail = []byte("{}")
	}
	// A DNS run that couldn't ask keeps the last records it saw, for the site
	// page; an SSL run that couldn't connect keeps the last certificate, which
	// the expiry alert keeps judging (a timeout mustn't resolve and reopen it).
	if (check.Type == TypeDNS || check.Type == TypeDNSZone || check.Type == TypeSSL) && r.Status == StatusUnknown && len(check.Detail) > 0 {
		detail = check.Detail
	}
	if err := q.UpdateCheckResult(ctx, db.UpdateCheckResultParams{
		ID: check.ID, Status: r.Status, Message: r.Message, Detail: detail, CheckedAt: &at,
	}); err != nil {
		return err
	}
	run := db.InsertCheckRunParams{Time: at, CheckID: check.ID, Status: r.Status}
	if r.Latency > 0 {
		run.LatencyMs.Int32, run.LatencyMs.Valid = int32(r.Latency/time.Millisecond), true
	}
	if r.HTTPStatus > 0 {
		run.HttpStatus.Int32, run.HttpStatus.Valid = int32(r.HTTPStatus), true
	}
	if err := q.InsertCheckRun(ctx, run); err != nil {
		return err
	}
	// The first complete DNS snapshot becomes the approved baseline.
	if (check.Type == TypeDNS || check.Type == TypeDNSZone) && r.Status != StatusUnknown {
		if recs, ok := r.Detail["records"].(DNSRecords); ok {
			b, err := json.Marshal(recs)
			if err != nil {
				return err
			}
			return q.EnsureDNSBaseline(ctx, db.EnsureDNSBaselineParams{CheckID: check.ID, Records: b, At: at})
		}
	}
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func daysLeft(until, now time.Time) int { return int(until.Sub(now).Hours() / 24) }

func plural(n int, unit string) string {
	if n == 1 || n == -1 {
		return strconv.Itoa(n) + " " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}
