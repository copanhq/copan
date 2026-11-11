// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

// DNS checks ask the TLD and the domain's own nameservers directly instead
// of a caching resolver: a change shows up on the next run instead of after
// the TTL, and a changed delegation at the registry (the usual sign of a
// hijacked registrar account) is seen as soon as it happens.
//
//	dns_zone (registrable domain): NS as delegated by the TLD, MX, SPF, DMARC, CAA
//	dns (hostname):                CNAME, or else A and AAAA
//
// The records go to detail.records; package alerts compares them with the
// approved baseline (dns_baselines). The status is only about DNS being broken:
//
//	fail:    the TLD doesn't delegate the zone; no nameserver answers for it;
//	         a hostname doesn't exist; a CNAME points at a name that doesn't resolve
//	warn:    the TLD and the zone's own nameservers list different NS sets
//	unknown: nameservers couldn't be asked from here (records not recorded)

// Record set names in detail.records and dns_baselines.records.
const (
	RecA     = "A"
	RecAAAA  = "AAAA"
	RecCNAME = "CNAME"
	RecNS    = "NS"
	RecMX    = "MX"
	RecSPF   = "SPF"   // TXT records starting "v=spf1"
	RecDMARC = "DMARC" // TXT records at _dmarc starting "v=DMARC1"
	RecCAA   = "CAA"
)

// DNSRecords maps a record set name to its sorted values. Empty sets are
// left out, so a missing key and an empty set compare equal.
type DNSRecords map[string][]string

func (r DNSRecords) add(set, value string) {
	if !slices.Contains(r[set], value) {
		r[set] = append(r[set], value)
		slices.Sort(r[set])
	}
}

var errNXDomain = errors.New("no such name")

// dnsDefaults wires DNS checks to the network: UDP, retried over TCP when
// the answer is truncated or UDP gets no answer (networks that only let
// UDP 53 reach their own resolver), and the system resolver for TLD
// nameservers, nameserver addresses and CNAME targets.
func (c *Checker) dnsDefaults() {
	c.DNSExchange = func(ctx context.Context, m *dns.Msg, server string) (*dns.Msg, error) {
		cl := &dns.Client{Timeout: 3 * time.Second, UDPSize: 1232}
		r, _, err := cl.ExchangeContext(ctx, m, server)
		var ne net.Error
		if err == nil && r.Truncated || errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
			cl.Net, cl.Timeout = "tcp", 5*time.Second
			r, _, err = cl.ExchangeContext(ctx, m, server)
		}
		return r, err
	}
	c.DNSAddrs = func(ctx context.Context, host string) ([]string, error) {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		out := make([]string, 0, len(ips))
		for _, ip := range ips {
			out = append(out, net.JoinHostPort(ip.IP.String(), "53"))
		}
		return out, err
	}
	c.DNSTLD = func(ctx context.Context, tld string) ([]string, error) {
		nss, err := net.DefaultResolver.LookupNS(ctx, tld+".")
		if err != nil {
			return nil, err
		}
		var out []string
		for _, ns := range nss {
			addrs, _ := c.DNSAddrs(ctx, ns.Host)
			out = append(out, addrs...)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no address for any .%s nameserver", tld)
		}
		return out, nil
	}
	c.ZoneNS = func(ctx context.Context, zone string) (bool, error) {
		_, err := net.DefaultResolver.LookupNS(ctx, zone+".")
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return false, nil
		}
		return err == nil, err
	}
	c.NameExists = func(ctx context.Context, host string) (bool, error) {
		_, err := net.DefaultResolver.LookupHost(ctx, host)
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return false, nil
		}
		return err == nil, err
	}
}

// DNSZone checks a registrable domain's delegation and zone-wide records.
func (c *Checker) DNSZone(ctx context.Context, zone string) Result {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	parentNS, servers, err := c.delegation(ctx, zone)
	if errors.Is(err, errNXDomain) {
		// Before calling the domain undelegated, ask the system resolver: a
		// network that intercepts DNS answers direct queries itself, and
		// that must not look like every domain vanished.
		exists, rerr := c.ZoneNS(ctx, zone)
		if rerr != nil || exists {
			return Result{Status: StatusUnknown, Message: "the ." + tldOf(zone) + " registry's servers deny " + zone +
				", but the local resolver finds it: is DNS intercepted on this network?"}
		}
		return Result{Status: StatusFail, Message: "the ." + tldOf(zone) + " registry has no nameservers for " + zone}
	}
	if err != nil {
		return Result{Status: StatusUnknown, Message: err.Error()}
	}
	if len(servers) == 0 {
		return Result{Status: StatusFail, Message: "none of the nameservers resolve: " + strings.Join(parentNS, ", "),
			Detail: map[string]any{"nameservers": parentNS}}
	}

	// The zone's own NS set must come from a server that is authoritative for it.
	r, err := c.ask(ctx, servers, zone, dns.TypeNS)
	if err == nil && !r.Authoritative {
		err = errors.New("not authoritative for " + zone)
	}
	if err != nil {
		return Result{Status: StatusFail, Message: "no nameserver answers for " + zone + " (lame delegation): " + err.Error(),
			Detail: map[string]any{"nameservers": parentNS}}
	}
	var zoneNS []string
	for _, rr := range r.Answer {
		if ns, ok := rr.(*dns.NS); ok {
			zoneNS = appendSorted(zoneNS, name(ns.Ns))
		}
	}

	recs := DNSRecords{RecNS: parentNS}
	type q struct {
		name  string
		qtype uint16
		set   string
	}
	for _, x := range []q{{zone, dns.TypeMX, RecMX}, {zone, dns.TypeTXT, RecSPF}, {"_dmarc." + zone, dns.TypeTXT, RecDMARC}, {zone, dns.TypeCAA, RecCAA}} {
		r, err := c.ask(ctx, servers, x.name, x.qtype)
		if err != nil {
			return Result{Status: StatusUnknown, Message: fmt.Sprintf("%s %s: %v", x.name, dns.TypeToString[x.qtype], err)}
		}
		for _, rr := range r.Answer {
			if !strings.EqualFold(name(rr.Header().Name), x.name) {
				continue
			}
			switch v := rr.(type) {
			case *dns.MX:
				recs.add(RecMX, fmt.Sprintf("%d %s", v.Preference, name(v.Mx)))
			case *dns.TXT:
				txt := strings.Join(v.Txt, "")
				low := strings.ToLower(txt)
				if x.set == RecSPF && strings.HasPrefix(low, "v=spf1") || x.set == RecDMARC && strings.HasPrefix(low, "v=dmarc1") {
					recs.add(x.set, txt)
				}
			case *dns.CAA:
				recs.add(RecCAA, fmt.Sprintf("%d %s %q", v.Flag, v.Tag, v.Value))
			}
		}
	}

	detail := map[string]any{"records": recs, "nameservers": parentNS, "zone_ns": zoneNS}
	msg := "NS " + strings.Join(parentNS, ", ")
	if !slices.Equal(zoneNS, parentNS) {
		return Result{Status: StatusWarn, Detail: detail,
			Message: fmt.Sprintf("the registry lists %s, but the zone itself lists %s", strings.Join(parentNS, ", "), strings.Join(zoneNS, ", "))}
	}
	return Result{Status: StatusOK, Message: msg, Detail: detail}
}

// DNSHost checks what a hostname points at.
func (c *Checker) DNSHost(ctx context.Context, host string) Result {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	zone, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return Result{Status: StatusUnknown, Message: err.Error()}
	}
	_, servers, err := c.delegation(ctx, zone)
	if err != nil || len(servers) == 0 {
		return Result{Status: StatusUnknown, Message: fmt.Sprintf("nameservers of %s: %v", zone, cmpErr(err, "none resolve"))}
	}

	recs := DNSRecords{}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		r, err := c.askFollowing(ctx, servers, host, qtype)
		if errors.Is(err, errNXDomain) {
			return Result{Status: StatusFail, Message: host + " doesn't exist in DNS", Detail: map[string]any{"records": recs}}
		}
		if err != nil {
			return Result{Status: StatusUnknown, Message: fmt.Sprintf("%s %s: %v", host, dns.TypeToString[qtype], err)}
		}
		for _, rr := range r.Answer {
			if !strings.EqualFold(name(rr.Header().Name), host) {
				continue // the CNAME target's own records: the provider's business
			}
			switch v := rr.(type) {
			case *dns.CNAME:
				recs.add(RecCNAME, name(v.Target))
			case *dns.A:
				recs.add(RecA, v.A.String())
			case *dns.AAAA:
				recs.add(RecAAAA, v.AAAA.String())
			}
		}
		if len(recs[RecCNAME]) > 0 {
			break // a CNAME owns the name: no A/AAAA of its own
		}
	}

	detail := map[string]any{"records": recs}
	if t := recs[RecCNAME]; len(t) > 0 {
		ok, err := c.NameExists(ctx, t[0])
		if err != nil {
			return Result{Status: StatusUnknown, Message: "resolving CNAME target " + t[0] + ": " + err.Error(), Detail: detail}
		}
		if !ok {
			return Result{Status: StatusFail, Detail: detail,
				Message: "CNAME to " + t[0] + ", which doesn't resolve: whoever registers it can serve this site"}
		}
		return Result{Status: StatusOK, Message: "CNAME " + t[0], Detail: detail}
	}
	if len(recs[RecA]) == 0 && len(recs[RecAAAA]) == 0 {
		return Result{Status: StatusFail, Message: host + " has no A, AAAA or CNAME record", Detail: detail}
	}
	return Result{Status: StatusOK, Message: strings.Join(slices.Concat(recs[RecA], recs[RecAAAA]), ", "), Detail: detail}
}

// delegation asks the TLD which nameservers serve zone, following
// referrals for multi-label suffixes (co.uk), and resolves their addresses.
// Results are cached for a few minutes: every hostname of a zone needs them.
func (c *Checker) delegation(ctx context.Context, zone string) (nameservers, servers []string, err error) {
	c.mu.Lock()
	if d, ok := c.delegations[zone]; ok && c.Now().Sub(d.at) < 5*time.Minute {
		c.mu.Unlock()
		return d.nameservers, d.servers, nil
	}
	c.mu.Unlock()

	servers, err = c.DNSTLD(ctx, tldOf(zone))
	if err != nil {
		return nil, nil, fmt.Errorf("nameservers of .%s: %w", tldOf(zone), err)
	}
	for range 4 {
		r, err := c.ask(ctx, servers, zone, dns.TypeNS)
		if err != nil {
			return nil, nil, err
		}
		if r.Rcode == dns.RcodeNameError {
			return nil, nil, errNXDomain
		}
		owner, ns := "", []string(nil)
		for _, rr := range slices.Concat(r.Answer, r.Ns) {
			if v, ok := rr.(*dns.NS); ok {
				owner = name(v.Header().Name)
				ns = appendSorted(ns, name(v.Ns))
			}
		}
		if len(ns) == 0 {
			return nil, nil, errNXDomain // no delegation (NODATA from the registry)
		}
		addrs := c.nsAddrs(ctx, ns)
		if owner == zone {
			c.mu.Lock()
			c.delegations[zone] = delegationCache{ns, addrs, c.Now()}
			c.mu.Unlock()
			return ns, addrs, nil
		}
		if len(addrs) == 0 {
			return nil, nil, fmt.Errorf("no address for the %s nameservers", owner)
		}
		servers = addrs // a referral to an intermediate zone (co.uk): ask there
	}
	return nil, nil, errors.New("too many referrals for " + zone)
}

type delegationCache struct {
	nameservers, servers []string
	at                   time.Time
}

func (c *Checker) nsAddrs(ctx context.Context, ns []string) []string {
	var out []string
	for _, h := range ns {
		addrs, _ := c.DNSAddrs(ctx, h)
		out = append(out, addrs...)
	}
	return out
}

// ask sends one non-recursive question to each server in turn until one
// gives a usable answer (NOERROR or NXDOMAIN).
func (c *Checker) ask(ctx context.Context, servers []string, qname string, qtype uint16) (*dns.Msg, error) {
	lastErr := errors.New("no nameservers to ask")
	for _, s := range servers {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(qname), qtype)
		m.RecursionDesired = false
		m.SetEdns0(1232, false)
		r, err := c.DNSExchange(ctx, m, s)
		switch {
		case err != nil:
			lastErr = fmt.Errorf("%s: %w", s, err)
		case r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError:
			lastErr = fmt.Errorf("%s answered %s", s, dns.RcodeToString[r.Rcode])
		default:
			return r, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// askFollowing is ask, following referrals into delegated subzones
// (shop.example.com served by other nameservers than example.com).
func (c *Checker) askFollowing(ctx context.Context, servers []string, qname string, qtype uint16) (*dns.Msg, error) {
	for range 4 {
		r, err := c.ask(ctx, servers, qname, qtype)
		if err != nil {
			return nil, err
		}
		if r.Rcode == dns.RcodeNameError {
			return nil, errNXDomain
		}
		if r.Authoritative || len(r.Answer) > 0 {
			return r, nil
		}
		var ns []string
		for _, rr := range r.Ns {
			if v, ok := rr.(*dns.NS); ok {
				ns = append(ns, name(v.Ns))
			}
		}
		if len(ns) == 0 {
			return r, nil // NODATA without the AA bit: take it as empty
		}
		if servers = c.nsAddrs(ctx, ns); len(servers) == 0 {
			return nil, fmt.Errorf("no address for the nameservers of a subzone: %s", strings.Join(ns, ", "))
		}
	}
	return nil, errors.New("too many referrals for " + qname)
}

// name normalises a DNS name: lowercase, no trailing dot.
func name(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func tldOf(zone string) string { return zone[strings.LastIndexByte(zone, '.')+1:] }

func appendSorted(s []string, v string) []string {
	if !slices.Contains(s, v) {
		s = append(s, v)
		slices.Sort(s)
	}
	return s
}

func cmpErr(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

// DNSChange is one difference between the approved and the current records.
type DNSChange struct {
	Set     string   `json:"set"`
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// DiffDNS lists what changed from approved to current, in a fixed set
// order. With ignoreAddresses, A and AAAA are not compared (rotating
// load-balancer and CDN addresses).
func DiffDNS(approved, current DNSRecords, ignoreAddresses bool) []DNSChange {
	var out []DNSChange
	for _, set := range []string{RecNS, RecCNAME, RecA, RecAAAA, RecMX, RecSPF, RecDMARC, RecCAA} {
		if ignoreAddresses && (set == RecA || set == RecAAAA) {
			continue
		}
		ch := DNSChange{Set: set}
		for _, v := range current[set] {
			if !slices.Contains(approved[set], v) {
				ch.Added = append(ch.Added, v)
			}
		}
		for _, v := range approved[set] {
			if !slices.Contains(current[set], v) {
				ch.Removed = append(ch.Removed, v)
			}
		}
		if len(ch.Added) > 0 || len(ch.Removed) > 0 {
			out = append(out, ch)
		}
	}
	return out
}

// String renders a change for alert messages: "NS: ns1.old.net → ns1.new.net".
func (ch DNSChange) String() string {
	none := func(s []string) string {
		if len(s) == 0 {
			return "(none)"
		}
		return strings.Join(s, ", ")
	}
	return ch.Set + ": " + none(ch.Removed) + " → " + none(ch.Added)
}
