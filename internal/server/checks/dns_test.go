// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package checks

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// zoneData answers queries from fixed records: "name TYPE" → RR strings.
type zoneData map[string][]string

// startDNS runs a UDP DNS server on localhost and returns its address.
func startDNS(t *testing.T, h dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: func() { close(started) }}
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

func rrs(t *testing.T, lines ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		out = append(out, rr)
	}
	return out
}

// tldServer refers every question under a delegated zone to its NS records;
// anything else is NXDOMAIN.
func tldServer(t *testing.T, delegations map[string][]string) string {
	return startDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := name(r.Question[0].Name)
		m.Rcode = dns.RcodeNameError
		for zone, ns := range delegations {
			if q == zone || strings.HasSuffix(q, "."+zone) {
				m.Rcode = dns.RcodeSuccess
				for _, n := range ns {
					m.Ns = append(m.Ns, rrs(t, zone+". 172800 IN NS "+n+".")...)
				}
			}
		}
		w.WriteMsg(m)
	})
}

// authServer answers authoritatively from data; names it doesn't know are
// NXDOMAIN unless a referral (delegated subzone) covers them.
func authServer(t *testing.T, data zoneData, referrals map[string][]string) string {
	return startDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := name(r.Question[0].Name)
		for sub, ns := range referrals {
			if q == sub || strings.HasSuffix(q, "."+sub) {
				for _, n := range ns {
					m.Ns = append(m.Ns, rrs(t, sub+". 3600 IN NS "+n+".")...)
				}
				w.WriteMsg(m)
				return
			}
		}
		m.Authoritative = true
		known := false
		for key, lines := range data {
			n, typ, _ := strings.Cut(key, " ")
			if n != q {
				continue
			}
			known = true
			if typ == dns.TypeToString[r.Question[0].Qtype] || typ == "CNAME" {
				m.Answer = append(m.Answer, rrs(t, lines...)...)
			}
		}
		if !known {
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	})
}

func dnsChecker(tld string, addrs map[string]string, exists map[string]bool) *Checker {
	c := New()
	c.DNSTLD = func(context.Context, string) ([]string, error) { return []string{tld}, nil }
	c.DNSAddrs = func(_ context.Context, host string) ([]string, error) {
		if a, ok := addrs[host]; ok {
			return []string{a}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	c.NameExists = func(_ context.Context, host string) (bool, error) { return exists[host], nil }
	c.ZoneNS = func(_ context.Context, zone string) (bool, error) { return zone == "example.com", nil }
	return c
}

var exampleZone = zoneData{
	"example.com NS":         {"example.com. 3600 IN NS ns1.example.net.", "example.com. 3600 IN NS ns2.example.net."},
	"example.com MX":         {"example.com. 3600 IN MX 10 mail.example.com.", "example.com. 3600 IN MX 20 Backup.Example.com."},
	"example.com TXT":        {`example.com. 3600 IN TXT "v=spf1 include:_spf.example.net " "-all"`, `example.com. 3600 IN TXT "google-site-verification=abc"`},
	"example.com CAA":        {`example.com. 3600 IN CAA 0 issue "letsencrypt.org"`},
	"example.com A":          {"example.com. 300 IN A 203.0.113.10"},
	"_dmarc.example.com TXT": {`_dmarc.example.com. 3600 IN TXT "v=DMARC1; p=reject"`},
	"shop.example.com A":     {"shop.example.com. 300 IN A 203.0.113.10", "shop.example.com. 300 IN A 203.0.113.11"},
	"shop.example.com AAAA":  {"shop.example.com. 300 IN AAAA 2001:db8::10"},
	"cdn.example.com CNAME":  {"cdn.example.com. 300 IN CNAME shop.cdn-provider.net."},
	"old.example.com CNAME":  {"old.example.com. 300 IN CNAME deleted-app.herokuapp.com."},
	"empty.example.com TXT":  {`empty.example.com. 300 IN TXT "no addresses here"`},
}

func setup(t *testing.T, zone zoneData, referrals map[string][]string) *Checker {
	auth := authServer(t, zone, referrals)
	tld := tldServer(t, map[string][]string{"example.com": {"ns1.example.net", "ns2.example.net"}})
	return dnsChecker(tld, map[string]string{"ns1.example.net": auth, "ns2.example.net": auth},
		map[string]bool{"shop.cdn-provider.net": true})
}

func TestDNSZone(t *testing.T) {
	c := setup(t, exampleZone, nil)
	r := c.DNSZone(context.Background(), "example.com")
	if r.Status != StatusOK || r.Message != "NS ns1.example.net, ns2.example.net" {
		t.Fatalf("status %s: %s", r.Status, r.Message)
	}
	want := DNSRecords{
		RecNS:    {"ns1.example.net", "ns2.example.net"},
		RecMX:    {"10 mail.example.com", "20 backup.example.com"},
		RecSPF:   {"v=spf1 include:_spf.example.net -all"}, // TXT strings joined; other TXT ignored
		RecDMARC: {"v=DMARC1; p=reject"},
		RecCAA:   {`0 issue "letsencrypt.org"`},
	}
	got := r.Detail["records"].(DNSRecords)
	if len(DiffDNS(want, got, false)) != 0 || len(got) != len(want) {
		t.Errorf("records = %v", got)
	}

	// The zone lists other nameservers than the registry: misconfigured.
	z := zoneData{}
	for k, v := range exampleZone {
		z[k] = v
	}
	z["example.com NS"] = []string{"example.com. 3600 IN NS ns1.example.net.", "example.com. 3600 IN NS ns3.example.org."}
	r = setup(t, z, nil).DNSZone(context.Background(), "example.com")
	if r.Status != StatusWarn || !strings.Contains(r.Message, "ns3.example.org") {
		t.Errorf("mismatch: %s %s", r.Status, r.Message)
	}
}

func TestDNSZoneBroken(t *testing.T) {
	tld := tldServer(t, map[string][]string{"example.com": {"ns1.example.net"}})

	// Nobody answers for the zone: lame delegation.
	refused := startDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		w.WriteMsg(m)
	})
	c := dnsChecker(tld, map[string]string{"ns1.example.net": refused}, nil)
	if r := c.DNSZone(context.Background(), "example.com"); r.Status != StatusFail || !strings.Contains(r.Message, "lame delegation") {
		t.Errorf("lame: %s %s", r.Status, r.Message)
	}
	// The nameservers' names don't resolve.
	c = dnsChecker(tld, nil, nil)
	if r := c.DNSZone(context.Background(), "example.com"); r.Status != StatusFail || !strings.Contains(r.Message, "none of the nameservers resolve") {
		t.Errorf("unresolvable ns: %s %s", r.Status, r.Message)
	}
	// Not delegated at all.
	if r := c.DNSZone(context.Background(), "missing.com"); r.Status != StatusFail || !strings.Contains(r.Message, "registry has no nameservers") {
		t.Errorf("not delegated: %s %s", r.Status, r.Message)
	}
	// The "registry" denies a zone the local resolver knows: DNS is being
	// intercepted (seen: a network answering every TCP 53 query itself).
	// That's not a broken domain.
	liar := startDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative, m.RecursionAvailable = true, true
		w.WriteMsg(m)
	})
	c = dnsChecker(liar, nil, nil)
	if r := c.DNSZone(context.Background(), "example.com"); r.Status != StatusUnknown || !strings.Contains(r.Message, "intercepted") {
		t.Errorf("intercepted: %s %s", r.Status, r.Message)
	}
	// The TLD can't be reached from here: we can't tell.
	dead := dnsChecker("127.0.0.1:1", nil, nil)
	if r := dead.DNSZone(context.Background(), "example.com"); r.Status != StatusUnknown || r.Detail["records"] != nil {
		t.Errorf("unreachable: %s %s", r.Status, r.Message)
	}
}

func TestDNSHost(t *testing.T) {
	sub := authServer(t, zoneData{"api.dev.example.com A": {"api.dev.example.com. 60 IN A 198.51.100.7"}}, nil)
	auth := authServer(t, exampleZone, map[string][]string{"dev.example.com": {"ns.dev.example.net"}})
	tld := tldServer(t, map[string][]string{"example.com": {"ns1.example.net", "ns2.example.net"}})
	c := dnsChecker(tld, map[string]string{"ns1.example.net": auth, "ns2.example.net": auth, "ns.dev.example.net": sub},
		map[string]bool{"shop.cdn-provider.net": true})

	for _, tt := range []struct {
		host, status, msg string
		recs              DNSRecords
	}{
		{"shop.example.com", StatusOK, "203.0.113.10, 203.0.113.11, 2001:db8::10", DNSRecords{RecA: {"203.0.113.10", "203.0.113.11"}, RecAAAA: {"2001:db8::10"}}},
		{"cdn.example.com", StatusOK, "CNAME shop.cdn-provider.net", DNSRecords{RecCNAME: {"shop.cdn-provider.net"}}},
		{"old.example.com", StatusFail, "CNAME to deleted-app.herokuapp.com, which doesn't resolve", DNSRecords{RecCNAME: {"deleted-app.herokuapp.com"}}},
		{"gone.example.com", StatusFail, "gone.example.com doesn't exist in DNS", DNSRecords{}},
		{"empty.example.com", StatusFail, "has no A, AAAA or CNAME record", DNSRecords{}},
		{"api.dev.example.com", StatusOK, "198.51.100.7", DNSRecords{RecA: {"198.51.100.7"}}}, // delegated subzone: referral followed
	} {
		r := c.DNSHost(context.Background(), tt.host)
		got, _ := r.Detail["records"].(DNSRecords)
		if r.Status != tt.status || !strings.Contains(r.Message, tt.msg) || len(DiffDNS(tt.recs, got, false)) != 0 {
			t.Errorf("%s: %s %q %v", tt.host, r.Status, r.Message, got)
		}
	}
}

func TestDiffDNS(t *testing.T) {
	approved := DNSRecords{RecNS: {"ns1.a.net", "ns2.a.net"}, RecA: {"203.0.113.10"}, RecMX: {"10 mail.example.com"}}
	current := DNSRecords{RecNS: {"ns1.evil.net", "ns2.a.net"}, RecA: {"198.51.100.1"}}
	got := DiffDNS(approved, current, false)
	var lines []string
	for _, ch := range got {
		lines = append(lines, ch.String())
	}
	want := []string{"NS: ns1.a.net → ns1.evil.net", "A: 203.0.113.10 → 198.51.100.1", "MX: 10 mail.example.com → (none)"}
	if !slices.Equal(lines, want) {
		t.Errorf("diff:\n got %q\nwant %q", lines, want)
	}
	if got := DiffDNS(approved, current, true); len(got) != 2 || got[1].Set != RecMX {
		t.Errorf("ignoring addresses: %v", got)
	}
	if len(DiffDNS(current, current, false)) != 0 {
		t.Error("equal records differ")
	}
}

func TestDNSDelegationCache(t *testing.T) {
	c := setup(t, exampleZone, nil)
	asks := 0
	tld := c.DNSTLD
	c.DNSTLD = func(ctx context.Context, s string) ([]string, error) { asks++; return tld(ctx, s) }
	now := time.Now()
	c.Now = func() time.Time { return now }
	c.DNSHost(context.Background(), "shop.example.com")
	c.DNSHost(context.Background(), "cdn.example.com")
	if asks != 1 {
		t.Errorf("TLD asked %d times for one zone within the cache window", asks)
	}
	now = now.Add(6 * time.Minute)
	c.DNSHost(context.Background(), "shop.example.com")
	if asks != 2 {
		t.Errorf("cache not refreshed: %d", asks)
	}
}

// TestDNSExchangeTCPFallback: a server that never answers over UDP (UDP 53
// blocked on the way) is asked again over TCP.
func TestDNSExchangeTCPFallback(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	l, err := net.Listen("tcp", silent.LocalAddr().String())
	if err != nil {
		t.Skipf("can't take the same TCP port: %v", err)
	}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = rrs(t, "example.com. 60 IN A 192.0.2.1")
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	<-started
	defer srv.Shutdown()

	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	r, err := New().DNSExchange(context.Background(), m, l.Addr().String())
	if err != nil || len(r.Answer) != 1 {
		t.Fatalf("got %v, %v", r, err)
	}
}
