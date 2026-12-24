// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/server/db"
)

var now = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func TestTargets(t *testing.T) {
	targets, types := Targets([]string{
		"shop.example.com", "www.shop.example.com", "SHOP.example.com.", "example.co.uk",
		"legacy.internal", "localhost", "intranet.local", "10.0.0.5", "*.tenants.example.com", "co.uk", "",
	})
	var got []string
	for i := range targets {
		got = append(got, types[i]+" "+targets[i])
	}
	want := []string{
		"uptime shop.example.com", "ssl shop.example.com", "domain example.com", "dns shop.example.com", "dns_zone example.com",
		"uptime www.shop.example.com", "ssl www.shop.example.com", "dns www.shop.example.com",
		"uptime example.co.uk", "ssl example.co.uk", "domain example.co.uk", "dns example.co.uk", "dns_zone example.co.uk",
	}
	if !slices.Equal(got, want) {
		t.Errorf("targets:\n got %q\nwant %q", got, want)
	}
}

func TestDue(t *testing.T) {
	at := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	for _, c := range []struct {
		check db.Check
		due   bool
	}{
		{db.Check{Type: TypeUptime}, true}, // never run
		{db.Check{Type: TypeUptime, Status: StatusOK, CheckedAt: at(58 * time.Second)}, true},
		{db.Check{Type: TypeUptime, Status: StatusOK, CheckedAt: at(30 * time.Second)}, false},
		{db.Check{Type: TypeSSL, Status: StatusOK, CheckedAt: at(2 * time.Hour)}, false},
		{db.Check{Type: TypeSSL, Status: StatusWarn, CheckedAt: at(2 * time.Hour)}, true}, // problems re-checked hourly
		{db.Check{Type: TypeDomain, Status: StatusOK, CheckedAt: at(25 * time.Hour)}, true},
		{db.Check{Type: TypeDNS, Status: StatusOK, CheckedAt: at(10 * time.Minute)}, false},
		{db.Check{Type: TypeDNS, Status: StatusFail, CheckedAt: at(5 * time.Minute)}, true}, // confirm a failure soon
		{db.Check{Type: TypeDNSZone, Status: StatusWarn, CheckedAt: at(15 * time.Minute)}, true},
	} {
		if got := Due(c.check, now); got != c.due {
			t.Errorf("Due(%s %s checked %v) = %v", c.check.Type, c.check.Status, c.check.CheckedAt, got)
		}
	}
}

// dialTo sends every connection for port 443/80 to the given test listeners.
func dialTo(tlsAddr, plainAddr string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		switch {
		case port == "443" && tlsAddr != "":
			return d.DialContext(ctx, network, tlsAddr)
		case port == "80" && plainAddr != "":
			return d.DialContext(ctx, network, plainAddr)
		}
		return d.DialContext(ctx, network, closedAddr(ctx))
	}
}

// closedAddr returns an address where nothing listens (connection refused).
func closedAddr(context.Context) string {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	return addr
}

func checker() *Checker {
	c := New()
	c.Now = func() time.Time { return now }
	return c
}

func TestUptime(t *testing.T) {
	status := http.StatusOK
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.Header.Get("User-Agent") == "" {
			t.Error("no User-Agent")
		}
		w.WriteHeader(status)
	})
	tlsSrv := httptest.NewTLSServer(h)
	defer tlsSrv.Close()
	plain := httptest.NewServer(h)
	defer plain.Close()

	c := checker()
	c.Dial = dialTo(tlsSrv.Listener.Addr().String(), plain.Listener.Addr().String())
	r := c.Uptime(context.Background(), "shop.example.com")
	if r.Status != StatusOK || r.HTTPStatus != 200 || !strings.HasPrefix(r.Message, "HTTP 200 in ") || r.Detail["url"] != "https://shop.example.com/" {
		t.Errorf("https 200: %+v", r)
	}

	status = http.StatusNotFound // answers: up
	if r := c.Uptime(context.Background(), "shop.example.com"); r.Status != StatusOK {
		t.Errorf("404 must count as up: %+v", r)
	}
	status = http.StatusBadGateway
	if r := c.Uptime(context.Background(), "shop.example.com"); r.Status != StatusFail || r.Message[:8] != "HTTP 502" {
		t.Errorf("502: %+v", r)
	}

	// Nothing on 443: falls back to http.
	status = http.StatusOK
	c.Dial = dialTo("", plain.Listener.Addr().String())
	if r := c.Uptime(context.Background(), "old.example.com"); r.Status != StatusOK || r.Detail["url"] != "http://old.example.com/" {
		t.Errorf("http fallback: %+v", r)
	}

	// Nothing anywhere.
	c.Dial = dialTo("", "")
	if r := c.Uptime(context.Background(), "dead.example.com"); r.Status != StatusFail || r.Message != "connection refused" {
		t.Errorf("refused: %+v", r)
	}
}

func TestUptimeBody(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		status  string
		message string // prefix
	}{
		{"cut off", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "1000")
			w.Write([]byte("<html>"))
		}, StatusFail, "HTTP 200, but the page didn't load: unexpected EOF"},
		{"stalled", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("<html>"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}, StatusFail, "HTTP 200, but the page didn't load: timeout"},
		{"5xx cut off keeps the status message", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusBadGateway)
		}, StatusFail, "HTTP 502 in "},
		{"larger than the read limit", func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, 1<<20))
		}, StatusOK, "HTTP 200 in "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(tc.handler)
			defer srv.Close()
			c := checker()
			c.UptimeTimeout = 500 * time.Millisecond
			c.Dial = dialTo(srv.Listener.Addr().String(), "")
			r := c.Uptime(context.Background(), "shop.example.com")
			if r.Status != tc.status || !strings.HasPrefix(r.Message, tc.message) || r.HTTPStatus == 0 {
				t.Errorf("got %+v", r)
			}
		})
	}
}

// ---- SSL ----

type pki struct {
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	pool    *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Copan Test Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &pki{root: root, rootKey: key, pool: pool}
}

func (p *pki) leaf(t *testing.T, name string, notAfter time.Time, selfSigned bool) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: now.Add(-24 * time.Hour), NotAfter: notAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	parent, signer := p.root, p.rootKey
	if selfSigned {
		parent, signer = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func tlsListener(t *testing.T, cert tls.Certificate) string {
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { conn.(*tls.Conn).Handshake(); conn.Close() }()
		}
	}()
	return l.Addr().String()
}

func TestSSL(t *testing.T) {
	p := newPKI(t)
	cases := []struct {
		name     string
		cert     tls.Certificate
		host     string
		status   string
		msgStart string
	}{
		{"valid", p.leaf(t, "shop.example.com", now.Add(60*24*time.Hour), false), "shop.example.com", StatusOK, "valid until 2027-01-09 (60 days), issuer Copan Test Root"},
		{"expiring", p.leaf(t, "shop.example.com", now.Add(5*24*time.Hour+time.Hour), false), "shop.example.com", StatusWarn, "certificate expires 2026-11-15 (5 days)"},
		{"expired", p.leaf(t, "shop.example.com", now.Add(-time.Hour), false), "shop.example.com", StatusFail, "certificate expired 2026-11-10"},
		{"wrong name", p.leaf(t, "other.example.com", now.Add(60*24*time.Hour), false), "shop.example.com", StatusFail, "certificate invalid: name doesn't match (other.example.com)"},
		{"self-signed", p.leaf(t, "shop.example.com", now.Add(60*24*time.Hour), true), "shop.example.com", StatusFail, "certificate invalid: not trusted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := checker()
			c.Roots = p.pool
			c.Dial = dialTo(tlsListener(t, tc.cert), "")
			r := c.SSL(context.Background(), tc.host)
			if r.Status != tc.status || !strings.HasPrefix(r.Message, tc.msgStart) {
				t.Errorf("got %s %q, want %s %q…", r.Status, r.Message, tc.status, tc.msgStart)
			}
		})
	}

	c := checker()
	c.Dial = dialTo("", "")
	if r := c.SSL(context.Background(), "plain.example.com"); r.Status != StatusUnknown || r.Message != "nothing listens on port 443" {
		t.Errorf("no TLS on 443 must be unknown, not a failure: %+v", r)
	}
	// Unreachable host: uptime alerts for it; SSL must not raise a second alert.
	c.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "gone.example.com", IsNotFound: true}
	}
	if r := c.SSL(context.Background(), "gone.example.com"); r.Status != StatusUnknown || r.Message != "can't connect: DNS: no such host" {
		t.Errorf("unreachable host: %+v", r)
	}
}

// ---- domain ----

func TestDomainRDAP(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bootstrap":
			fmt.Fprintf(w, `{"services": [[["com", "net"], ["%s/rdap/"]]]}`, srv.URL)
		case "/rdap/domain/example.com":
			fmt.Fprint(w, `{"events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
				{"eventAction": "expiration", "eventDate": "2026-12-01T04:00:00Z"}],
				"entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-IANA"]]]}]}`)
		case "/rdap/domain/healthy.com":
			fmt.Fprint(w, `{"events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := checker()
	c.RDAPBootstrapURL = srv.URL + "/bootstrap"
	r := c.Domain(context.Background(), "example.com")
	if r.Status != StatusWarn || r.Message != "registration expires 2026-12-01 (20 days)" || r.Detail["registrar"] != "RESERVED-IANA" {
		t.Errorf("expiring: %+v", r)
	}
	if r := c.Domain(context.Background(), "healthy.com"); r.Status != StatusOK || !strings.HasPrefix(r.Message, "registered until 2030-01-01") {
		t.Errorf("healthy: %+v", r)
	}
	if r := c.Domain(context.Background(), "gone.com"); r.Status != StatusFail || r.Message != "domain not found at the registry" {
		t.Errorf("not found: %+v", r)
	}
}

// whoisServer answers queries from a map; "iana" answers TLD referrals.
func whoisServer(t *testing.T, answers map[string]string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				fmt.Fprint(conn, answers[strings.TrimSpace(string(buf[:n]))])
			}()
		}
	}()
	return l.Addr().String()
}

func TestDomainWHOISFallback(t *testing.T) {
	boot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"services": [[["com"], ["https://rdap.example/"]]]}`) // no .tm
	}))
	defer boot.Close()

	var tm string
	tm = whoisServer(t, map[string]string{
		"company.tm": "Domain Name: company.tm\nRegistrar: TMNIC\nExpiry : 2027-03-01\n",
		"weird.tm":   "Domain Name: weird.tm\nStatus: active\n",
		"free.tm":    "No match for free.tm\n",
	})
	iana := whoisServer(t, map[string]string{"tm": "domain: TM\nwhois:        " + tm + "\n"})

	c := checker()
	c.RDAPBootstrapURL = boot.URL
	c.WHOISRootServer = iana
	r := c.Domain(context.Background(), "company.tm")
	if r.Status != StatusOK || r.Message != "registered until 2027-03-01 (110 days)" || !strings.HasPrefix(r.Detail["source"].(string), "whois://") {
		t.Errorf("whois: %+v", r)
	}
	if r := c.Domain(context.Background(), "weird.tm"); r.Status != StatusUnknown || !strings.Contains(r.Message, "no expiry date") {
		t.Errorf("unparseable whois must be unknown: %+v", r)
	}
	if r := c.Domain(context.Background(), "free.tm"); r.Status != StatusFail {
		t.Errorf("unregistered: %+v", r)
	}
}

func TestParseWhoisDate(t *testing.T) {
	for in, want := range map[string]string{
		"2027-03-01T04:00:00Z":    "2027-03-01",
		"2027-03-01 12:00:00 UTC": "2027-03-01",
		"01-Mar-2027":             "2027-03-01",
		"2027.03.01":              "2027-03-01",
		"2027-03-01 (YYYY-MM-DD)": "2027-03-01",
	} {
		got, ok := parseWhoisDate(in)
		if !ok || got.Format("2006-01-02") != want {
			t.Errorf("%q: got %v %v", in, got, ok)
		}
	}
	if _, ok := parseWhoisDate("soon"); ok {
		t.Error("garbage parsed")
	}
}
