// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
)

// SSL connects to host:443 with SNI and verifies the certificate chain and
// hostname against the system roots, like a browser would.
//
//	fail: invalid chain, wrong name, expired
//	warn: valid, expires within SSLWarn (the first expiry reminder)
//	unknown: no TLS connection possible (http-only site, DNS or network down,
//	         handshake timed out or reset: reachability is the uptime check's alert)
func (c *Checker) SSL(ctx context.Context, host string) Result {
	return c.SSLWithin(ctx, host, c.SSLWarn)
}

// SSLWithin is SSL with a certificate expiring within warn reported as "warn".
func (c *Checker) SSLWithin(ctx context.Context, host string, warn time.Duration) Result {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	raw, err := c.Dial(ctx, "tcp", host+":443")
	if err != nil {
		// Can't connect at all (DNS, refused, timeout): that's the uptime
		// check's alert. Failing here too would page twice for one outage.
		msg := "can't connect: " + describeNetErr(err)
		if errors.Is(err, syscall.ECONNREFUSED) {
			msg = "nothing listens on port 443"
		}
		return Result{Status: StatusUnknown, Message: msg, Detail: map[string]any{"error": err.Error()}}
	}
	defer raw.Close()

	// Handshake without verification to see the chain even when it's broken,
	// then verify ourselves for a precise message.
	conn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // verified below
	if err := conn.HandshakeContext(ctx); err != nil {
		// A slow or dropped connection says nothing about the certificate.
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) || errors.Is(err, syscall.ECONNRESET) {
			return Result{Status: StatusUnknown, Message: "TLS handshake didn't complete: " + describeNetErr(err), Detail: map[string]any{"error": err.Error()}}
		}
		return Result{Status: StatusFail, Message: "TLS handshake failed: " + err.Error(), Detail: map[string]any{"error": err.Error()}}
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return Result{Status: StatusFail, Message: "no certificate presented"}
	}
	leaf := certs[0]
	now := c.Now()
	days := daysLeft(leaf.NotAfter, now)
	detail := map[string]any{
		"subject":    leaf.Subject.CommonName,
		"issuer":     issuerName(leaf),
		"dns_names":  leaf.DNSNames,
		"not_before": leaf.NotBefore.UTC().Format(time.RFC3339),
		"not_after":  leaf.NotAfter.UTC().Format(time.RFC3339),
		"days_left":  days,
	}

	inter := x509.NewCertPool()
	for _, ic := range certs[1:] {
		inter.AddCert(ic)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         c.Roots,
		Intermediates: inter,
		CurrentTime:   now,
	})
	expiry := fmt.Sprintf("%s (%s), issuer %s", leaf.NotAfter.UTC().Format("2006-01-02"), plural(days, "day"), issuerName(leaf))
	switch {
	case !now.Before(leaf.NotAfter):
		detail["error"] = "expired"
		return Result{Status: StatusFail, Message: "certificate expired " + leaf.NotAfter.UTC().Format("2006-01-02"), Detail: detail}
	case verr != nil:
		detail["error"] = verr.Error()
		return Result{Status: StatusFail, Message: "certificate invalid: " + verifyReason(verr), Detail: detail}
	case leaf.NotAfter.Sub(now) <= warn:
		return Result{Status: StatusWarn, Message: "certificate expires " + expiry, Detail: detail}
	}
	return Result{Status: StatusOK, Message: "valid until " + expiry, Detail: detail}
}

func issuerName(c *x509.Certificate) string {
	if c.Issuer.CommonName != "" {
		return c.Issuer.CommonName
	}
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	return "unknown"
}

func verifyReason(err error) string {
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	switch {
	case errors.As(err, &hostErr):
		return "name doesn't match (" + strings.Join(hostErr.Certificate.DNSNames, ", ") + ")"
	case errors.As(err, &authErr):
		return "not trusted (unknown or self-signed issuer, or missing intermediate)"
	}
	return err.Error()
}
