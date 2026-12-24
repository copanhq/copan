// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package checks

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"
)

// Uptime requests https://host/ (falling back to http:// when nothing listens
// on 443). Any HTTP response below 500 counts as up: 401/403/404 mean the site
// answers, which is what uptime measures. A page that breaks off or stalls after
// the headers is down: visitors don't get it either. Certificate problems are the SSL
// check's job, so the uptime check doesn't verify certificates: an expired
// cert yields one SSL alert, not an SSL alert plus a "site down".
func (c *Checker) Uptime(ctx context.Context, host string) Result {
	r := c.get(ctx, "https://"+host+"/")
	if errors.Is(r.err, syscall.ECONNREFUSED) {
		r = c.get(ctx, "http://"+host+"/")
	}

	detail := map[string]any{"url": r.url}
	if r.finalURL != "" && r.finalURL != r.url {
		detail["final_url"] = r.finalURL
	}
	if r.err != nil {
		detail["error"] = r.err.Error()
		return Result{Status: StatusFail, Message: describeNetErr(r.err), Detail: detail}
	}
	ms := r.latency.Milliseconds()
	detail["status_code"], detail["latency_ms"] = r.status, ms
	res := Result{Detail: detail, Latency: r.latency, HTTPStatus: r.status,
		Message: fmt.Sprintf("HTTP %d in %dms", r.status, ms)}
	switch {
	case r.status >= 500:
		res.Status = StatusFail
	case r.bodyErr != nil:
		res.Status = StatusFail
		res.Message = fmt.Sprintf("HTTP %d, but the page didn't load: %s", r.status, describeNetErr(r.bodyErr))
		detail["error"] = "reading body: " + r.bodyErr.Error()
	default:
		res.Status = StatusOK
	}
	return res
}

type getResult struct {
	url, finalURL string
	status        int
	latency       time.Duration
	err           error // no response
	bodyErr       error // response headers arrived, the body didn't
}

func (c *Checker) get(ctx context.Context, rawURL string) getResult {
	res := getResult{url: rawURL}
	ctx, cancel := context.WithTimeout(ctx, c.UptimeTimeout)
	defer cancel()

	tr := &http.Transport{
		DialContext:           c.Dial,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see Uptime
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: c.UptimeTimeout,
		DisableKeepAlives:     true,
		Proxy:                 nil, // measure the site, not a proxy
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("more than 5 redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		res.err = err
		return res
	}
	req.Header.Set("User-Agent", "copan-uptime/1 (+https://github.com/copanhq/copan)")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.err = err
		return res
	}
	res.latency = time.Since(start)
	// io.EOF only means the page is shorter than 64 KB.
	if _, err := io.CopyN(io.Discard, resp.Body, 64<<10); err != nil && !errors.Is(err, io.EOF) {
		res.bodyErr = err
	}
	resp.Body.Close()
	res.status = resp.StatusCode
	res.finalURL = resp.Request.URL.String()
	return res
}

// describeNetErr turns transport errors into short, recognisable messages.
func describeNetErr(err error) string {
	var dnsErr *net.DNSError
	var urlErr *url.Error
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "DNS: no such host"
	case errors.As(err, &dnsErr):
		return "DNS: " + dnsErr.Err
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.As(err, &urlErr):
		return urlErr.Err.Error()
	}
	return err.Error()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
