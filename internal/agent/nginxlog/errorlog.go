// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginxlog

import (
	"bytes"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ErrorLine is one parsed error_log line.
type ErrorLine struct {
	Time    time.Time
	Level   string
	Message string // without "pid#tid: *cid " and the ", client: ..." context
	Server  string // "server: x" from the context: the server_name of the block
	Host    string // "host: \"x\"" from the context: the Host header
}

// 2026/11/17 10:00:00 [error] 1234#1234: *5 connect() failed (111: Connection refused) while
// connecting to upstream, client: 203.0.113.7, server: shop.example.com, request: "GET / HTTP/1.1",
// upstream: "http://127.0.0.1:3000/", host: "shop.example.com"
var (
	errPrefixRe = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[([a-z]+)\] (?:\d+#\d+: )?(?:\*\d+ )?`)
	ctxServerRe = regexp.MustCompile(`, server: ([^,\s]*)`)
	ctxHostRe   = regexp.MustCompile(`, host: "([^"]*)"`)
)

// ParseError reads an error_log line in loc (nginx writes local time
// without a zone). ok is false for anything else, such as the continuation
// lines of a multi-line "FastCGI sent in stderr" message.
func ParseError(line []byte, loc *time.Location) (ErrorLine, bool) {
	s := string(bytes.TrimRight(line, "\r\n"))
	m := errPrefixRe.FindStringSubmatchIndex(s)
	if m == nil {
		return ErrorLine{}, false
	}
	t, err := time.ParseInLocation("2006/01/02 15:04:05", s[m[2]:m[3]], loc)
	if err != nil {
		return ErrorLine{}, false
	}
	e := ErrorLine{Time: t, Level: s[m[4]:m[5]]}
	msg := s[m[1]:]
	if i := strings.Index(msg, ", client: "); i >= 0 {
		ctx := msg[i:]
		msg = msg[:i]
		if c := ctxServerRe.FindStringSubmatch(ctx); c != nil {
			e.Server = strings.ToLower(c[1])
		}
		if c := ctxHostRe.FindStringSubmatch(ctx); c != nil {
			e.Host = normHost(c[1])
		}
	}
	e.Message = strings.TrimSpace(msg)
	return e, e.Message != ""
}

// ---- latency histogram ----

// growth is the ratio between bucket bounds: percentiles are within 1%.
const growth = 1.02

var logGrowth = math.Log(growth)

// Hist counts durations in milliseconds in log-spaced buckets, so a busy
// minute costs a few hundred counters instead of every value. Bucket 0 is
// [0, 1ms): nginx's $request_time has millisecond resolution.
type Hist map[int32]uint64

func bucketOf(ms float64) int32 {
	if ms < 1 {
		return 0
	}
	return 1 + int32(math.Floor(math.Log(ms)/logGrowth))
}

// bucketValue is the geometric middle of a bucket.
func bucketValue(b int32) float64 {
	if b == 0 {
		return 0
	}
	return math.Pow(growth, float64(b-1)+0.5)
}

func (h Hist) Add(ms float64) { h[bucketOf(ms)]++ }

func (h Hist) Count() uint64 {
	var n uint64
	for _, c := range h {
		n += c
	}
	return n
}

// Quantile is the value below which a fraction q of the durations lie
// (nearest rank), 0 for an empty histogram.
func (h Hist) Quantile(q float64) float64 {
	n := h.Count()
	if n == 0 {
		return 0
	}
	rank := uint64(math.Ceil(q * float64(n)))
	rank = max(rank, 1)
	keys := make([]int32, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var cum uint64
	for _, k := range keys {
		cum += h[k]
		if cum >= rank {
			return math.Round(bucketValue(k)*10) / 10
		}
	}
	return math.Round(bucketValue(keys[len(keys)-1])*10) / 10
}
