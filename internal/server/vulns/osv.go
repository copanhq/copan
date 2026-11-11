// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package vulns finds known vulnerabilities in the fleet's packages (OSV.dev)
// and end-of-life runtimes, frameworks and operating systems (endoflife.date).
package vulns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnknown  = "unknown"
)

// OSV is a client for the OSV.dev API (https://google.github.io/osv.dev/api/).
type OSV struct {
	BaseURL string // default https://api.osv.dev
	HTTP    *http.Client
}

func NewOSV() *OSV {
	return &OSV{BaseURL: "https://api.osv.dev", HTTP: &http.Client{Timeout: 60 * time.Second}}
}

// osvBatchMax is OSV's limit of queries per querybatch request.
const osvBatchMax = 1000

// VulnRef is what querybatch returns: ids only; details come from Vuln.
type VulnRef struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

// QueryBatch asks which vulnerabilities affect each PURL (with version).
// The result has one entry per input, in order.
func (o *OSV) QueryBatch(ctx context.Context, purls []string) ([][]VulnRef, error) {
	out := make([][]VulnRef, len(purls))
	for start := 0; start < len(purls); start += osvBatchMax {
		end := min(start+osvBatchMax, len(purls))
		res, err := o.queryBatch(ctx, purls[start:end], nil)
		if err != nil {
			return nil, err
		}
		for i, r := range res {
			out[start+i] = r.Vulns
			// Rare: more than one page of vulns for one package.
			for tok := r.NextPageToken; tok != ""; {
				more, err := o.queryBatch(ctx, []string{purls[start+i]}, &tok)
				if err != nil {
					return nil, err
				}
				out[start+i] = append(out[start+i], more[0].Vulns...)
				tok = more[0].NextPageToken
			}
		}
	}
	return out, nil
}

type batchResult struct {
	Vulns         []VulnRef `json:"vulns"`
	NextPageToken string    `json:"next_page_token"`
}

func (o *OSV) queryBatch(ctx context.Context, purls []string, pageToken *string) ([]batchResult, error) {
	type query struct {
		Package   map[string]string `json:"package"`
		PageToken string            `json:"page_token,omitempty"`
	}
	req := struct {
		Queries []query `json:"queries"`
	}{}
	for _, p := range purls {
		q := query{Package: map[string]string{"purl": p}}
		if pageToken != nil {
			q.PageToken = *pageToken
		}
		req.Queries = append(req.Queries, q)
	}
	var resp struct {
		Results []batchResult `json:"results"`
	}
	if err := o.do(ctx, http.MethodPost, "/v1/querybatch", req, &resp); err != nil {
		return nil, err
	}
	if len(resp.Results) != len(purls) {
		return nil, fmt.Errorf("osv: querybatch returned %d results for %d queries", len(resp.Results), len(purls))
	}
	return resp.Results, nil
}

// Advisory is the part of an OSV record copan uses.
type Advisory struct {
	ID        string     `json:"id"`
	Summary   string     `json:"summary"`
	Details   string     `json:"details"`
	Aliases   []string   `json:"aliases"`
	Modified  time.Time  `json:"modified"`
	Published *time.Time `json:"published"`
	Withdrawn *time.Time `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`  // CVSS_V3, CVSS_V4
		Score string `json:"score"` // the vector
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"` // introduced / fixed / last_affected
		} `json:"ranges"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string `json:"severity"` // GitHub: CRITICAL, HIGH, MODERATE, LOW
	} `json:"database_specific"`
}

// Vuln fetches one advisory.
func (o *OSV) Vuln(ctx context.Context, id string) (*Advisory, error) {
	var a Advisory
	if err := o.do(ctx, http.MethodGet, "/v1/vulns/"+id, nil, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func (o *OSV) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(o.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "copan-server (+https://github.com/copanhq/copan)")
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("osv: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("osv: %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}

// SeverityOf rates an advisory: the database's own rating first (GitHub
// advisories have one), else the CVSS score. The score comes from the v3
// vector when there is one (most tools still show v3), else from the v4 vector.
func SeverityOf(a *Advisory) (severity string, score float64, hasScore bool) {
	var v4 float64
	for _, s := range a.Severity {
		// A 0.0 score next to a database rating means the vector doesn't
		// describe the issue (seen: v3 C:N/I:N/A:N with a v4 VI:H and a HIGH
		// rating). Showing 0.0 would mislead, so treat it as no score.
		switch {
		case strings.HasPrefix(s.Score, "CVSS:3."):
			if v, err := CVSS3BaseScore(s.Score); err == nil && v > 0 {
				score, hasScore = v, true
			}
		case strings.HasPrefix(s.Score, "CVSS:4.0/"):
			if v, err := CVSS4Score(s.Score); err == nil && v > 0 {
				v4 = v
			}
		}
	}
	if !hasScore && v4 > 0 {
		score, hasScore = v4, true
	}
	rated := a.DatabaseSpecific.Severity
	for _, af := range a.Affected {
		if rated == "" {
			rated = af.DatabaseSpecific.Severity
		}
	}
	switch strings.ToUpper(rated) {
	case "CRITICAL":
		return SeverityCritical, score, hasScore
	case "HIGH":
		return SeverityHigh, score, hasScore
	case "MODERATE", "MEDIUM":
		return SeverityMedium, score, hasScore
	case "LOW":
		return SeverityLow, score, hasScore
	}
	if hasScore {
		return Rating(score), score, true
	}
	return SeverityUnknown, 0, false
}

// FixedIn lists the versions that fix the advisory for one package.
func FixedIn(a *Advisory, ecosystem, name string) []string {
	var out []string
	for _, af := range a.Affected {
		if !samePackage(af.Package.Ecosystem, af.Package.Name, ecosystem, name) {
			continue
		}
		for _, r := range af.Ranges {
			for _, ev := range r.Events {
				if f := ev["fixed"]; f != "" && r.Type != "GIT" && !contains(out, f) {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// OSV ecosystem names for the agent's ecosystems.
var osvEcosystem = map[string]string{"composer": "Packagist", "npm": "npm", "pypi": "PyPI"}

func samePackage(osvEco, osvName, eco, name string) bool {
	if osvEcosystem[eco] != osvEco {
		return false
	}
	if eco == "pypi" {
		return normalizePyPI(osvName) == normalizePyPI(name)
	}
	return strings.EqualFold(osvName, name)
}

func normalizePyPI(n string) string {
	n = strings.ToLower(n)
	return strings.NewReplacer("_", "-", ".", "-").Replace(n)
}

// AdvisoryURL: the advisory itself if referenced, else the OSV page.
func AdvisoryURL(a *Advisory) string {
	for _, want := range []string{"ADVISORY", "WEB"} {
		for _, r := range a.References {
			if r.Type == want && r.URL != "" {
				return r.URL
			}
		}
	}
	return "https://osv.dev/vulnerability/" + a.ID
}

// CanonicalID is the identity of a vulnerability across databases: its CVE
// when it has one. OSV returns the GitHub advisory and the ecosystem's own
// record (PYSEC-…) as separate ids for the same CVE; they're one problem.
func CanonicalID(id string, aliases []string) string { return DisplayID(id, aliases) }

// DisplayID prefers the CVE: it's what people search for.
func DisplayID(id string, aliases []string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return id
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
