// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/copanhq/copan/internal/server/vulns"
)

// CycloneDX 1.6 JSON (https://cyclonedx.org/docs/1.6/json/), the subset an
// inventory can fill.
type cdxBOM struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []cdxComponent `json:"components"`
	} `json:"tools"`
	Component cdxComponent `json:"component"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Scope      string        `json:"scope,omitempty"` // required, optional (dev)
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

var unsafeFilename = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// siteSBOM: GET /sites/{id}/sbom. The site's packages as a CycloneDX 1.6
// SBOM, for Dependency-Track and the like. The site is the root component
// and depends on its direct dependencies; the lock files' full graph isn't
// stored, so transitive packages are listed without their parents.
func (a *API) siteSBOM(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if _, ok := a.see(w, r, func(v view) bool { return v.Has(id) }); !ok {
		return
	}
	ctx := r.Context()
	s, err := a.q.GetSite(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	pkgs, err := a.q.ListSitePackages(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}

	name := vulns.SiteName(s.Domains, s.Path)
	root := fmt.Sprintf("copan-site-%d", s.ID)
	bom := cdxBOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + uuid4(), Version: 1,
		Components: make([]cdxComponent, 0, len(pkgs)),
	}
	bom.Metadata.Timestamp = a.Now().UTC().Format(time.RFC3339)
	bom.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: "copan-server", Version: cmpOr(a.Version, "dev")}}
	bom.Metadata.Component = cdxComponent{
		Type: "application", BOMRef: root, Name: name, Version: s.FrameworkVersion,
		Properties: []cdxProperty{{"copan:server", s.ServerName}, {"copan:stack", s.Stack}},
	}
	if s.Path != "" {
		bom.Metadata.Component.Properties = append(bom.Metadata.Component.Properties, cdxProperty{"copan:path", s.Path})
	}
	direct := []string{}
	seen := map[string]bool{}
	for _, p := range pkgs {
		if seen[p.Purl] {
			continue // bom-refs must be unique
		}
		seen[p.Purl] = true
		c := cdxComponent{Type: "library", BOMRef: p.Purl, Name: p.Name, Version: p.Version, PURL: p.Purl, Scope: "required"}
		if p.Dev {
			c.Scope = "optional"
		}
		if p.Direct {
			c.Properties = []cdxProperty{{"copan:direct", "true"}}
			direct = append(direct, p.Purl)
		}
		bom.Components = append(bom.Components, c)
	}
	bom.Dependencies = []cdxDependency{{Ref: root, DependsOn: direct}}

	file := unsafeFilename.ReplaceAllString(name, "_") + ".cdx.json"
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; version=1.6")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(bom)
}

// uuid4 is a random RFC 9562 version 4 UUID.
func uuid4() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
