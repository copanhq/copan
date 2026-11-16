// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package discover

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// A Debian/Ubuntu layout: libnginx-mod-http-modsecurity, the recommended
// modsecurity.conf (DetectionOnly) and the modsecurity-crs package.
func modsecFS(extraSites string) fstest.MapFS {
	files := map[string]string{
		"etc/nginx/nginx.conf": `
include /etc/nginx/modules-enabled/*.conf;
http {
    modsecurity_rules_file modsec/main.conf;
    include /etc/nginx/sites-enabled/*;
}`,
		"etc/nginx/modules-enabled/50-mod-http-modsecurity.conf": "load_module modules/ngx_http_modsecurity_module.so;\n",
		"etc/nginx/modsec/main.conf": `# Copan fixture
Include /etc/modsecurity/modsecurity.conf
Include /usr/share/modsecurity-crs/owasp-crs.load
`,
		"etc/modsecurity/modsecurity.conf": `SecRuleEngine DetectionOnly
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
     "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
`,
		"usr/share/modsecurity-crs/owasp-crs.load": `Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
`,
		"etc/modsecurity/crs/crs-setup.conf":                                   "SecDefaultAction \"phase:1,log,auditlog,pass\"\n",
		"usr/share/modsecurity-crs/rules/REQUEST-901-INITIALIZATION.conf":      "SecRule &TX:crs_setup_version \"@eq 0\" \"id:901001,phase:1,deny\"\n",
		"usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf": "# blocking\n",
		"etc/nginx/sites-enabled/shop": `
server {
    server_name shop.example.com;
    root /var/www/shop;
    modsecurity on;
    location /.well-known/acme-challenge/ { modsecurity off; }
}`,
		"etc/nginx/sites-enabled/blog": `
server {
    server_name blog.example.com;
    root /var/www/blog;
    modsecurity on;
    modsecurity_rules 'SecRuleEngine On';
    location /admin/ { modsecurity_rules_file /etc/nginx/modsec/missing.conf; }
}`,
		"etc/nginx/sites-enabled/docs": `
server {
    server_name docs.example.com;
    root /var/www/docs;
}`,
		"var/www/shop/index.html": "",
		"var/www/blog/index.html": "",
		"var/www/docs/index.html": "",
	}
	if extraSites != "" {
		files["etc/nginx/sites-enabled/zz-extra"] = extraSites
	}
	fsys := fstest.MapFS{}
	for k, v := range files {
		fsys[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return fsys
}

func modsecOf(t *testing.T, res Result, domain string) ModSecurity {
	t.Helper()
	for _, s := range res.Sites {
		if slices.Contains(s.Domains, domain) {
			if s.ModSecurity == nil {
				t.Fatalf("%s: no modsecurity", domain)
			}
			return *s.ModSecurity
		}
	}
	t.Fatalf("%s not discovered: %+v", domain, res.Sites)
	return ModSecurity{}
}

func TestDiscoverModSecurity(t *testing.T) {
	res, err := Discover(modsecFS(""), Options{})
	if err != nil {
		t.Fatal(err)
	}

	shop := modsecOf(t, res, "shop.example.com")
	if shop.Mode != WafDetectionOnly || !shop.CRS {
		t.Errorf("shop = %+v, want detection_only with CRS", shop)
	}
	if !slices.Equal(shop.Exceptions, []string{"location /.well-known/acme-challenge/: off"}) {
		t.Errorf("shop exceptions = %q", shop.Exceptions)
	}

	// The server's inline SecRuleEngine On comes after the inherited DetectionOnly.
	blog := modsecOf(t, res, "blog.example.com")
	if blog.Mode != WafOn || !blog.CRS || len(blog.Exceptions) != 0 {
		t.Errorf("blog = %+v, want on with CRS, no exceptions", blog)
	}

	if docs := modsecOf(t, res, "docs.example.com"); docs.Mode != WafOff || docs.CRS {
		t.Errorf("docs = %+v, want off", docs)
	}

	missing := slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.HasPrefix(w, "modsecurity rules /etc/nginx/modsec/missing.conf: file not found")
	})
	if !missing || len(res.Warnings) != 1 {
		t.Errorf("warnings = %q, want one for missing.conf", res.Warnings)
	}
}

func TestDiscoverModSecurityWeakestBlock(t *testing.T) {
	// A second block for shop (e.g. a plain-HTTP twin) with ModSecurity off.
	res, err := Discover(modsecFS(`
server {
    listen 8080;
    server_name shop.example.com;
    root /var/www/shop;
}`), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if shop := modsecOf(t, res, "shop.example.com"); shop.Mode != WafOff || shop.CRS {
		t.Errorf("shop = %+v, want off: one of its blocks is unprotected", shop)
	}
}

func TestDiscoverModSecurityNoEngineIsOn(t *testing.T) {
	fsys := modsecFS("")
	fsys["etc/modsecurity/modsecurity.conf"] = &fstest.MapFile{Data: []byte("SecRequestBodyAccess On\n")}
	res, err := Discover(fsys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if shop := modsecOf(t, res, "shop.example.com"); shop.Mode != WafOn {
		t.Errorf("shop = %+v, want on: libmodsecurity v3 enforces when SecRuleEngine is unset", shop)
	}
}

func TestRuleLines(t *testing.T) {
	got := ruleLines("# c\n  SecRuleEngine On\r\nSecRule A \\\n  \"id:1\"\n\n   # indented comment\nInclude x")
	want := []string{"SecRuleEngine On", `SecRule A    "id:1"`, "Include x"}
	if !slices.Equal(got, want) {
		t.Errorf("ruleLines = %q, want %q", got, want)
	}
}
