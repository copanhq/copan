// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package discover

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/copanhq/copan/internal/agent/config"
)

const pm2Passwd = `root:x:0:0:root:/root:/bin/bash
alice:x:1000:1000::/home/alice:/bin/bash
deploy:x:1001:1001::/home/deploy:/bin/bash
`

// tcpListen is /proc/net/tcp with 127.0.0.1:3000 listening as uid.
func tcpListen(uid string) string {
	return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  " + uid + "        0 4242 1 0000000000000000 100 0 0 10 0\n"
}

const nextApp = "next.config.mjs"

// pm2Host: shop.example.com proxied to 127.0.0.1:3000, plus the given files.
func pm2Host(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{
		"etc/nginx/nginx.conf": {Data: []byte(`http { server { listen 443 ssl; server_name shop.example.com; location / { proxy_pass http://127.0.0.1:3000; } } }`)},
		"etc/passwd":           {Data: []byte(pm2Passwd)},
	}
	for name, data := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(data)}
	}
	return fsys
}

func shop(t *testing.T, fsys fs.FS, overrides ...config.Site) Site {
	t.Helper()
	res, err := Discover(fsys, Options{Overrides: overrides})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range res.Sites {
		if slices.Contains(s.Domains, "shop.example.com") {
			return s
		}
	}
	t.Fatalf("no shop site: %s", summary(res))
	return Site{}
}

func TestPM2Resolve(t *testing.T) {
	const front = "srv/shop-front/"

	t.Run("port from args, script in node_modules", func(t *testing.T) {
		s := shop(t, pm2Host(map[string]string{
			"proc/net/tcp":              tcpListen("1001"),
			front + nextApp:             "",
			"home/deploy/.pm2/dump.pm2": `[{"name":"shop","pm_cwd":"/home/deploy","pm_exec_path":"/srv/shop-front/node_modules/next/dist/bin/next","exec_interpreter":"/home/deploy/.nvm/versions/node/v22.11.0/bin/node","node_version":"20.18.1","args":["start","-p","3000"]}]`,
		}))
		if s.Path != "/srv/shop-front" || s.Stack != config.StackNextJS || s.Runtime["node"] != "22.11.0" || len(s.Warnings) != 0 {
			t.Errorf("shop = %+v", s)
		}
	})

	t.Run("implicit next start port; env keys don't shadow fields", func(t *testing.T) {
		s := shop(t, pm2Host(map[string]string{
			front + nextApp:             "",
			"home/deploy/.pm2/dump.pm2": `[{"name":"shop","pm_cwd":"/srv/shop-front","pm_exec_path":"/usr/bin/npm","exec_interpreter":"none","args":"start","node_version":"v20.18.1","NAME":"x","ARGS":"-p 9999","PM_CWD":"/tmp"}]`,
		}))
		if s.Path != "/srv/shop-front" || s.Runtime["node"] != "20.18.1" {
			t.Errorf("shop = %+v", s)
		}
	})

	t.Run("listener's own dump wins over another user's stale one", func(t *testing.T) {
		s := shop(t, pm2Host(map[string]string{
			"proc/net/tcp":              tcpListen("1001"),
			"srv/old-shop/" + nextApp:   "",
			front + nextApp:             "",
			"home/alice/.pm2/dump.pm2":  `[{"name":"old","pm_cwd":"/srv/old-shop","env":{"PORT":3000}}]`,
			"home/deploy/.pm2/dump.pm2": `[{"name":"shop","pm_cwd":"/srv/shop-front","env":{"PORT":"3000"}}]`,
		}))
		if s.Path != "/srv/shop-front" {
			t.Errorf("shop = %+v", s)
		}
	})

	t.Run("ambiguous without a listener", func(t *testing.T) {
		s := shop(t, pm2Host(map[string]string{
			"srv/old-shop/" + nextApp:   "",
			front + nextApp:             "",
			"home/alice/.pm2/dump.pm2":  `[{"name":"old","pm_cwd":"/srv/old-shop","PORT":"3000"}]`,
			"home/deploy/.pm2/dump.pm2": `[{"name":"shop","pm_cwd":"/srv/shop-front","PORT":"3000"}]`,
		}))
		if s.Path != "" || !hasWarning(s, "several pm2 apps could serve it: old (/srv/old-shop), shop (/srv/shop-front)") {
			t.Errorf("shop = %+v", s)
		}
	})

	t.Run("plain node app: path for lock files, stack unknown", func(t *testing.T) {
		s := shop(t, pm2Host(map[string]string{
			"proc/net/tcp":              tcpListen("1001"),
			"srv/api/package.json":      "{}",
			"home/deploy/.pm2/dump.pm2": `[{"name":"api","pm_cwd":"/srv/api","pm_exec_path":"/srv/api/dist/main.js","PORT":3000}]`,
		}))
		if s.Path != "/srv/api" || s.Stack != StackUnknown || len(s.Warnings) != 0 {
			t.Errorf("shop = %+v", s)
		}
	})

	t.Run("pm2 under a blocked home", func(t *testing.T) {
		fsys := pm2Host(map[string]string{
			"proc/net/tcp":              tcpListen("0"),
			"root/.pm2/dump.pm2":        `[]`,
			"srv/shop-front/" + nextApp: "",
		})
		s := shop(t, denyFS{MapFS: fsys, deny: "root"})
		if s.Path != "" || !hasWarning(s, "port 3000 is served by uid 0 (/root), whose pm2 dump can't be read: the agent cannot enter /root") {
			t.Errorf("shop = %+v", s)
		}
	})

	t.Run("pm2 never saved", func(t *testing.T) {
		s := shop(t, pm2Host(map[string]string{
			"proc/net/tcp":                       tcpListen("1001"),
			"home/deploy/.pm2/logs/shop-out.log": "",
		}))
		if !hasWarning(s, "/home/deploy/.pm2 has no dump.pm2: run pm2 save as that user") {
			t.Errorf("shop = %+v", s)
		}
	})

	t.Run("no pm2 at all: only the generic warning", func(t *testing.T) {
		s := shop(t, pm2Host(nil))
		if len(s.Warnings) != 1 || !strings.HasPrefix(s.Warnings[0], "application path unknown") {
			t.Errorf("warnings = %q", s.Warnings)
		}
	})

	t.Run("override path skips pm2", func(t *testing.T) {
		s := shop(t, pm2Host(map[string]string{
			"proc/net/tcp":              tcpListen("1001"),
			front + nextApp:             "",
			"srv/other/" + nextApp:      "",
			"home/deploy/.pm2/dump.pm2": `[{"name":"shop","pm_cwd":"/srv/shop-front","PORT":"3000","node_version":"20.18.1"}]`,
		}), config.Site{Domain: "shop.example.com", Path: "/srv/other"})
		if s.Path != "/srv/other" || s.Runtime["node"] != "" {
			t.Errorf("shop = %+v", s)
		}
	})
}

// A second server block proxying to an app nginx already knows the path of
// joins that site instead of becoming a duplicate.
func TestPM2MergesIntoKnownPath(t *testing.T) {
	fsys := pm2Host(map[string]string{
		"proc/net/tcp":                  tcpListen("1001"),
		"srv/shop-front/next.config.js": "",
		"home/deploy/.pm2/dump.pm2":     `[{"name":"shop","pm_cwd":"/srv/shop-front","PORT":"3000"}]`,
	})
	fsys["etc/nginx/nginx.conf"] = &fstest.MapFile{Data: []byte(`http {
		server { listen 443 ssl; server_name shop.example.com;
			location /_next/static/ { alias /srv/shop-front/.next/static/; }
			location / { proxy_pass http://127.0.0.1:3000; } }
		server { listen 443 ssl; server_name m.shop.example.com;
			location / { proxy_pass http://localhost:3000; } }
	}`)}
	fsys["srv/shop-front/.next/static/x.js"] = &fstest.MapFile{}
	res, err := Discover(fsys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sites) != 1 || !slices.Equal(res.Sites[0].Domains, []string{"shop.example.com", "m.shop.example.com"}) || res.Sites[0].Path != "/srv/shop-front" {
		t.Fatalf("sites: %s", summary(res))
	}
}

func TestArgPorts(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []int
	}{
		{[]string{"start", "-p", "3100"}, []int{3100}},
		{[]string{"start", "--port=3100"}, []int{3100}},
		{[]string{"run", "start", "--", "--port", "3100"}, []int{3100}},
		{[]string{"app.wsgi", "-b", "127.0.0.1:8000"}, []int{8000}},
		{[]string{"--bind=[::1]:8001"}, []int{8001}},
		{[]string{"-b", "unix:/run/app.sock"}, nil},
		{[]string{"start", "-p"}, nil},
		{[]string{"-p", "70000"}, nil},
	} {
		if got := argPorts(tc.args); !slices.Equal(got, tc.want) {
			t.Errorf("argPorts(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestLoopbackPorts(t *testing.T) {
	got := loopbackPorts([]Backend{
		{Kind: "proxy", Addr: "127.0.0.1:3000"},
		{Kind: "proxy", Addr: "localhost:3001"},
		{Kind: "proxy", Addr: "[::1]:3002"},
		{Kind: "proxy", Addr: "10.0.0.5:3003"},
		{Kind: "proxy", Addr: "api.example.com:443"},
		{Kind: "proxy", Addr: "unix:/run/next.sock"},
		{Kind: "fastcgi", Addr: "127.0.0.1:9000"},
		{Kind: "proxy", Addr: "127.0.0.1:3000"},
	})
	if want := []int{3000, 3001, 3002}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func hasWarning(s Site, sub string) bool {
	return slices.ContainsFunc(s.Warnings, func(w string) bool { return strings.Contains(w, sub) })
}
