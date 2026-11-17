// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package host

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

const fail2banDir = "/etc/fail2ban"

// Fail2ban is the intrusion-prevention daemon. "On" means the unit is
// active and at least one jail is enabled: a running fail2ban without jails
// bans nothing.
//
// Jails come from the config, not `fail2ban-client status`: the control
// socket is root-only and the agent is not.
type Fail2ban struct {
	Version       string   `json:"version,omitempty"`         // 1.0.2; "" when fail2ban-client could not be run
	Active        string   `json:"active,omitempty"`          // systemd ActiveState: active | inactive | failed ...; "" without systemd or not Live
	UnitFileState string   `json:"unit_file_state,omitempty"` // enabled | disabled | masked ...: starts at boot or not
	Jails         []string `json:"jails"`                     // enabled in jail.conf/jail.local/jail.d, sorted
}

// On: running and protecting something.
func (f *Fail2ban) On() bool { return f.Active == "active" && len(f.Jails) > 0 }

// "Fail2Ban v1.0.2" (--version, all releases); "1.1.0" (-V of 0.10+).
var fail2banVersionRe = regexp.MustCompile(`(?i)^(?:fail2ban\s+)?v?(\d+\.\d+[0-9A-Za-z.\-]*)`)

func parseFail2banVersion(out []byte) string {
	if m := fail2banVersionRe.FindStringSubmatch(firstLine(out)); m != nil {
		return m[1]
	}
	return ""
}

// readFail2ban reads the jail config (also under scan --root) and, live,
// asks fail2ban-client for its version and systemd for the unit state.
func (c *Collector) readFail2ban(ctx context.Context, h *Host) {
	var f Fail2ban
	jails, found, err := c.fail2banJails()
	if err != nil {
		h.warn("fail2ban config: %v", err)
	}
	f.Jails = jails

	if c.live {
		out, err := c.run(ctx, "fail2ban-client", "--version")
		switch {
		case err == nil:
			found = true
			if f.Version = parseFail2banVersion(out); f.Version == "" {
				h.warn("fail2ban-client --version: unrecognized output %q", firstLine(out))
			}
		case !notInstalled(err):
			found = true
			h.warn("fail2ban-client --version: %v", err)
		}

		out, err = c.run(ctx, "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", "--", "fail2ban.service")
		if err == nil {
			p := parseKV(out)
			if p["LoadState"] == "loaded" {
				found = true
				f.Active, f.UnitFileState = p["ActiveState"], p["UnitFileState"]
			}
		} else if !notInstalled(err) { // no systemctl: readServices already warns
			h.warn("systemctl show fail2ban.service: %v", err)
		}
	}

	if found {
		h.Fail2ban = &f
	}
}

// fail2banJails applies the config files in fail2ban's own order (jail.conf(5)):
// jail.conf, jail.d/*.conf, jail.local, jail.d/*.local; later files override
// earlier ones key by key. found: jail.conf or jail.local exists.
func (c *Collector) fail2banJails() (jails []string, found bool, err error) {
	var files []string
	for _, pat := range []string{"jail.conf", "jail.d/*.conf", "jail.local", "jail.d/*.local"} {
		m, gerr := fs.Glob(c.fsys, toFS(fail2banDir+"/"+pat))
		if gerr != nil {
			return nil, false, gerr
		}
		slices.Sort(m)
		files = append(files, m...)
	}

	enabled := map[string]string{} // section → raw "enabled" value; "" = not set in that section
	for _, name := range files {
		data, rerr := fs.ReadFile(c.fsys, name)
		if rerr != nil {
			if !errors.Is(rerr, fs.ErrNotExist) {
				err = errors.Join(err, rerr)
			}
			continue
		}
		if base := name[strings.LastIndexByte(name, '/')+1:]; base == "jail.conf" || base == "jail.local" {
			found = true
		}
		parseJailINI(data, enabled)
	}

	def := enabled["DEFAULT"]
	jails = []string{}
	for sec, v := range enabled {
		if sec == "DEFAULT" || sec == "INCLUDES" || sec == "Definition" || sec == "Init" {
			continue
		}
		if v == "" {
			v = def
		}
		if iniTrue(v) {
			jails = append(jails, sec)
		}
	}
	slices.Sort(jails)
	return jails, found, err
}

// parseJailINI records each section and its "enabled" value into enabled.
// configparser rules: keys are case-insensitive, "=" or ":" separates,
// lines starting with # or ; are comments, indented lines continue a value.
func parseJailINI(data []byte, enabled map[string]string) {
	sec := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' || raw[0] == ' ' || raw[0] == '\t' {
			continue
		}
		if line[0] == '[' {
			if end := strings.IndexByte(line, ']'); end > 1 {
				sec = strings.TrimSpace(line[1:end])
				if _, ok := enabled[sec]; !ok {
					enabled[sec] = ""
				}
			}
			continue
		}
		if sec == "" {
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i <= 0 || !strings.EqualFold(strings.TrimSpace(line[:i]), "enabled") {
			continue
		}
		v, _, _ := strings.Cut(strings.TrimSpace(line[i+1:]), " ") // inline "; comment" / "# comment"
		v, _, _ = strings.Cut(v, ";")
		v, _, _ = strings.Cut(v, "#")
		enabled[sec] = cmp.Or(strings.ToLower(v), "false") // "enabled =" is set, and false
	}
}

func iniTrue(v string) bool {
	switch v {
	case "1", "yes", "true", "on":
		return true
	}
	return false
}

// parseKV reads `systemctl show` output for a single unit.
func parseKV(out []byte) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = strings.TrimSpace(v)
		}
	}
	return kv
}
