// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package authlog

import (
	"net/netip"
	"regexp"
	"strings"
)

// Event types. Strings, not an enum on the wire: a newer agent may add types.
const (
	SSHLogin           = "ssh_login"          // User from RemoteAddr with Method; Detail: key type and fingerprint
	SSHFailed          = "ssh_failed"         // User (maybe nonexistent) from RemoteAddr; Detail: invalid_user | preauth | Method
	Sudo               = "sudo"               // User ran Command as Target; Detail: working directory
	SudoFailed         = "sudo_failed"        // Detail: sudo's reason ("user NOT in sudoers", "3 incorrect password attempts")
	Su                 = "su"                 // User became Target; Detail: tty
	SuFailed           = "su_failed"          //
	UserCreated        = "user_created"       // User
	UserDeleted        = "user_deleted"       // User
	UserModified       = "user_modified"      // User; Detail: the message (shell, home, lock...)
	PasswordChanged    = "password_changed"   // User
	GroupCreated       = "group_created"      // Target
	GroupDeleted       = "group_deleted"      // Target
	GroupMemberAdded   = "group_member_added" // User added to Target
	GroupMemberRemoved = "group_member_removed"
)

const (
	detailInvalidUser = "invalid_user"
	detailPreauth     = "preauth" // closed while authenticating: no successful login
)

// Event is what an auth log line says happened, in fields.
type Event struct {
	Type       string
	User       string // who logged in, ran sudo, was created...
	RemoteAddr string // SSH client address
	Method     string // SSH: publickey, password, keyboard-interactive/pam
	Target     string // sudo/su: the user become; group events: the group
	Command    string // sudo
	Detail     string
}

var (
	// "Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:abc"
	sshAcceptedRe = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: (.+))?$`)
	// "Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2"
	sshFailedRe = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S*) from (\S+) port \d+`)
	// "Invalid user admin from 203.0.113.7 port 51234"
	sshInvalidRe = regexp.MustCompile(`^Invalid user (\S*) from (\S+)`)
	// "Connection closed by authenticating user root 203.0.113.7 port 51234 [preauth]",
	// "Disconnected from invalid user admin 203.0.113.7 port 51234 [preauth]"
	sshPreauthRe = regexp.MustCompile(`^(?:Connection closed by|Disconnected from) (authenticating|invalid) user (\S*) (\S+) port \d+ \[preauth\]$`)

	// "(to root) deploy on pts/0", "FAILED SU (to root) deploy on pts/0" (util-linux)
	suRe = regexp.MustCompile(`^(FAILED SU )?\(to (\S+)\) (\S+) on (\S+)`)
	// "Successful su for root by deploy" (shadow's su)
	suShadowRe = regexp.MustCompile(`^(Successful|FAILED) su for (\S+) by (\S+)`)

	newUserRe     = regexp.MustCompile(`^new user: name=([^,]+),`)
	delUserRe     = regexp.MustCompile(`^delete user '([^']+)'`)
	modUserRe     = regexp.MustCompile(`^(?:change|lock|unlock) user '([^']+)'`)
	newGroupRe    = regexp.MustCompile(`^group added to /etc/group: name=([^,]+)`)
	delGroupRe    = regexp.MustCompile(`^(?:group '([^']+)' removed$|removed group '([^']+)' owned by)`)
	addMemberRe   = regexp.MustCompile(`^add '([^']+)' to group '([^']+)'`)      // useradd -G, usermod -aG
	delMemberRe   = regexp.MustCompile(`^delete '([^']+)' from group '([^']+)'`) // usermod -G
	gpasswdAddRe  = regexp.MustCompile(`^user (\S+) added by \S+ to group (\S+)`)
	gpasswdDelRe  = regexp.MustCompile(`^user (\S+) removed by \S+ from group (\S+)`)
	pwChangedRe   = regexp.MustCompile(`password changed for (\S+)`)
	sudoReasonsRe = regexp.MustCompile(`(?i)NOT in sudoers|not allowed|incorrect password|password is required|unknown user|authentication failure`)
)

func isSSHD(ident string) bool { return strings.HasPrefix(ident, "sshd") } // sshd, sshd-session (OpenSSH 9.8+), sshd-auth

// parse recognizes a line by its program and message; nil when it says
// nothing the dashboard shows (PAM session noise, sshd key exchange).
func parse(ident, msg string) *Event {
	msg = strings.TrimSpace(msg)
	switch {
	case isSSHD(ident):
		return parseSSHD(msg)
	case ident == "sudo":
		return parseSudo(msg)
	case ident == "su":
		return parseSu(msg)
	}
	return parseAccount(msg)
}

func parseSSHD(msg string) *Event {
	if m := sshAcceptedRe.FindStringSubmatch(msg); m != nil {
		return &Event{Type: SSHLogin, Method: m[1], User: m[2], RemoteAddr: addr(m[3]), Detail: m[4]}
	}
	if m := sshFailedRe.FindStringSubmatch(msg); m != nil {
		d := m[1]
		if m[2] != "" {
			d = detailInvalidUser
		}
		return &Event{Type: SSHFailed, Method: m[1], User: m[3], RemoteAddr: addr(m[4]), Detail: d}
	}
	if m := sshInvalidRe.FindStringSubmatch(msg); m != nil {
		return &Event{Type: SSHFailed, User: m[1], RemoteAddr: addr(m[2]), Detail: detailInvalidUser}
	}
	if m := sshPreauthRe.FindStringSubmatch(msg); m != nil {
		return &Event{Type: SSHFailed, User: m[2], RemoteAddr: addr(m[3]), Detail: detailPreauth}
	}
	return nil
}

// parseSudo reads sudo's log line: "deploy : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/id",
// with a reason first when it refused: "deploy : user NOT in sudoers ; TTY=...".
func parseSudo(msg string) *Event {
	who, rest, ok := strings.Cut(msg, " : ")
	if !ok || strings.ContainsAny(who, " ()") { // "pam_unix(sudo:session): ..."
		return nil
	}
	ev := &Event{Type: Sudo, User: strings.TrimSpace(who)}
	// COMMAND is last and may itself contain " ; ".
	if i := strings.Index(rest, "COMMAND="); i >= 0 {
		ev.Command, rest = rest[i+len("COMMAND="):], rest[:i]
	}
	pwd := ""
	for f := range strings.SplitSeq(rest, " ; ") {
		f = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(f), ";"))
		k, v, kv := strings.Cut(f, "=")
		switch {
		case kv && k == "USER":
			ev.Target = v
		case kv && k == "PWD":
			pwd = v
		case !kv && f != "" && sudoReasonsRe.MatchString(f):
			ev.Type, ev.Detail = SudoFailed, f
		}
	}
	if ev.Type == Sudo {
		ev.Detail = pwd
	}
	if ev.Type == Sudo && ev.Command == "" {
		return nil
	}
	return ev
}

func parseSu(msg string) *Event {
	if m := suRe.FindStringSubmatch(msg); m != nil {
		t := Su
		if m[1] != "" {
			t = SuFailed
		}
		return &Event{Type: t, Target: m[2], User: m[3], Detail: m[4]}
	}
	if m := suShadowRe.FindStringSubmatch(msg); m != nil {
		t := Su
		if m[1] == "FAILED" {
			t = SuFailed
		}
		return &Event{Type: t, Target: m[2], User: m[3]}
	}
	return nil
}

// parseAccount reads shadow-utils (useradd, usermod, userdel, groupadd,
// groupdel, gpasswd) and PAM's password changes, whatever the program.
func parseAccount(msg string) *Event {
	switch m := (match{msg: msg}); {
	case m.is(newUserRe):
		return &Event{Type: UserCreated, User: m.g[1]}
	case m.is(delUserRe):
		return &Event{Type: UserDeleted, User: m.g[1]}
	case m.is(modUserRe):
		return &Event{Type: UserModified, User: m.g[1], Detail: msg}
	case m.is(newGroupRe):
		return &Event{Type: GroupCreated, Target: m.g[1]}
	case m.is(delGroupRe):
		return &Event{Type: GroupDeleted, Target: m.g[1] + m.g[2]}
	case m.is(addMemberRe), m.is(gpasswdAddRe):
		return &Event{Type: GroupMemberAdded, User: m.g[1], Target: m.g[2]}
	case m.is(delMemberRe), m.is(gpasswdDelRe):
		return &Event{Type: GroupMemberRemoved, User: m.g[1], Target: m.g[2]}
	case strings.Contains(msg, ":chauthtok)") && m.is(pwChangedRe):
		return &Event{Type: PasswordChanged, User: m.g[1]}
	}
	return nil
}

type match struct {
	msg string
	g   []string
}

func (m *match) is(re *regexp.Regexp) bool {
	m.g = re.FindStringSubmatch(m.msg)
	return m.g != nil
}

// addr keeps a valid IP address only; sshd may log a hostname with UseDNS.
func addr(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return a.WithZone("").Unmap().String()
}
