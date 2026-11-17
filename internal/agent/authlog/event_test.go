// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package authlog

import "testing"

func TestParse(t *testing.T) {
	for _, tt := range []struct {
		ident, msg string
		want       *Event
	}{
		{"sshd", "Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:7Xq0abc",
			&Event{Type: SSHLogin, User: "deploy", RemoteAddr: "203.0.113.7", Method: "publickey", Detail: "ED25519 SHA256:7Xq0abc"}},
		{"sshd-session", "Accepted password for root from 2001:db8::5 port 40022 ssh2",
			&Event{Type: SSHLogin, User: "root", RemoteAddr: "2001:db8::5", Method: "password"}},
		{"sshd", "Accepted keyboard-interactive/pam for ops from ::ffff:198.51.100.9 port 1 ssh2",
			&Event{Type: SSHLogin, User: "ops", RemoteAddr: "198.51.100.9", Method: "keyboard-interactive/pam"}},
		{"sshd", "Failed password for root from 198.51.100.4 port 22211 ssh2",
			&Event{Type: SSHFailed, User: "root", RemoteAddr: "198.51.100.4", Method: "password", Detail: "password"}},
		{"sshd", "Failed password for invalid user admin from 198.51.100.4 port 22211 ssh2",
			&Event{Type: SSHFailed, User: "admin", RemoteAddr: "198.51.100.4", Method: "password", Detail: detailInvalidUser}},
		{"sshd", "Invalid user oracle from 198.51.100.4 port 50100",
			&Event{Type: SSHFailed, User: "oracle", RemoteAddr: "198.51.100.4", Detail: detailInvalidUser}},
		{"sshd", "Connection closed by authenticating user root 198.51.100.4 port 50100 [preauth]",
			&Event{Type: SSHFailed, User: "root", RemoteAddr: "198.51.100.4", Detail: detailPreauth}},
		{"sshd-session", "Disconnected from invalid user test 198.51.100.4 port 50100 [preauth]",
			&Event{Type: SSHFailed, User: "test", RemoteAddr: "198.51.100.4", Detail: detailPreauth}},
		{"sshd", "Received disconnect from 198.51.100.4 port 50100:11: Bye Bye [preauth]", nil},
		{"sshd", "pam_unix(sshd:session): session opened for user deploy(uid=1000) by deploy(uid=0)", nil},
		{"sshd", "error: kex_exchange_identification: Connection closed by remote host", nil},

		{"sudo", "  deploy : TTY=pts/0 ; PWD=/var/www/shop ; USER=root ; COMMAND=/usr/bin/systemctl restart php8.2-fpm",
			&Event{Type: Sudo, User: "deploy", Target: "root", Command: "/usr/bin/systemctl restart php8.2-fpm", Detail: "/var/www/shop"}},
		{"sudo", "deploy : PWD=/home/deploy ; USER=postgres ; COMMAND=/bin/sh -c echo a ; echo b",
			&Event{Type: Sudo, User: "deploy", Target: "postgres", Command: "/bin/sh -c echo a ; echo b", Detail: "/home/deploy"}},
		{"sudo", "    guest : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/guest ; USER=root ; COMMAND=/usr/bin/id",
			&Event{Type: SudoFailed, User: "guest", Target: "root", Command: "/usr/bin/id", Detail: "user NOT in sudoers"}},
		{"sudo", "deploy : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/apt update",
			&Event{Type: SudoFailed, User: "deploy", Target: "root", Command: "/usr/bin/apt update", Detail: "3 incorrect password attempts"}},
		{"sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1000)", nil},
		{"sudo", "pam_unix(sudo:auth): authentication failure; logname=deploy uid=1000 euid=0 tty=/dev/pts/0 ruser=deploy rhost=  user=deploy", nil},

		{"su", "(to root) deploy on pts/0", &Event{Type: Su, User: "deploy", Target: "root", Detail: "pts/0"}},
		{"su", "FAILED SU (to postgres) deploy on pts/2", &Event{Type: SuFailed, User: "deploy", Target: "postgres", Detail: "pts/2"}},
		{"su", "Successful su for root by deploy", &Event{Type: Su, User: "deploy", Target: "root"}},
		{"su", "pam_unix(su:session): session opened for user root(uid=0) by deploy(uid=1000)", nil},

		{"useradd", "new user: name=backup, UID=1001, GID=1001, home=/home/backup, shell=/bin/bash, from=/dev/pts/0",
			&Event{Type: UserCreated, User: "backup"}},
		{"useradd", "new group: name=backup, GID=1001", nil},
		{"useradd", "group added to /etc/group: name=backup, GID=1001", &Event{Type: GroupCreated, Target: "backup"}},
		{"groupadd", "group added to /etc/gshadow: name=docker", nil},
		{"useradd", "add 'backup' to group 'sudo'", &Event{Type: GroupMemberAdded, User: "backup", Target: "sudo"}},
		{"usermod", "add 'deploy' to group 'docker'", &Event{Type: GroupMemberAdded, User: "deploy", Target: "docker"}},
		{"usermod", "add 'deploy' to shadow group 'docker'", nil},
		{"usermod", "delete 'deploy' from group 'docker'", &Event{Type: GroupMemberRemoved, User: "deploy", Target: "docker"}},
		{"gpasswd", "user deploy added by root to group sudo", &Event{Type: GroupMemberAdded, User: "deploy", Target: "sudo"}},
		{"gpasswd", "user deploy removed by root from group sudo", &Event{Type: GroupMemberRemoved, User: "deploy", Target: "sudo"}},
		{"usermod", "change user 'deploy' shell from '/bin/sh' to '/bin/bash'",
			&Event{Type: UserModified, User: "deploy", Detail: "change user 'deploy' shell from '/bin/sh' to '/bin/bash'"}},
		{"usermod", "lock user 'old' password", &Event{Type: UserModified, User: "old", Detail: "lock user 'old' password"}},
		{"userdel", "delete user 'backup'", &Event{Type: UserDeleted, User: "backup"}},
		{"userdel", "removed group 'backup' owned by 'backup'", &Event{Type: GroupDeleted, Target: "backup"}},
		{"groupdel", "group 'docker' removed", &Event{Type: GroupDeleted, Target: "docker"}},
		{"passwd", "pam_unix(passwd:chauthtok): password changed for root", &Event{Type: PasswordChanged, User: "root"}},
		{"chpasswd", "pam_unix(chpasswd:chauthtok): password changed for deploy", &Event{Type: PasswordChanged, User: "deploy"}},

		{"systemd-logind", "New session 12 of user deploy.", nil},
		{"CRON", "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)", nil},
	} {
		got := parse(tt.ident, tt.msg)
		switch {
		case tt.want == nil && got != nil:
			t.Errorf("%s %q = %+v, want nil", tt.ident, tt.msg, *got)
		case tt.want != nil && (got == nil || *got != *tt.want):
			t.Errorf("%s %q = %+v, want %+v", tt.ident, tt.msg, got, *tt.want)
		}
	}
}
