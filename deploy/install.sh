#!/bin/sh
# Installs or upgrades copan-agent as a systemd service.
#
# First install (token from the dashboard: "Add server"):
#   curl -fsSL https://monitor.company.tm/install.sh | sudo sh -s -- \
#     --server https://monitor.company.tm --enroll enroll_XXXXXXXX
#
# Upgrade (keeps config and token):
#   curl -fsSL https://monitor.company.tm/install.sh | sudo sh
#
# Options:
#   --server URL      copan-server URL; written to agent.yaml on first install
#   --enroll TOKEN    one-time enrollment token; ignored if a token exists
#   --binary PATH     install this binary instead of downloading it
#   --groups LIST     extra groups for read access to app dirs, e.g. www-data,deploy
#   --release-key KEY trust this release signing key instead of the official one
#                     (repeat for several); for agents you build and sign yourself
#   --no-self-update  trust no release key: upgrade only with this script
#   --no-start        install, but don't enable or start the service
#   --uninstall       stop and remove the service and binary (keeps config and data)
#   --purge           with --uninstall: also remove /etc/copan, /var/lib/copan and the user
set -eu

BIN=/usr/local/bin/copan-agent
CONF_DIR=/etc/copan
CONF=$CONF_DIR/agent.yaml
STATE_DIR=/var/lib/copan
TOKEN=$STATE_DIR/token
RELEASE_KEYS=$CONF_DIR/release-keys
UNIT=/etc/systemd/system/copan-agent.service
UPDATE_PATH_UNIT=/etc/systemd/system/copan-agent-update.path
UPDATE_UNIT=/etc/systemd/system/copan-agent-update.service
UPDATE_DIR=$STATE_DIR/update
DROPIN_DIR=/etc/systemd/system/copan-agent.service.d
USER_NAME=copan

server=""
enroll=""
binary=""
groups=""
release_keys=""
keys_set=0
start=1
uninstall=0
purge=0

usage() {
	cat <<'USAGE'
Install or upgrade copan-agent as a systemd service.

First install (token from the dashboard: "Add server"):
  curl -fsSL https://monitor.company.tm/install.sh | sudo sh -s -- \
    --server https://monitor.company.tm --enroll enroll_XXXXXXXX
Upgrade (keeps config and token):
  curl -fsSL https://monitor.company.tm/install.sh | sudo sh

  --server URL      copan-server URL; written to agent.yaml on first install
  --enroll TOKEN    one-time enrollment token; ignored if a token exists
  --binary PATH     install this binary instead of downloading it
  --groups LIST     extra groups for read access to app dirs, e.g. www-data,deploy
  --release-key KEY trust this release signing key instead of the official one
                    (repeat for several); for agents you build and sign yourself
  --no-self-update  trust no release key: upgrade only with this script
  --no-start        install, but don't enable or start the service
  --uninstall       stop and remove the service and binary (keeps config and data)
  --purge           with --uninstall: also remove /etc/copan, /var/lib/copan and the user
USAGE
}

log() { printf 'copan: %s\n' "$*"; }
die() { printf 'copan: error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
	--server) server=${2:?--server needs a URL}; shift 2 ;;
	--enroll) enroll=${2:?--enroll needs a token}; shift 2 ;;
	--binary) binary=${2:?--binary needs a path}; shift 2 ;;
	--groups) groups=${2:?--groups needs a list}; shift 2 ;;
	--release-key)
		k=${2:?--release-key needs a base64 public key}
		# 32 bytes of base64: 43 characters and one "=".
		printf '%s' "$k" | grep -Eq '^[A-Za-z0-9+/]{43}=$' || die "--release-key: not a base64 ed25519 public key: $k"
		release_keys="$release_keys$k
"
		keys_set=1
		shift 2
		;;
	--no-self-update) release_keys=""; keys_set=1; shift ;;
	--no-start) start=0; shift ;;
	--uninstall) uninstall=1; shift ;;
	--purge) purge=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option: $1 (see --help)" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
systemd_running() { [ -d /run/systemd/system ]; }

# ---------------------------------------------------------------- uninstall
if [ "$uninstall" -eq 1 ]; then
	if systemd_running; then
		systemctl disable --now copan-agent-update.path 2>/dev/null || true
		systemctl disable --now copan-agent.service 2>/dev/null || true
	fi
	rm -f "$UNIT" "$UPDATE_PATH_UNIT" "$UPDATE_UNIT" "$BIN" "$BIN.prev"
	rm -rf "$DROPIN_DIR"
	systemd_running && systemctl daemon-reload
	if [ "$purge" -eq 1 ]; then
		rm -rf "$CONF_DIR" "$STATE_DIR"
		if id "$USER_NAME" >/dev/null 2>&1; then
			userdel "$USER_NAME" 2>/dev/null || true
		fi
		log "removed copan-agent, its config, data and user"
	else
		log "removed copan-agent; kept $CONF_DIR and $STATE_DIR (use --purge to delete them)"
	fi
	exit 0
fi

# ---------------------------------------------------------------- checks
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported architecture: $(uname -m)" ;;
esac

if [ ! -f "$CONF" ]; then
	[ -n "$server" ] || die "first install needs --server https://your-copan-server"
	case "$server" in
	https://*) ;;
	http://127.0.0.1* | http://localhost* | http://\[::1\]*) ;;
	*) die "--server must be an https:// URL" ;;
	esac
	if [ ! -s "$TOKEN" ] && [ -z "$enroll" ]; then
		die "first install needs --enroll <token> (dashboard: Add server)"
	fi
fi
if [ -n "$enroll" ]; then
	case "$enroll" in
	enroll_*) ;;
	*) die "--enroll expects a token starting with enroll_" ;;
	esac
fi
server=${server%/}

# ---------------------------------------------------------------- binary
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [ -n "$binary" ]; then
	[ -f "$binary" ] || die "no such file: $binary"
	cp "$binary" "$tmp/copan-agent"
else
	if [ -z "$server" ]; then
		server=$(sed -n 's/^server_url:[[:space:]]*\([^[:space:]#]*\).*/\1/p' "$CONF" | head -n 1)
		[ -n "$server" ] || die "cannot read server_url from $CONF; pass --server"
	fi
	url="$server/download/copan-agent-linux-$arch"
	command -v curl >/dev/null 2>&1 || die "curl is required to download the agent (or pass --binary)"
	log "downloading $url"
	curl -fsSL --retry 3 -o "$tmp/copan-agent" "$url" || die "download failed: $url"
	curl -fsSL --retry 3 -o "$tmp/copan-agent.sha256" "$url.sha256" || die "download failed: $url.sha256"
	want=$(cut -d ' ' -f 1 <"$tmp/copan-agent.sha256")
	got=$(sha256sum "$tmp/copan-agent" | cut -d ' ' -f 1)
	[ "$want" = "$got" ] || die "checksum mismatch for $url (want $want, got $got)"
fi
chmod 0755 "$tmp/copan-agent"
"$tmp/copan-agent" version >/dev/null 2>&1 || die "the binary does not run on this machine (wrong architecture?)"
version=$("$tmp/copan-agent" version)

# ---------------------------------------------------------------- user and files
if ! id "$USER_NAME" >/dev/null 2>&1; then
	nologin=/usr/sbin/nologin
	[ -x "$nologin" ] || nologin=/sbin/nologin
	useradd --system --home-dir "$STATE_DIR" --no-create-home --shell "$nologin" \
		--comment "Copan monitoring agent" "$USER_NAME"
	log "created system user $USER_NAME"
fi

upgrade=0
[ -f "$BIN" ] && upgrade=1
install -m 0755 -o root -g root "$tmp/copan-agent" "$BIN"

install -d -m 0750 -o root -g "$USER_NAME" "$CONF_DIR"
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$STATE_DIR"
# Self-update hand-over: the agent stages signed releases here, root installs them.
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$UPDATE_DIR"

if [ ! -f "$CONF" ]; then
	umask 027
	cat >"$CONF" <<EOF
# copan-agent configuration. Sites are discovered from nginx; list one here
# only to override discovery. Reference: deploy/agent.yaml in the copan repo.
server_url: $server
token_file: $TOKEN
queue_dir: $STATE_DIR/queue
EOF
	chown root:"$USER_NAME" "$CONF"
	chmod 0640 "$CONF"
	log "wrote $CONF"
fi

# Release keys: only with --release-key/--no-self-update; an upgrade keeps the
# file, and without one the agent trusts the official keys compiled into it.
# Root-owned and not writable by copan: a key here lets root install a binary.
if [ "$keys_set" -eq 1 ]; then
	{
		echo "# Release signing keys copan-agent trusts for self-update, one per line."
		echo "# Written by install.sh; empty = self-update off. See docs/agent-updates.md."
		printf '%s' "$release_keys"
	} >"$RELEASE_KEYS.tmp"
	chown root:"$USER_NAME" "$RELEASE_KEYS.tmp"
	chmod 0640 "$RELEASE_KEYS.tmp"
	mv -f "$RELEASE_KEYS.tmp" "$RELEASE_KEYS"
	if [ -n "$release_keys" ]; then
		log "self-update trusts $(printf '%s' "$release_keys" | grep -c .) release key(s) from $RELEASE_KEYS"
	else
		log "self-update off ($RELEASE_KEYS is empty)"
	fi
fi

if [ ! -s "$TOKEN" ]; then
	(umask 077 && printf '%s\n' "$enroll" >"$TOKEN")
	chown "$USER_NAME":"$USER_NAME" "$TOKEN"
	chmod 0600 "$TOKEN"
	log "saved enrollment token; the agent exchanges it for a server token on first start"
elif [ -n "$enroll" ]; then
	log "token already present in $TOKEN; ignoring --enroll"
fi

# Read access to app directories that aren't world-readable (e.g. 0750 www-data).
if [ -n "$groups" ]; then
	supp=""
	for g in $(printf '%s' "$groups" | tr ',' ' '); do
		if getent group "$g" >/dev/null 2>&1; then
			supp="$supp $g"
		else
			log "warning: group $g does not exist, skipped"
		fi
	done
	if [ -n "$supp" ]; then
		install -d -m 0755 "$DROPIN_DIR"
		printf '[Service]\nSupplementaryGroups=%s\n' "${supp# }" >"$DROPIN_DIR/groups.conf"
		log "agent gets read access via groups:$supp"
	fi
fi

# Read access to logs: systemd-journal for the system journal (auth logs),
# adm for /var/log on Debian/Ubuntu (nginx logs are 0640 www-data:adm).
# Read-only: the unit allows no writes outside /var/lib/copan. A drop-in of
# its own, so --groups (which rewrites groups.conf) can't drop them;
# SupplementaryGroups= lines add up.
log_groups=""
for g in systemd-journal adm; do
	if getent group "$g" >/dev/null 2>&1; then
		log_groups="$log_groups $g"
	fi
done
# Debian and Ubuntu also let adm read the journal.
if [ -n "$log_groups" ]; then
	install -d -m 0755 "$DROPIN_DIR"
	printf '[Service]\nSupplementaryGroups=%s\n' "${log_groups# }" >"$DROPIN_DIR/logs.conf"
	log "agent reads logs via groups:$log_groups"
else
	rm -f "$DROPIN_DIR/logs.conf"
	log "warning: no systemd-journal or adm group; auth logs will not be collected"
fi

# Same check the service will do: config valid, files readable as the service user.
if ! check=$(runuser -u "$USER_NAME" -- "$BIN" scan --config "$CONF" --no-packages 2>&1 >/dev/null); then
	die "config check failed: $check"
fi

# ---------------------------------------------------------------- systemd unit
# Kept identical to deploy/copan-agent.service (CI checks it).
cat >"$UNIT" <<'UNIT'
[Unit]
Description=Çopan monitoring agent
Documentation=https://github.com/copanhq/copan
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=copan
Group=copan
ExecStart=/usr/local/bin/copan-agent run --config /etc/copan/agent.yaml

# Crash or bad deploy: retry forever, slowly. The disk queue keeps data meanwhile.
Restart=always
RestartSec=10
# SIGTERM -> collectors stop, sender flushes for up to 10s.
TimeoutStopSec=20

# /var/lib/copan: token (rewritten on enrollment) and the disk queue.
StateDirectory=copan
StateDirectoryMode=0700
UMask=0077

# Read-only everywhere else. The agent reads nginx configs, lock files under
# /var/www, /srv, /opt and /home, /proc and /sys, and asks systemd over D-Bus
# about units; it writes nothing outside its state directory.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
# AF_UNIX: systemctl -> D-Bus; AF_NETLINK: interface addresses.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
# Blocked calls fail with EPERM instead of killing the agent (the Go runtime
# probes a few at startup, e.g. setrlimit).
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=

# A monitoring agent must never be the reason a server is slow.
Nice=10
IOSchedulingClass=idle
CPUQuota=20%
MemoryMax=256M
TasksMax=64

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$UNIT"

# Self-update: when the agent has staged a verified release, root installs it
# with the currently installed binary (docs/agent-updates.md).
# Kept identical to deploy/copan-agent-update.{path,service} (CI checks it).
cat >"$UPDATE_PATH_UNIT" <<'UPDATE_PATH'
[Unit]
Description=Çopan agent: install a staged self-update
Documentation=https://github.com/copanhq/copan/blob/main/docs/agent-updates.md

[Path]
# The agent (user copan) writes this after downloading and verifying a
# signed release; it can't replace its own binary, root does that.
PathExists=/var/lib/copan/update/ready
Unit=copan-agent-update.service

[Install]
WantedBy=paths.target
UPDATE_PATH
cat >"$UPDATE_UNIT" <<'UPDATE_UNIT'
[Unit]
Description=Çopan agent: install a staged self-update
Documentation=https://github.com/copanhq/copan/blob/main/docs/agent-updates.md
# Started by copan-agent-update.path; running it by hand is harmless
# (nothing staged: it exits).

[Service]
Type=oneshot
# The installed, root-owned binary verifies the release against the keys
# compiled into it, swaps it in (keeping copan-agent.prev), restarts the
# agent and rolls back if the new one doesn't report within 5 minutes.
ExecStart=/usr/local/bin/copan-agent install-update
# The 5 minute health wait, plus copying and restarts.
TimeoutStartSec=10min

# Root, but it only needs to write the binary's directory and the hand-over
# directory, and to ask systemd to restart copan-agent over D-Bus.
ProtectSystem=strict
ReadWritePaths=/usr/local/bin -/var/lib/copan/update
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
RestrictAddressFamilies=AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
# Root still needs DAC_OVERRIDE to read and clean up the copan user's 0700
# directory; nothing else.
CapabilityBoundingSet=CAP_DAC_OVERRIDE
UMask=0022
UPDATE_UNIT
chmod 0644 "$UPDATE_PATH_UNIT" "$UPDATE_UNIT"

if ! systemd_running; then
	log "installed $version; systemd is not running here, so the service was not started"
	exit 0
fi
systemctl daemon-reload

if [ "$start" -eq 0 ]; then
	log "installed $version; start with: systemctl enable --now copan-agent copan-agent-update.path"
	exit 0
fi

systemctl enable copan-agent.service >/dev/null 2>&1
systemctl enable --now copan-agent-update.path >/dev/null 2>&1
if [ "$upgrade" -eq 1 ]; then
	systemctl restart copan-agent.service
else
	systemctl start copan-agent.service
fi

# Give it a moment to fail on something obvious (bad token, unreachable server).
sleep 3
if systemctl is-active --quiet copan-agent.service; then
	log "copan-agent $version is running"
	journalctl -u copan-agent.service -n 5 --no-pager -o cat 2>/dev/null || true
else
	journalctl -u copan-agent.service -n 20 --no-pager -o cat 2>/dev/null || true
	die "copan-agent did not start; see: journalctl -u copan-agent"
fi
