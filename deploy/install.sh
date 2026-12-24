#!/bin/sh
# Installs copan-agent from the Çopan apt repository on this server.
# Afterwards it upgrades itself: copan-agent-update.timer looks for a new
# version every hour (docs/agent-releases.md).
#
# First install (token from the dashboard: "Add server"):
#   curl -fsSL https://monitor.company.tm/install.sh | sudo sh -s -- \
#     --server https://monitor.company.tm --enroll enroll_XXXXXXXX
#
# Run again without options, it upgrades now and keeps config, token and
# channel. It also moves agents installed before the apt package over to it.
#
# Options:
#   --server URL      copan-server URL; written to agent.yaml on first install
#   --enroll TOKEN    one-time enrollment token; ignored if a token exists
#   --groups LIST     extra groups for read access to app dirs, e.g. www-data,deploy
#   --channel NAME    stable (default), or canary: gets new versions first
#   --no-start        install, but don't start the service
#   --uninstall       remove the package and repository (keeps config and data)
#   --purge           with --uninstall: also remove /etc/copan, /var/lib/copan and the user
set -eu

BIN=/usr/bin/copan-agent
CONF_DIR=/etc/copan
CONF=$CONF_DIR/agent.yaml
STATE_DIR=/var/lib/copan
TOKEN=$STATE_DIR/token
SOURCES=/etc/apt/sources.list.d/copan-agent.sources
KEYRING=/usr/share/keyrings/copan-agent.gpg
DROPIN_DIR=/etc/systemd/system/copan-agent.service.d
USER_NAME=copan

server=""
enroll=""
groups=""
channel=""
start=1
uninstall=0
purge=0

usage() {
	cat <<'USAGE'
Install or upgrade copan-agent from the Copan apt repository.

First install (token from the dashboard: "Add server"):
  curl -fsSL https://monitor.company.tm/install.sh | sudo sh -s -- \
    --server https://monitor.company.tm --enroll enroll_XXXXXXXX
Upgrade now (keeps config, token and channel):
  curl -fsSL https://monitor.company.tm/install.sh | sudo sh

  --server URL      copan-server URL; written to agent.yaml on first install
  --enroll TOKEN    one-time enrollment token; ignored if a token exists
  --groups LIST     extra groups for read access to app dirs, e.g. www-data,deploy
  --channel NAME    stable (default), or canary: gets new versions first
  --no-start        install, but don't start the service
  --uninstall       remove the package and repository (keeps config and data)
  --purge           with --uninstall: also remove /etc/copan, /var/lib/copan and the user
USAGE
}

log() { printf 'copan: %s\n' "$*"; }
die() { printf 'copan: error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
	--server) server=${2:?--server needs a URL}; shift 2 ;;
	--enroll) enroll=${2:?--enroll needs a token}; shift 2 ;;
	--groups) groups=${2:?--groups needs a list}; shift 2 ;;
	--channel) channel=${2:?--channel needs a name}; shift 2 ;;
	--no-start) start=0; shift ;;
	--uninstall) uninstall=1; shift ;;
	--purge) purge=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option: $1 (see --help)" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
command -v apt-get >/dev/null 2>&1 || die "apt is required (Ubuntu or Debian)"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
systemd_running() { [ -d /run/systemd/system ]; }

# Never prompt, and never let needrestart touch other services.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1

# Installs from before the apt package: a binary in /usr/local/bin, units in
# /etc/systemd/system (which would win over the package's) and the old updater.
remove_legacy() {
	[ -e /usr/local/bin/copan-agent ] || [ -e /etc/systemd/system/copan-agent.service ] || return 0
	log "removing the previous, non-apt install"
	if systemd_running; then
		systemctl disable --now copan-agent-update.path 2>/dev/null || true
		systemctl disable --now copan-agent.service 2>/dev/null || true
	fi
	rm -f /etc/systemd/system/copan-agent.service \
		/etc/systemd/system/copan-agent-update.path /etc/systemd/system/copan-agent-update.service \
		/usr/local/bin/copan-agent /usr/local/bin/copan-agent.prev \
		"$DROPIN_DIR/logs.conf" "$CONF_DIR/release-keys"
	rm -rf "$STATE_DIR/update"
	if systemd_running; then
		systemctl daemon-reload
	fi
}

# ---------------------------------------------------------------- uninstall
if [ "$uninstall" -eq 1 ]; then
	remove_legacy
	action=remove
	[ "$purge" -eq 0 ] || action=purge
	if dpkg-query -W copan-agent >/dev/null 2>&1; then
		apt-get "$action" -q -y copan-agent
	fi
	rm -f "$SOURCES"
	if [ "$purge" -eq 1 ]; then
		# The package's purge does this too; here for installs without it.
		rm -rf "$CONF_DIR" "$STATE_DIR" "$DROPIN_DIR"
		if getent passwd "$USER_NAME" >/dev/null; then
			userdel "$USER_NAME" 2>/dev/null || true
		fi
		log "removed copan-agent, its config, data and user"
	else
		log "removed copan-agent; kept $CONF_DIR and $STATE_DIR (use --purge to delete them)"
	fi
	exit 0
fi

# ---------------------------------------------------------------- checks
arch=$(dpkg --print-architecture)
case "$arch" in
amd64 | arm64) ;;
*) die "unsupported architecture: $arch" ;;
esac
command -v curl >/dev/null 2>&1 || die "curl is required"
# Older systemd doesn't know @system-service in the unit's SystemCallFilter
# and would block every system call the agent makes.
systemd_version=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
[ "${systemd_version:-0}" -ge 239 ] || die "systemd 239 or newer is required (Ubuntu 20.04 or later)"

if [ ! -f "$CONF" ]; then
	[ -n "$server" ] || die "first install needs --server https://your-copan-server"
	if [ ! -s "$TOKEN" ] && [ -z "$enroll" ]; then
		die "first install needs --enroll <token> (dashboard: Add server)"
	fi
fi
if [ -z "$server" ]; then
	server=$(sed -n 's/^server_url:[[:space:]]*\([^[:space:]#]*\).*/\1/p' "$CONF" | head -n 1)
	[ -n "$server" ] || die "cannot read server_url from $CONF; pass --server"
fi
server=${server%/}
case "$server" in
https://*) ;;
http://127.0.0.1* | http://localhost* | http://\[::1\]*) ;;
*) die "--server must be an https:// URL" ;;
esac
case "$enroll" in
"" | enroll_*) ;;
*) die "--enroll expects a token starting with enroll_" ;;
esac
if [ -z "$channel" ] && [ -f "$SOURCES" ]; then
	channel=$(sed -n 's/^Suites:[[:space:]]*//p' "$SOURCES")
fi
channel=${channel:-stable}
case "$channel" in
stable | canary) ;;
*) die "--channel must be stable or canary" ;;
esac

# ---------------------------------------------------------------- package
# This script is trusted to name the signing key, once: from here on apt
# accepts only what that key signed, whatever the server hands out.
tmp=$(mktemp -d)
new_sources=0
cleanup() {
	rm -rf "$tmp"
	# A repository that never worked must not break the host's apt-get update.
	[ "$new_sources" -eq 0 ] || rm -f "$SOURCES"
}
trap cleanup EXIT

curl -fsSL --retry 3 -o "$tmp/keyring.gpg" "$server/apt/copan-agent.gpg" || die "download failed: $server/apt/copan-agent.gpg"
install -d -m 0755 "${KEYRING%/*}"
install -m 0644 -o root -g root "$tmp/keyring.gpg" "$KEYRING"

[ -f "$SOURCES" ] || new_sources=1
cat >"$tmp/sources" <<EOF
# Written by install.sh. Suites: stable, or canary to get new versions first.
Types: deb
URIs: $server/apt
Suites: $channel
Components: main
Architectures: $arch
Signed-By: $KEYRING
EOF
install -m 0644 -o root -g root "$tmp/sources" "$SOURCES"

log "installing copan-agent from $server/apt ($channel)"
apt-get update -q -o Dir::Etc::sourcelist="$SOURCES" -o Dir::Etc::sourceparts=- \
	-o APT::Get::List-Cleanup=0 -o APT::Update::Error-Mode=any || die "cannot read the repository at $server/apt"
apt-get install -q -y -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 copan-agent ||
	die "apt could not install copan-agent"
new_sources=0
version=$("$BIN" version)
remove_legacy

# ---------------------------------------------------------------- config
if [ ! -f "$CONF" ]; then
	(umask 027 && cat >"$CONF" <<EOF
# copan-agent configuration. Sites are discovered from nginx; list one here
# only to override discovery. Reference: deploy/agent.yaml in the copan repo.
server_url: $server
token_file: $TOKEN
queue_dir: $STATE_DIR/queue
EOF
	)
	chown root:"$USER_NAME" "$CONF"
	chmod 0640 "$CONF"
	log "wrote $CONF"
fi

if [ ! -s "$TOKEN" ]; then
	[ -n "$enroll" ] || die "no token in $TOKEN; pass --enroll <token> (dashboard: Add server)"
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

# Same check the service will do: config valid, files readable as the service user.
if ! check=$(runuser -u "$USER_NAME" -- "$BIN" scan --config "$CONF" --no-packages 2>&1 >/dev/null); then
	die "config check failed: $check"
fi

# ---------------------------------------------------------------- start
if ! systemd_running; then
	log "installed $version; systemd is not running here, so the service was not started"
	exit 0
fi
systemctl daemon-reload
if [ "$start" -eq 0 ]; then
	systemctl stop copan-agent.service
	log "installed $version; start with: systemctl enable --now copan-agent"
	exit 0
fi
# reenable: a previous install's link pointed at its own unit file.
systemctl reenable --quiet copan-agent.service
systemctl restart copan-agent.service

# Give it a moment to fail on something obvious (bad token, unreachable server).
sleep 3
if systemctl is-active --quiet copan-agent.service; then
	log "copan-agent $version is running"
	journalctl -u copan-agent.service -n 5 --no-pager -o cat 2>/dev/null || true
else
	journalctl -u copan-agent.service -n 20 --no-pager -o cat 2>/dev/null || true
	die "copan-agent did not start; see: journalctl -u copan-agent"
fi
