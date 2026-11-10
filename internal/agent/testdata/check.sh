#!/usr/bin/env bash
# Validates every fixture host with a real `nginx -t` in Docker.
# Certificates referenced by the configs are generated as throwaway
# self-signed files in a temp dir; nothing is written into testdata.
#
#   ./check.sh                 # all hosts
#   ./check.sh web-django      # one host
#   NGINX_IMAGE=nginx:1.24 ./check.sh
set -euo pipefail

cd "$(dirname "$0")"
image="${NGINX_IMAGE:-nginx:stable}"
hosts=("$@")
if [ ${#hosts[@]} -eq 0 ]; then
	for d in */etc/nginx; do hosts+=("${d%%/*}"); done
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=fixture" \
	-keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
openssl dhparam -dsaparam -out "$tmp/dh.pem" 2048 2>/dev/null

fail=0
for h in "${hosts[@]}"; do
	root="$tmp/$h"
	mkdir -p "$root"
	cp -R "$h/etc" "$root/"

	# Every ssl_certificate / ssl_certificate_key / ssl_dhparam path gets a dummy file.
	grep -rhoE '^\s*ssl_(certificate|certificate_key|dhparam)\s+[^;]+' "$h/etc" |
		awk '{print $1, $2}' | sort -u |
		while read -r directive path; do
			mkdir -p "$root$(dirname "$path")"
			case "$directive" in
			ssl_certificate) cp "$tmp/cert.pem" "$root$path" ;;
			ssl_certificate_key) cp "$tmp/key.pem" "$root$path" ;;
			ssl_dhparam) cp "$tmp/dh.pem" "$root$path" ;;
			esac
		done

	mounts=()
	for d in "$root"/etc/*/; do
		name="$(basename "$d")"
		mounts+=(-v "$d:/etc/$name:ro")
	done

	printf '== %s\n' "$h"
	# pipefail makes the pipeline fail when nginx -t does.
	if ! docker run --rm --entrypoint nginx "${mounts[@]}" "$image" -t 2>&1 | sed 's/^/   /'; then
		fail=1
		printf '   FAIL\n'
	fi
done
exit $fail
