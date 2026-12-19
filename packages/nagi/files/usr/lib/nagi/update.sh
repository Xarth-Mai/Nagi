#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

set -eu
umask 077
root=/etc/nagi/rules
run=/var/run/nagi
lib=/usr/lib/nagi
stage= incoming= pending= trial=
mkdir -p "$run"
chmod 700 "$run"
if [ "${1:-}" = schedule ]; then
	token="${2:-}"
	[ -n "$token" ] || exit 0
	# Wait for SmartDNS to listen before dropping dnsmasq's cache.
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		[ "$(cat "$run/generation" 2>/dev/null || true)" = "$token" ] || exit 0
		if grep -qE ':[Ff]220[[:space:]]+[0-9A-F:]+[[:space:]]+0A' /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
			for pid in $(pidof dnsmasq 2>/dev/null || true); do
				kill -HUP "$pid" 2>/dev/null || true
			done
			break
		fi
		sleep 1
	done
	while [ "$(cat "$run/generation" 2>/dev/null || true)" = "$token" ]; do
		if [ "$(uci -q get nagi.rules.auto_update || true)" != 0 ] &&
			{ [ -s /usr/share/nagi/official-rules/url ] || [ -n "$(uci -q get nagi.rules.update_url || true)" ]; }; then
			read -r uptime _ </proc/uptime
			uptime="${uptime%%.*}"
			due="$(cat "$run/update-due" 2>/dev/null || echo 0)"
			case "$due" in ''|*[!0-9]*) due=0 ;; esac
			random="$(od -An -N2 -tu2 /dev/urandom)"
			if [ "$due" -eq 0 ]; then
				printf '%s\n' "$((uptime + 900 + random % 3600))" >"$run/update-due.new" &&
					mv -f "$run/update-due.new" "$run/update-due"
			elif [ "$uptime" -ge "$due" ]; then
				printf '%s\n' "$((uptime + 604800 + random % 43200))" >"$run/update-due.new" &&
					mv -f "$run/update-due.new" "$run/update-due"
				"$lib/update.sh" automatic </dev/null >/dev/null 2>&1 &
			fi
		fi
		sleep 360
	done
	exit 0
fi
exec 8>"$run/update.lock"
flock -n 8 || exit 0

prune_rules() {
	local directory active live dir name
	[ -d "$root" ] || return 0
	directory="$(readlink -f "$root")" || return 0
	# A running instance can still use a different rule directory during rollback.
	active="$(readlink -f "$directory/current" 2>/dev/null || true)"
	live="$(cat "$run/rules-path" 2>/dev/null || true)"
	live="$(readlink -f "$live" 2>/dev/null || true)"
	for dir in "$directory"/[0-9a-f]* "$directory"/.incoming.????????; do
		[ -d "$dir" ] && [ ! -L "$dir" ] || continue
		[ "$dir" != "$active" ] && [ "$dir" != "$live" ] || continue
		name="${dir##*/}"
		case "$name" in
			.incoming.*)
				case "${name#.incoming.}" in *[!a-zA-Z0-9]*) continue ;; esac
				;;
			*[!0-9a-f]*) continue ;;
			*) [ "${#name}" = 16 ] && [ -f "$dir/manifest.json" ] || continue ;;
		esac
		rm -rf "$dir" || true
	done
}

prune_rules
[ "${1:-}" != prune ] || exit 0

report() {
	printf '%s\n' "$1" >"$run/update-status"
	pending=
	[ "$1" != checking ] || pending=1
	logger -t nagi "Rule update: $1"
}
fail() {
	report "$1"
	exit 1
}
cleanup() {
	local result=$?
	[ -z "$stage" ] || rm -rf "$stage" || true
	[ -z "$incoming" ] || rm -rf "$incoming" || true
	if [ "$result" != 0 ] && [ "$pending" ]; then
		if [ -z "$trial" ]; then
			report update_failed
		elif /etc/init.d/nagi restart && [ "$(cat "$run/lifecycle" 2>/dev/null || true)" = running ]; then
			prune_rules
			report rolled_back
		else
			report rollback_failed
		fi
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

source="$(ucode "$lib/update.uc" source "${1:-manual}")" || {
	rc=$?
	[ "$rc" -ne 3 ] || { [ "${1:-}" = automatic ] || report 'no_source'; exit 0; }
	fail invalid_source
}
url="${source% *}"
key="${source##* }"
[ -s "$key" ] || { report no_key; exit 1; }
report checking
stage="$(mktemp -d /tmp/nagi-update.XXXXXXXX)"
ucode "$lib/update.uc" proxy >"$stage/.proxy" 2>/dev/null || rm -f "$stage/.proxy"
fetch() {
	local name="$1" limit="$2"
	shift 2
	curl -q --proto '=https' --proto-redir '=https' --location --max-redirs 5 "$@" \
		--fail --silent --max-time 45 --connect-timeout 5 \
		--max-filesize "$limit" --output "$stage/$name" "$url/$name" && [ "$(wc -c <"$stage/$name")" -le "$limit" ]
}
download() {
	if [ -s "$stage/.proxy" ]; then
		fetch "$1" "$2" --noproxy '' --config "$stage/.proxy" && return 0
		rm -f "$stage/.proxy"
	fi
	fetch "$1" "$2" --noproxy '*' --proxy ''
}
download manifest.json 65536 && download manifest.sig 8192 || fail download_failed
usign -V -q -p "$key" -m "$stage/manifest.json" -x "$stage/manifest.sig" || fail signature_failed
active="$root/current"
[ -e "$active/manifest.json" ] || active=/usr/share/nagi/rules
if cmp -s "$active/manifest.json" "$stage/manifest.json"; then
	report current
	exit 0
fi
ucode "$lib/update.uc" list "$stage" >"$stage/files" || fail manifest_invalid
while read -r name size; do
	# curl requires a positive max-filesize for a hard limit, even for empty files.
	limit="$size"
	[ "$limit" -gt 0 ] || limit=1
	download "$name" "$limit" || fail download_failed
done <"$stage/files"
rm -f "$stage/.proxy"
version="$(ucode "$lib/update.uc" verify "$stage")" || fail content_invalid
rm -f "$stage/files"
mkdir -p "$root"
dest="$root/$version"
if [ -d "$dest" ]; then
	cmp -s "$dest/manifest.json" "$stage/manifest.json" || fail version_collision
else
	incoming="$(mktemp -d "$root/.incoming.XXXXXXXX")"
	cp "$stage"/* "$incoming/"
	mv -T "$incoming" "$dest"
	incoming=
fi
# Complete the candidate on persistent storage before atomically changing the relative symlink.
sync
if [ -f "$run/generation" ] && [ "$(uci -q get nagi.main.enabled || true)" = 1 ]; then
	# Keep the persistent pointer on the last good version during the runtime trial.
	trial=1
	success=0
	if NAGI_RULES_TRIAL="$dest" /etc/init.d/nagi restart &&
		[ "$(cat "$run/lifecycle" 2>/dev/null || true)" = running ] &&
		[ "$(jsonfilter -i "$run/meta.json" -e '@.rules')" = "$version" ]; then
		for _ in 1 2 3 4 5 6 7 8 9 10; do
			sleep 1
			[ "$(cat "$run/lifecycle" 2>/dev/null || true)" = running ] || break
			status="$(ubus call service list '{"name":"nagi"}' 2>/dev/null || true)"
			if [ "$(printf '%s\n' "$status" | jsonfilter -e '@.nagi.instances.outbound.running' 2>/dev/null || true)" = true ] &&
				[ "$(printf '%s\n' "$status" | jsonfilter -e '@.nagi.instances.dns.running' 2>/dev/null || true)" = true ] &&
				[ "$(printf '%s\n' "$status" | jsonfilter -e '@.nagi.instances.dns_selector.running' 2>/dev/null || true)" = true ] &&
				grep -qE ':[Ff]21[Ee][[:space:]]+[0-9A-F:]+[[:space:]]+0A' /proc/net/tcp /proc/net/tcp6 2>/dev/null &&
				grep -qE ':[Ff]220[[:space:]]+[0-9A-F:]+[[:space:]]+0A' /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
				success=1
				break
			fi
		done
	fi
	[ "$success" = 1 ] || exit 1
fi
tmp_link="$root/.next"
rm -f "$tmp_link"
ln -s "$version" "$tmp_link"
mv -Tf "$tmp_link" "$root/current"
trial=
sync
prune_rules
report updated
