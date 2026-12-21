#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

set -f
umask 077
RUN=/var/run/nagi
LIB=/usr/lib/nagi
token=$1
dns_bad=0 proxy_bad=0 proxy_fail_since=
dns=starting proxy=starting old=

probe_dns() {
	ucode "$LIB/service.uc" probe-dns >/dev/null 2>&1
}

probe_proxy() {
	# An upstream HTTPS response is meaningful only with a local transparent listener.
	grep -qE ':[Ff]21[Ee][[:space:]]+[0-9A-F:]+[[:space:]]+0A' /proc/net/tcp /proc/net/tcp6 2>/dev/null || return 1
	case "$("$LIB/connectivity.sh" international 2>/dev/null || true)" in
		2[0-9][0-9]' '*) return 0 ;;
	esac
	return 1
}

apply_leases() (
	flock -x 9 || exit 1
	[ "$(cat "$RUN/generation" 2>/dev/null)" = "$token" ] || exit 1
	local wanted_proxy="$proxy" reason=none
	if [ "$wanted_proxy" = healthy ] && ! nft list tables inet 2>/dev/null | grep -Fxq 'table inet fw4'; then
		wanted_proxy=degraded
		reason=firewall
	fi
	{
		echo 'flush set inet nagi dns_lease'
		echo 'flush set inet nagi proxy_lease'
		[ "$dns" = healthy ] && echo 'add element inet nagi dns_lease { 53 }'
		[ "$dns" = healthy ] && [ "$wanted_proxy" = healthy ] &&
			printf 'add element inet nagi proxy_lease { %s }\n' "$(cat "$RUN/lan.nft")"
	} | nft -f - 2>/dev/null || exit 1
	if [ "$wanted_proxy" = degraded ]; then
		: > "$RUN/proxy-degraded"
	else
		rm -f "$RUN/proxy-degraded"
	fi
	if [ "$dns" = healthy ] && [ "$old_dns" != healthy ]; then
		# SIGHUP drops only the native resolver's cache and reloads its hosts files.
		local pid
		for pid in $(pidof dnsmasq 2>/dev/null || true); do
			kill -HUP "$pid" 2>/dev/null || true
		done
	fi
	[ "$reason" != none ] || {
		if [ "$dns" = degraded ]; then reason=dns_probe
		elif [ "$wanted_proxy" = degraded ]; then reason=proxy_probe
		fi
	}
	printf '%s %s %s\n' "$dns" "$wanted_proxy" "$reason" > "$RUN/state.new" &&
		mv -f "$RUN/state.new" "$RUN/state"
) 9>"$RUN/lock"

while [ "$(cat "$RUN/generation" 2>/dev/null)" = "$token" ]; do
	old_dns="$dns"
	if probe_dns; then
		dns_bad=0
		dns=healthy
	else
		[ "$dns_bad" -lt 2 ] && dns_bad=$((dns_bad + 1))
		[ "$dns_bad" -ge 2 ] && dns=degraded
	fi
	if probe_proxy; then
		proxy_bad=0
		proxy_fail_since=
		proxy=healthy
	else
		read -r now _ </proc/uptime
		now="${now%%.*}"
		[ -n "$proxy_fail_since" ] || proxy_fail_since="$now"
		[ "$proxy_bad" -lt 5 ] && proxy_bad=$((proxy_bad + 1))
		[ "$proxy_bad" -ge 5 ] && [ "$((now - proxy_fail_since))" -ge 60 ] && proxy=degraded
	fi
	apply_leases || exit 1
	state="$(cat "$RUN/state")"
	if [ "$state" != "$old" ]; then
		logger -t nagi "Health: $state"
		old="$state"
	fi
	if [ "$dns" = healthy ] && [ "$proxy" = healthy ]; then
		sleep 6
	else
		sleep 2
	fi
done
