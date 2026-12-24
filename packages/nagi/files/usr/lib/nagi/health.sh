#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

set -f
umask 077
RUN=/var/run/nagi
LIB=/usr/lib/nagi
token=$1
dns_bad=0 dns_fail_since= dns_recover_at=0
proxy_bad=0 proxy_fail_since= proxy_next_at=0
dns=starting proxy=starting old=

uptime_now() {
	local now _
	read -r now _ </proc/uptime
	printf '%s\n' "${now%%.*}"
}

probe_dns() {
	ucode "$LIB/probe.uc" probe-dns >/dev/null 2>&1
}

probe_proxy() {
	# An upstream HTTPS response is meaningful only with a local transparent listener.
	grep -qE ':[Ff]21[Ee][[:space:]]+[0-9A-F:]+[[:space:]]+0A' /proc/net/tcp /proc/net/tcp6 2>/dev/null || return 1
	case "$("$LIB/connectivity.sh" international 2>/dev/null || true)" in
		2[0-9][0-9]' '*) return 0 ;;
	esac
	return 1
}

recover_dns() {
	local pids pid alive=
	[ "$(cat "$RUN/generation" 2>/dev/null)" = "$token" ] || return 0
	pids="$(ucode "$LIB/probe.uc" dns-pids 2>/dev/null || true)"
	[ -n "$pids" ] || return 0
	logger -t nagi "Health: DNS probe stalled, restarting DNS workers"
	for pid in $pids; do
		kill -TERM "$pid" 2>/dev/null || true
	done
	sleep 2
	[ "$(cat "$RUN/generation" 2>/dev/null)" = "$token" ] || return 0
	for pid in $pids; do
		kill -0 "$pid" 2>/dev/null && alive="$alive $pid"
	done
	for pid in $alive; do
		kill -KILL "$pid" 2>/dev/null || true
	done
}

apply_leases() (
	flock -x 9 || exit 1
	[ "$(cat "$RUN/generation" 2>/dev/null)" = "$token" ] || exit 1
	local wanted_proxy="$proxy" reason=none fw4_ok=1 lan
	if ! nft list tables inet 2>/dev/null | grep -Fxq 'table inet fw4'; then
		fw4_ok=0
		wanted_proxy=degraded
		reason=firewall
	fi
	lan="$(cat "$RUN/lan.nft")"
	{
		echo 'flush set inet nagi dns_lease'
		echo 'flush set inet nagi lan_lease'
		echo 'flush set inet nagi proxy_lease'
		[ "$dns" = healthy ] && echo 'add element inet nagi dns_lease { 53 }'
		# Keep lan_lease active regardless of proxy health so explicit proxy targets never leak direct.
		[ "$fw4_ok" = 1 ] && printf 'add element inet nagi lan_lease { %s }\n' "$lan"
		[ "$fw4_ok" = 1 ] && [ "$dns" = healthy ] && [ "$wanted_proxy" = healthy ] &&
			printf 'add element inet nagi proxy_lease { %s }\n' "$lan"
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
	dns_ok=0
	probe_dns && dns_ok=1
	now="$(uptime_now)"
	start_at="$now"
	if [ "$dns_ok" = 1 ]; then
		dns_bad=0
		dns_fail_since=
		dns=healthy
	else
		[ -n "$dns_fail_since" ] || dns_fail_since="$now"
		dns_bad=$((dns_bad + 1))
		# SmartDNS takes a few seconds to load rule sets on startup; keep fast failover once healthy.
		if [ "$dns" = starting ]; then
			[ "$dns_bad" -ge 6 ] && dns=degraded
		elif [ "$dns_bad" -ge 2 ]; then
			dns=degraded
		fi
		# Recover from silent SmartDNS event-loop deadlocks (e.g. upstream #2502) where procd sees the PID alive.
		if [ "$dns" = degraded ] && [ "$((now - dns_fail_since))" -ge 30 ] &&
			{ [ "$dns_recover_at" -eq 0 ] || [ "$((now - dns_recover_at))" -ge 120 ]; }; then
			dns_recover_at="$now"
			recover_dns
		fi
	fi
	# Renew leases immediately after probe_dns so a slow proxy HTTPS probe never starves dns_lease.
	apply_leases || exit 1
	old_dns="$dns"
	state="$(cat "$RUN/state")"
	if [ "$state" != "$old" ]; then
		logger -t nagi "Health: $state"
		old="$state"
	fi
	if [ "$proxy_next_at" -eq 0 ] || [ "$now" -ge "$proxy_next_at" ]; then
		if probe_proxy; then
			proxy_bad=0
			proxy_fail_since=
			proxy=healthy
			proxy_next_at=$((now + 20))
		else
			[ -n "$proxy_fail_since" ] || proxy_fail_since="$now"
			[ "$proxy_bad" -lt 3 ] && proxy_bad=$((proxy_bad + 1))
			[ "$proxy_bad" -ge 3 ] && [ "$((now - proxy_fail_since))" -ge 10 ] && proxy=degraded
			proxy_next_at=$((now + 5))
		fi
		apply_leases || exit 1
		state="$(cat "$RUN/state")"
		if [ "$state" != "$old" ]; then
			logger -t nagi "Health: $state"
			old="$state"
		fi
	fi
	if [ "$dns" = healthy ] && [ "$proxy" = healthy ]; then
		interval=6
	else
		interval=2
	fi
	end_at="$(uptime_now)"
	delay=$((interval - (end_at - start_at)))
	[ "$delay" -ge 1 ] || delay=1
	sleep "$delay"
done
