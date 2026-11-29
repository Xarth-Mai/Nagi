#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

set -f
umask 077
RUN=/var/run/nagi
token=$1
dns_good=0 dns_bad=0 proxy_good=0 proxy_bad=0
dns=starting proxy=starting old= tick=0

query() {
	local answer
	answer="$(nslookup -timeout=3 -retry=1 -type=A "$1" "127.0.0.1:${2:-61984}" 2>/dev/null)" || return 1
	printf '%s\n' "$answer" | grep -Eq '^Address [0-9]*: [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$|^Address: [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' &&
		printf '%s\n' "$answer" | grep -q '^Name:'
}

probe() {
	# An upstream HTTPS response is meaningful only with a local transparent listener.
	grep -qE ':[Ff]21[Ee][[:space:]]+[0-9A-F:]+[[:space:]]+0A' /proc/net/tcp /proc/net/tcp6 2>/dev/null || return 1
	[ "$(curl -q --config "$RUN/curl.conf" --proto '=https' --noproxy '' --max-time 3 		--connect-timeout 2 --silent --output /dev/null --write-out '%{http_code}')" = 204 ]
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
	if [ "$dns" = healthy ] && [ "$old_dns" != healthy ]; then
		# SIGHUP drops only the native resolver's cache and reloads its hosts files.
		local pid
		for pid in $(pidof dnsmasq); do
			kill -HUP "$pid" 2>/dev/null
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

schedule_update() {
	[ "$(uci -q get nagi.rules.auto_update)" != 0 ] || return 0
	[ -s /usr/share/nagi/official-rules/url ] || [ -n "$(uci -q get nagi.rules.update_url)" ] || return 0
	local uptime due random
	read -r uptime _ </proc/uptime
	uptime="${uptime%%.*}"
	due="$(cat "$RUN/update-due" 2>/dev/null || echo 0)"
	random="$(od -An -N2 -tu2 /dev/urandom)"
	if [ "$due" -eq 0 ]; then
		printf '%s\n' "$((uptime + 900 + random % 3600))" >"$RUN/update-due"
	elif [ "$uptime" -ge "$due" ]; then
		printf '%s\n' "$((uptime + 604800 + random % 43200))" >"$RUN/update-due"
		/usr/lib/nagi/update.sh automatic </dev/null >/dev/null 2>&1 &
	fi
}

while [ "$(cat "$RUN/generation" 2>/dev/null)" = "$token" ]; do
	[ "$tick" -eq 0 ] && schedule_update
	tick=$(((tick + 1) % 60))
	old_dns="$dns"
	if query health.nagi.invalid && query www.baidu.com 61986; then
		dns_bad=0
		[ "$dns_good" -lt 2 ] && dns_good=$((dns_good + 1))
		[ "$dns_good" -ge 2 ] && dns=healthy
	else
		dns_good=0
		[ "$dns_bad" -lt 2 ] && dns_bad=$((dns_bad + 1))
		[ "$dns_bad" -ge 2 ] && dns=degraded
	fi
	if probe && query www.gstatic.com 61987; then
		proxy_bad=0
		[ "$proxy_good" -lt 2 ] && proxy_good=$((proxy_good + 1))
		[ "$proxy_good" -ge 2 ] && proxy=healthy
	else
		proxy_good=0
		[ "$proxy_bad" -lt 2 ] && proxy_bad=$((proxy_bad + 1))
		[ "$proxy_bad" -ge 2 ] && proxy=degraded
	fi
	apply_leases || exit 1
	state="$(cat "$RUN/state")"
	if [ "$state" != "$old" ]; then
		logger -t nagi "Health: $state"
		old="$state"
	fi
	sleep 6
done
