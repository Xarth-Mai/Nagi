#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

set -f
umask 077
RUN=/var/run/nagi
LIB=/usr/lib/nagi
token=$1
mode=${2:-network}
sleep_pid=

cleanup() {
	[ -n "$sleep_pid" ] && kill "$sleep_pid" 2>/dev/null
	exit 0
}
trap cleanup TERM INT HUP

uptime_now() {
	local now _
	read -r now _ </proc/uptime
	printf '%s\n' "${now%%.*}"
}

backoff() {
	local since now elapsed
	now="$(uptime_now)"
	since="$(cat "$RUN/wait-since" 2>/dev/null || true)"
	case "$since" in
		''|*[!0-9]*) since="$now" ;;
	esac
	elapsed=$((now - since))
	[ "$elapsed" -ge 0 ] || elapsed=0
	if [ "$elapsed" -lt 30 ]; then
		echo 3
	elif [ "$elapsed" -lt 120 ]; then
		echo 10
	else
		echo 30
	fi
}

wait_sleep() {
	sleep "$1" &
	sleep_pid=$!
	wait "$sleep_pid" 2>/dev/null || true
	sleep_pid=
}

notify_ready() {
	ubus call service event '{"type":"nagi.network_ready","data":{}}' >/dev/null 2>&1 || true
}

first=1
while [ "$(cat "$RUN/wait-token" 2>/dev/null)" = "$token" ]; do
	if [ "$first" = 1 ] && [ "$mode" = dns ]; then
		first=0
		wait_sleep "$(backoff)"
		[ "$(cat "$RUN/wait-token" 2>/dev/null)" = "$token" ] || break
	fi
	first=0
	rc=0
	ucode "$LIB/service.uc" network-ready >/dev/null 2>&1 || rc=$?
	if [ "$rc" != 10 ]; then
		notify_ready
	fi
	wait_sleep "$(backoff)"
done
