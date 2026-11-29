#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

case "$1" in
	domestic) set -- --noproxy '*' --url 'https://connect.rom.miui.com/generate_204' ;;
	international)
		config=/var/run/nagi/curl.conf
		[ -s "$config" ] || exit 1
		set -- --noproxy '' --config "$config"
		;;
	*) exit 2 ;;
esac

curl -q "$@" --proto '=https' --silent --max-time 5 --connect-timeout 3 \
	--max-filesize 65536 --output /dev/null --write-out '%{http_code} %{time_total}\n'
