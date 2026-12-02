#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Only run in a fresh, isolated, NIC-less ImmortalWrt x86 guest.
set -eu
[ "$(cat /sys/class/dmi/id/product_name)" = 'Standard PC (i440FX + PIIX, 1996)' ]
[ -f /nagi-disposable-test-guest ]
apk --repositories-file /dev/null add --allow-untrusted /nagi/deps/*.apk /nagi/app/*.apk
kmodloader
chmod 600 /etc/config/nagi
test "$(uci get nagi.main.enabled)" = 0
! nft list table inet nagi >/dev/null 2>&1
ubus list nagi
ubus call nagi status
echo 'APK install and initially disabled: PASS'

ip netns add client
ip netns add edge
ip link add nagil type veth peer name cl
ip link add nagiw type veth peer name eg
ip link add nagib type veth peer name bg
ip link set cl netns client
ip link set eg netns edge
ip link set bg netns edge
ip -n client link set lo up
ip netns exec client sysctl -qw net.ipv6.conf.cl.accept_ra=0
ip -n edge link set lo up
ip -n client addr add 172.29.1.2/24 dev cl
ip -n client addr add 172.29.1.66/24 dev cl
ip -n client addr add 172.29.1.77/24 dev cl
ip -n client -6 addr add 2001:db8:4444::2/64 dev cl nodad
ip -n client link set cl up
ip -n client route add default via 172.29.1.1
ip -n client -6 route add default via 2001:db8:4444::1
ip -n edge addr add 200.30.1.2/24 dev eg
ip -n edge addr add 200.30.1.3/24 dev eg
ip -n edge addr add 200.30.1.4/24 dev eg
ip -n edge -6 addr add 2001:470:4444::2/64 dev eg nodad
ip -n edge -6 addr add fe80::53/64 dev eg nodad
ip -n edge addr add 172.30.177.2/30 dev bg
ip -n edge link set eg up
ip -n edge link set bg up
ip -n edge route add default via 200.30.1.1
ip -n edge route add 172.29.1.77/32 via 172.30.177.1
ip -n edge -6 route add default via 2001:470:4444::1
uci batch <<'UCI'
set network.lan.device=nagil
set network.lan.ipaddr=172.29.1.1
set network.lan.netmask=255.255.255.0
set network.lan.ip6addr=2001:db8:4444::1/64
set network.lan.ip6assign=64
set network.nagi_test_lan=device
set network.nagi_test_lan.name=nagil
set network.nagi_test_lan.ipv6=1
set network.wan=interface
set network.wan.device=nagiw
set network.wan.proto=static
set network.wan.ipaddr=200.30.1.1
set network.wan.netmask=255.255.255.0
set network.wan.ip6addr=2001:470:4444::1/64
set network.wan.ip6prefix=2001:db8:5678::/56
set network.wan.dns=fe80::53
set network.nagi_backup=interface
set network.nagi_backup.device=nagib
set network.nagi_backup.proto=static
set network.nagi_backup.ipaddr=172.30.177.1/30
add_list firewall.@zone[1].network=nagi_backup
set firewall.@defaults[0].flow_offloading=0
set firewall.@defaults[0].flow_offloading_hw=0
set firewall.@zone[1].masq=0
commit network
commit firewall
UCI
/etc/init.d/network reload
sleep 3
/etc/init.d/firewall restart
ip -4 route add default via 200.30.1.2 dev nagiw table 166
ip -4 route add default via 172.30.177.2 dev nagib table 177
ip -4 rule add priority 1000 from 172.29.1.66 lookup 166
ip -4 rule add priority 1001 from 172.29.1.77 iif nagil lookup 177 protocol static
ip -4 -j rule show >/tmp/nagi-native-rules4.json
# Keep the stock dnsmasq config and use the resolver file produced by netifd.
grep -Fx 'nameserver fe80::53%nagiw' /tmp/resolv.conf.d/resolv.conf.auto
/etc/init.d/dnsmasq restart
ip -6 rule show | grep -E '^4200000000:.*iif nagil unreachable$'
ip -6 rule show | grep -E '^420[0-9]+:.*iif nagil failed_policy$'
ip -6 -j rule show >/tmp/nagi-native-rules.json

for protocol in tcp udp; do
	for address in 200.30.1.4 2001:470:4444::2; do
		ip netns exec edge ucode /nagi/socket-fixture.uc serve "$protocol" "$address" 8082 &
	done
done
cat > /tmp/nagi-fixture-ssserver.json <<'JSON'
{"server":"200.30.1.2","server_port":8081,"method":"chacha20-ietf-poly1305","password":"fixture-secret","mode":"tcp_and_udp"}
JSON
cat > /tmp/nagi-fixture-socks.json <<'JSON'
{"server":"200.30.1.2","server_port":8081,"method":"chacha20-ietf-poly1305","password":"fixture-secret","mode":"tcp_and_udp","local_address":"200.30.1.2","local_port":8083}
JSON
if [ -x /nagi/https-fixture ]; then
	printf '\n200.30.1.2 www.gstatic.com\n' >> /etc/hosts
fi
ip netns exec edge ssserver -c /tmp/nagi-fixture-ssserver.json &
ip netns exec edge sslocal -c /tmp/nagi-fixture-socks.json &
sleep 1
if [ -x /nagi/https-fixture ]; then
	mkdir -p /nagi/rules
	cat /nagi/fixture-cert.pem >> /etc/ssl/certs/ca-certificates.crt
	ip netns exec edge /nagi/https-fixture /nagi/fixture-cert.pem /nagi/fixture-key.pem /nagi/rules &
	ip netns exec edge ucode /nagi/socket-fixture.uc serve dns fe80::53%eg 53 &
	uci -q delete nagi.dns.foreign
	uci add_list nagi.dns.foreign=https://200.30.1.3/dns-query
	uci set nagi.dns.probe_url=https://200.30.1.2/generate_204
	uci commit nagi
	ip netns exec client nslookup -timeout=3 -retry=1 -type=A native-before-nagi.example 172.29.1.1 | grep '200.30.1.3'
fi

missing_core() (
	mv /usr/bin/hev-socks5-tproxy /tmp/nagi-no-hev
	trap 'mv /tmp/nagi-no-hev /usr/bin/hev-socks5-tproxy' EXIT
	uci batch <<'UCI'
set nagi.main.enabled=1
set nagi.main.outbound=socks5
set nagi.main.server=200.30.1.2
set nagi.main.port=8083
commit nagi
UCI
	/etc/init.d/nagi start || true
	grep -F 'Install hev-socks5-tproxy first' /var/run/nagi/status-reason
	if nft list table inet nagi >/dev/null 2>&1; then exit 1; fi
	test "$(uci get nagi.main.server)" = 200.30.1.2
	echo 'Missing outbound core: native network and settings preserved'
)
missing_core

custom_rule() (
	ip -6 rule add priority 11981 from 2001:db8:4444::/64 iif nagil lookup main
	trap 'ip -6 rule del priority 11981 from 2001:db8:4444::/64 iif nagil lookup main' EXIT
	/etc/init.d/nagi start || true
	grep -Fx 'Custom source or interface policy routing requires native routing' /var/run/nagi/status-reason
	if nft list table inet nagi >/dev/null 2>&1; then exit 1; fi
	ip -6 rule show | grep -E '^11981:.*iif nagil lookup main$'
	echo 'Custom interface policy: Nagi stayed inactive and preserved native rules'
)
custom_rule

uci add_list nagi.rules.bypass_device=invalid-device-address
if /etc/init.d/nagi validate; then exit 1; fi
/etc/init.d/nagi start || true
grep -Fx 'Invalid LAN device MAC or IP address' /var/run/nagi/status-reason
if nft list table inet nagi >/dev/null 2>&1; then exit 1; fi
uci revert nagi.rules.bypass_device
echo 'Invalid device bypass address: native network preserved'

limited() {
	"$@" &
	local child=$! timer rc=0
	( sleep 5; kill "$child" 2>/dev/null ) >/dev/null 2>&1 &
	timer=$!
	wait "$child" || rc=$?
	kill "$timer" 2>/dev/null || true
	return "$rc"
}
check() {
	local protocol="$1" address="$2" expect="$3" source="${4:-}" got
	got="$(limited ip netns exec client ucode /nagi/socket-fixture.uc client "$protocol" "$address" 8082 "$source")"
	printf '%s %s peer=%s expected=%s\n' "$protocol" "$address" "$got" "$expect"
	[ "$got" = "$expect" ]
}
core() {
	mode="$1"
	uci batch <<UCI
set nagi.main.enabled=1
set nagi.main.outbound=$mode
set nagi.main.server=200.30.1.2
set nagi.main.port=$2
commit nagi
UCI
	[ "$mode" != ss ] || uci set nagi.main.password=fixture-secret
	uci commit nagi
	/etc/init.d/nagi restart
	sleep 2
	if [ -x /nagi/https-fixture ]; then
		for count in $(seq 1 20); do
			case "$(cat /var/run/nagi/state 2>/dev/null || true)" in
				'healthy healthy '*) break ;;
			esac
			sleep 2
		done
		test "$(cat /var/run/nagi/state)" = 'healthy healthy none'
		ubus call nagi status
		if [ "$mode" = ss ]; then
			ucode /usr/lib/nagi/update.uc proxy | grep -Fx 'proxy = "socks5h://127.0.0.1:61983"'
		fi
		grep -F 'server fe80::53%nagiw -bootstrap-dns' /var/run/nagi/smartdns.conf
		nft list chain inet nagi dns_output | grep -F 'oifname "nagiw"' | grep -F 'dnat ip6'
		ubus call nagi test '{"target":"domestic"}' | jsonfilter -e '@.ok' | grep -Fx true
		ubus call nagi test '{"target":"international"}' | jsonfilter -e '@.ok' | grep -Fx true
		# dnsmasq answers reserved .test names locally.
		ip netns exec client nslookup -timeout=3 -retry=1 -type=A "unknown-$mode.nagi-probe.net" 172.29.1.1 | grep '200.30.1.2'
		echo "$mode automatic DNS and proxy health: PASS"
	fi
	cat /var/run/nagi/status-reason
	test "$(cat /var/run/nagi/status-reason)" = starting
	cat /proc/net/tcp6 | grep ':F21E '
	# Ensure the generated rules use only the authorized LAN; add a one-shot test lease.
	health_pid="$(ubus call service list '{"name":"nagi"}' | jsonfilter -e '@.nagi.instances.health.pid')"
	[ -n "$health_pid" ]
	kill -STOP "$health_pid"
	nft flush set inet nagi proxy_lease
	nft add element inet nagi proxy_lease '{ "nagil" timeout 12s }'
	for protocol in tcp udp; do
		check "$protocol" 200.30.1.4 200.30.1.2
		check "$protocol" 2001:470:4444::2 2001:470:4444::2
		check "$protocol" 200.30.1.4 172.29.1.66 172.29.1.66
		check "$protocol" 200.30.1.4 172.29.1.77 172.29.1.77
	done
	ip -4 route get 200.30.1.4 from 172.29.1.66 iif nagil | grep 'via 200.30.1.2 dev nagiw table 166'
	ip -4 route get 200.30.1.4 from 172.29.1.77 iif nagil | grep 'via 172.30.177.2 dev nagib table 177'
	echo 'Pinned IPv4 clients kept their own WAN routes while other clients were proxied'
	sleep 13
	check tcp 200.30.1.4 172.29.1.2
	check udp 2001:470:4444::2 2001:db8:4444::2
	kill -CONT "$health_pid"
	/etc/init.d/nagi stop
	! nft list table inet nagi >/dev/null 2>&1
	! ip -4 rule show | grep -q '^11982:'
	ip -4 -j rule show | cmp - /tmp/nagi-native-rules4.json
	ip -6 -j rule show | cmp - /tmp/nagi-native-rules.json
	printf '%s data path and teardown: PASS\n' "$mode"
}
core ss 8081
uci delete nagi.main.password
uci set 'firewall.@defaults[0].flow_offloading=1'
uci commit firewall
/etc/init.d/firewall restart
nft list flowtables | grep -q 'flowtable '
core socks5 8083
if [ -x /nagi/https-fixture ]; then
	/etc/init.d/nagi start
	for count in $(seq 1 20); do
		[ "$(cat /var/run/nagi/state 2>/dev/null || true)" = 'healthy healthy none' ] && break
		sleep 2
	done
	test "$(cat /var/run/nagi/state)" = 'healthy healthy none'
	selector_pid="$(ubus call service list '{"name":"nagi"}' | jsonfilter -e '@.nagi.instances.dns_selector.pid')"
	kill -STOP "$selector_pid"
	trap 'kill -CONT "$selector_pid" 2>/dev/null || true' EXIT
	for count in $(seq 1 20); do
		grep -q '^degraded ' /var/run/nagi/state && break
		sleep 2
	done
	grep -q '^degraded ' /var/run/nagi/state
	ip netns exec client nslookup -timeout=3 -retry=1 -type=A selector-frozen.nagi-probe.net 172.29.1.1 | grep '200.30.1.3'
	kill -CONT "$selector_pid"
	trap - EXIT
	for count in $(seq 1 20); do
		[ "$(cat /var/run/nagi/state)" = 'healthy healthy none' ] && break
		sleep 2
	done
	test "$(cat /var/run/nagi/state)" = 'healthy healthy none'
	echo 'DNS selector stalled: native DNS recovered and Nagi resumed'
	dns_pid="$(ubus call service list '{"name":"nagi"}' | jsonfilter -e '@.nagi.instances.dns.pid')"
	health_pid="$(ubus call service list '{"name":"nagi"}' | jsonfilter -e '@.nagi.instances.health.pid')"
	kill -STOP "$health_pid" "$dns_pid"
	sleep 21
	ip netns exec client nslookup -timeout=3 -retry=1 -type=A native.example 172.29.1.1 | grep '200.30.1.3'
	kill -CONT "$dns_pid" "$health_pid"
	echo 'SmartDNS and supervisor stalled: native DNS recovered'
	mkdir -p /etc/nagi
	usign -G -p /etc/nagi/rules.pub -s /tmp/rules-fixture.key
	usign -S -s /tmp/rules-fixture.key -m /nagi/rules/manifest.json -x /nagi/rules/manifest.sig
	uci set nagi.rules.update_url=https://200.30.1.2/rules
	uci commit nagi
	/etc/init.d/nagi update
	test "$(cat /var/run/nagi/update-status)" = updated
	version="$(jsonfilter -i /nagi/rules/manifest.json -e '@.version')"
	test "$(readlink /etc/nagi/rules/current)" = "$version"
	test "$(ubus call nagi status | jsonfilter -e '@.rules')" = "$version"
	echo "Signed rule update: $version loaded and active"
	/etc/init.d/nagi stop
	test "$(uci get nagi.main.enabled)" = 1
	mv /etc/nagi/rules/current /tmp/nagi-fixture-current
	nft -f - <<'NFT'
table inet update_fixture {
  chain output {
    type filter hook output priority 0; policy accept;
    ip daddr 200.30.1.2 tcp dport 443 reject with tcp reset
  }
}
NFT
	uci set nagi.main.port=1
	uci commit nagi
	if /etc/init.d/nagi update; then exit 1; fi
	test "$(cat /var/run/nagi/update-status)" = download_failed
	uci set nagi.main.port=8083
	uci commit nagi
	/etc/init.d/nagi update
	test "$(cat /var/run/nagi/update-status)" = updated
	test "$(readlink /etc/nagi/rules/current)" = "$version"
	test "$(ubus call nagi status | jsonfilter -e '@.rules')" = "$version"
	test ! -e /var/run/nagi/generation
	test ! -e /etc/nagi/rules/current/.proxy
	echo 'Saved SOCKS5 downloaded and verified signed rules while Nagi was stopped and direct HTTPS was blocked'
	printf 'bad signature\n' >/nagi/rules/manifest.sig
	if /etc/init.d/nagi update; then exit 1; fi
	test "$(cat /var/run/nagi/update-status)" = signature_failed
	test "$(readlink /etc/nagi/rules/current)" = "$version"
	echo 'Invalid signature: previous rules preserved'
	nft delete table inet update_fixture
	usign -S -s /tmp/rules-fixture.key -m /nagi/rules/manifest.json -x /nagi/rules/manifest.sig
	uci set nagi.main.port=1
	uci commit nagi
	/etc/init.d/nagi update
	test "$(cat /var/run/nagi/update-status)" = current
	echo 'Unreachable SOCKS5 fell back to direct HTTPS and verified the current rules'
fi
/etc/init.d/nagi stop
apk --repositories-file /dev/null del luci-i18n-nagi-zh-cn luci-app-nagi nagi nagi-rules
! nft list table inet nagi >/dev/null 2>&1
echo 'APK uninstall: PASS'
