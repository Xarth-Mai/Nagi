// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import { dnsPort, proxyPort, socksPort, mark, mask } from './config.uc';

const reserved4 = [
	'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
	'172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15',
	'198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3'
];
const reserved6 = ['::/96', '::ffff:0:0/96', 'fc00::/7', 'fe80::/10', 'ff00::/8', '2001:db8::/32'];

function set(name, kind, elements, options) {
	return 'set ' + name + ' { type ' + kind + '; ' + (options ?? '') +
		(length(elements) ? 'elements = { ' + join(', ', elements) + ' }; ' : '') + '}\n';
}

function firewall(cfg, network, nativeDns, rulesDir, serverIPs, nativeSources) {
	const wan = map(network.wan, (name) => sprintf('%J', name));
	let script = 'table inet nagi {\n';
	script += set('wan', 'ifname', wan);
	script += set('lan_lease', 'ifname', [], 'flags timeout; timeout 30s;');
	script += set('proxy_lease', 'ifname', [], 'flags timeout; timeout 30s;');
	script += set('dns_lease', 'inet_service', [], 'flags timeout; timeout 20s;');
	for (let key in keys(cfg.ports)) {
		const elements = map(cfg.ports[key], (r) => r[0] == r[1] ? '' + r[0] : r[0] + '-' + r[1]);
		script += set(key, 'inet_service', elements, 'flags interval;');
	}
	let bypass = '';
	for (let entry in [['ether', 'ether_addr'], ['ip', 'ipv4_addr'], ['ip6', 'ipv6_addr']]) {
		const family = entry[0], kind = entry[1];
		const addresses = keys(cfg.bypass[family]);
		if (!length(addresses))
			continue;
		const name = 'bypass_' + family;
		script += set(name, kind, addresses);
		bypass += `\t\tiifname @lan_lease ${family} saddr @${name} return\n`;
	}
	if (length(nativeSources))
		script += set('native_source4', 'ipv4_addr', nativeSources, 'flags interval; auto-merge;');
	const chinaLines = filter(split(fs.readfile(rulesDir + '/china-ip.txt') ?? '', '\n'), length);
	for (let ver in [4, 6]) {
		const kind = ver == 4 ? 'ipv4_addr' : 'ipv6_addr';
		const family = (address) => length(iptoarr(address)) == (ver == 4 ? 4 : 16);
		const cidrs = (key) => map(filter(cfg[key].ranges, (entry) => entry.family == ver), (entry) => entry.cidr);
		const china = filter(chinaLines, (line) => ver == 4 ? index(line, ':') < 0 : index(line, ':') >= 0);
		const interval = 'flags interval; auto-merge;';
		script += set('reserved' + ver, kind, ver == 4 ? reserved4 : reserved6, interval);
		script += set('upstream' + ver, kind, filter(serverIPs, family));
		script += set('native' + ver, kind, filter(nativeDns.addresses, family));
		script += set('direct' + ver, kind, cidrs('direct'), interval);
		script += set('proxy' + ver, kind, cidrs('proxy'), interval);
		script += set('china' + ver, kind, china, interval);
		// Keep domain_proxy IPs at least as long as SmartDNS serve-expired-ttl so glitches never leak cached targets direct.
		script += set('domain_direct' + ver, kind, [], 'flags timeout; timeout 600s; size 32768;');
		script += set('domain_proxy' + ver, kind, [], 'flags timeout; timeout 3600s; size 32768;');
	}
	// A link-local query must stay on its original interface even after DNAT.
	const scoped = map(nativeDns.scoped, (server) =>
		`\t\tmeta skuid ${nativeDns.uid} ip6 daddr ${server.address} oifname ${sprintf('%J', server.device)} meta l4proto { tcp, udp } th dport @dns_lease dnat ip6 to [${server.local}]:${dnsPort}\n`);
	const sourceBypass = length(nativeSources) ? '\t\tiifname @lan_lease ip saddr @native_source4 return\n' : '';
	const ctDirect = '0x4e470001';
	const ctProxy = '0x4e470002';
	const ctBlock = '0x4e470003';
	const directJump = 'ct mark set ' + ctDirect + ' return';
	const blockJump = 'ct mark set ' + ctBlock + ' return';
	// Check protocol and cached ct mark before FIB/set lookups; direct flows return to fw4 for HW flow offloading.
	script += `chain dns_output {
		type nat hook output priority -101; policy accept;
		meta skuid ${nativeDns.uid} ip daddr @native4 meta l4proto { tcp, udp } th dport @dns_lease redirect to :${dnsPort}
		meta skuid ${nativeDns.uid} ip6 daddr @native6 meta l4proto { tcp, udp } th dport @dns_lease redirect to :${dnsPort}
${join('', scoped)}	}
	chain shield {
		type filter hook input priority -10; policy accept;
		iifname != "lo" meta l4proto { tcp, udp } th dport ${dnsPort} drop
		iifname != "lo" meta mark & ${mask} != ${mark} meta l4proto { tcp, udp } th dport { ${proxyPort}, ${socksPort} } drop
	}
	chain capture {
		type filter hook prerouting priority -90; policy accept;
${bypass}${sourceBypass}		iifname @lan_lease ct direction original ct status != dnat meta l4proto { tcp, udp } jump eligible_entry
	}
	chain eligible_entry {
		meta mark & ${mask} != 0 return
		ct mark ${ctProxy} goto divert
		ct mark ${ctDirect} return
		ct mark ${ctBlock} return
		fib daddr oifname @wan goto eligible
	}
	chain eligible {
		ip daddr @reserved4 ${directJump}
		ip6 daddr @reserved6 ${directJump}
		ip daddr @upstream4 ${directJump}
		ip6 daddr @upstream6 ${directJump}
	`;
	if (!cfg.ipv6)
		script += 'meta nfproto ipv6 ' + directJump + '\n';
	// Reject blocked ports in forward so QUIC/TCP fall back immediately instead of stalling on drop timeouts.
	for (let proto in ['tcp', 'udp'])
		script += proto + ' dport @' + proto + '_block ' + blockJump + '\n';
	for (let proto in ['tcp', 'udp'])
		script += proto + ' dport != @' + proto + '_proxy ' + directJump + '\n';
	for (let entry in [
		['direct', directJump], ['proxy', 'goto divert'], ['domain_proxy', 'goto divert'],
		['domain_direct', directJump], ['china', directJump]
	]) {
		const name = entry[0], action = entry[1];
		script += 'ip daddr @' + name + '4 ' + action + '\n';
		script += 'ip6 daddr @' + name + '6 ' + action + '\n';
	}
	// Explicit proxy targets always divert above; only unmatched non-China traffic falls back when proxy_lease expires.
	return script + `iifname @proxy_lease goto divert
		${directJump}
	}
	chain block_forward {
		type filter hook forward priority -10; policy accept;
		ct mark != ${ctBlock} accept
		iifname != @lan_lease accept
		meta l4proto tcp reject with tcp reset
		reject
	}
	chain divert {
		meta l4proto { tcp, udp } ct mark set ${ctProxy} tproxy to :${proxyPort} meta mark set (meta mark & 0x0000ffff) | ${mark} accept
	}
}\n`;
}

export { firewall };
