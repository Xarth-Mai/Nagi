// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

export const run = '/var/run/nagi';
export const baseRules = '/usr/share/nagi/rules';
export const currentRules = '/etc/nagi/rules/current';
export const officialRules = '/usr/share/nagi/official-rules';
export const proxyPort = 61982;
export const socksPort = 61983;
export const dnsPort = 61984;
export const selectDnsPort = 61985;
export const directDnsPort = 61986;
export const foreignDnsPort = 61987;
export const mark = '0x4e470000';
export const mask = '0xffff0000';
export const routeTable = 61982;
export const routePriority = 11982;
export const defaultCipher = 'chacha20-ietf-poly1305';
export const defaultDomestic = ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query'];
export const defaultForeign = ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'];
export const EX_RUNTIME = 1;
export const EX_TRANSIENT = 10;
export const EX_TRANSIENT_DNS = 11;
export const EX_CONFIG = 12;
export const EX_DEPENDENCY = 13;

let lastErrorCode = EX_RUNTIME;

function resetError() {
	lastErrorCode = EX_RUNTIME;
}

function errorCode() {
	return lastErrorCode;
}

function validRuleManifest(manifest) {
	return manifest?.format == 1 && match(manifest.version, /^[a-f0-9]{16}$/) &&
		(manifest.release_version == null || (type(manifest.release_version) == 'string' &&
			match(manifest.release_version, /^[0-9]{4}\.(0[1-9]|1[0-2])\.(0[1-9]|[12][0-9]|3[01])[a-z]?$/)));
}

// Clap builds the advertised cipher list from the features of the installed core.
function cipherMethods() {
	const binary = '/usr/bin/sslocal';
	if (!fs.access(binary, 'x'))
		return [];
	const help = fs.popen('LC_ALL=C ' + binary + ' --help 2>/dev/null');
	const result = help?.read('all') ?? '';
	if (help?.close() != 0)
		return [];
	const option = index(result, '--encrypt-method');
	if (option < 0)
		return [];
	const fields = split(substr(result, option), '[possible values:', 2);
	const list = split(fields[1] ?? '', ']', 2);
	return filter(map(split(list[0], ','), (method) => trim(method)), (method) => match(method, /^[a-z0-9-]+$/));
}

function validKey(method, password) {
	if (!match(method, /^2022-/))
		return true;
	const aes = match(method, /^2022-blake3-aes-/);
	const keys = aes ? split(password, ':') : [password];
	const size = method == '2022-blake3-aes-128-gcm' ? 16 : 32;
	for (let key in keys) {
		if (!match(key, /^[A-Za-z0-9+/]+={0,2}$/))
			return false;
		let padded = key;
		while (length(padded) % 4)
			padded += '=';
		const decoded = b64dec(padded);
		if (length(decoded) != size || b64enc(decoded) != padded)
			return false;
	}
	return true;
}

function ruleSource(uci) {
	const url = uci.get('nagi', 'rules', 'update_url');
	if (url)
		return { url, key: '/etc/nagi/rules.pub' };
	const official = trim(fs.readfile(officialRules + '/url') ?? '');
	return { url: official, key: officialRules + '/rules.pub' };
}

function require(ok, message, code) {
	if (!ok) {
		lastErrorCode = code ?? EX_CONFIG;
		die(message);
	}
}

function readCommand(command, code) {
	const file = fs.popen(command + ' 2>/dev/null');
	let result = file?.read('all');
	require(file?.close() == 0, 'Required system query failed', code ?? EX_RUNTIME);
	return result;
}

function urlEncode(text) {
	return replace(text, /[^A-Za-z0-9_.~-]/g, (ch) => {
		let bytes = '';
		for (let i = 0; i < length(ch); i++)
			bytes += sprintf('%%%02X', ord(ch, i));
		return bytes;
	});
}

function socksAuthority(mode, server, port, username, password) {
	if (mode == 'ss')
		return '127.0.0.1:' + socksPort;
	const host = index(server, ':') >= 0 ? '[' + server + ']' : server;
	const auth = username ? urlEncode(username) + ':' + urlEncode(password) + '@' : '';
	return auth + host + ':' + port;
}

function validSocksCredentials(username, password) {
	return !username == !password && !match(username, /[[:cntrl:]]/) && !match(password, /[[:cntrl:]]/) &&
		length(username) <= 127 && length(password) <= 127;
}

function items(value) {
	return type(value) == 'array' ? value : value ? [value] : [];
}

// Compile untrusted UCI values into canonical, disjoint port ranges.
function portRanges(values, name) {
	let ranges = [];
	for (let value in items(values)) {
		const fields = type(value) == 'string' && match(value, /^([0-9]{1,5})(-([0-9]{1,5}))?$/);
		require(fields, 'Invalid port or port range: ' + name);
		const start = +fields[1], end = +(fields[3] || fields[1]);
		require(start >= 1 && end <= 65535 && start <= end, 'Invalid port or port range: ' + name);
		push(ranges, [start, end]);
	}
	ranges = sort(ranges, (a, b) => a[0] - b[0]);
	let merged = [];
	for (let range in ranges) {
		const last = merged[-1];
		if (last && range[0] <= last[1] + 1)
			last[1] = max(last[1], range[1]);
		else
			push(merged, range);
	}
	return merged;
}

function portPolicy(rules) {
	const presets = {
		tcp_proxy: { common: ['22', '80', '443', '465', '587', '993', '995', '8080', '8443'], all: ['1-65535'] },
		udp_proxy: { dns: ['53'], all: ['1-65535'] },
		tcp_block: { none: [] },
		udp_block: { quic: ['443'], none: [] }
	};
	const defaults = { tcp_proxy: 'common', udp_proxy: 'dns', tcp_block: 'none', udp_block: 'quic' };
	const ports = {};
	for (let key in keys(presets)) {
		const mode = rules[key + '_mode'] ?? defaults[key];
		require(type(mode) == 'string' && (mode == 'custom' || mode in keys(presets[key])),
			'Invalid port strategy: ' + key);
		// Validate saved custom lists even when another preset is selected.
		const custom = portRanges(rules[key + '_ports'], key);
		ports[key] = mode == 'custom' ? custom : portRanges(presets[key][mode], key);
	}
	// Blocks have priority; remove blocked intervals from the effective proxy ranges.
	for (let proto in ['tcp', 'udp']) {
		const key = proto + '_proxy';
		let effective = [];
		for (let range in ports[key]) {
			let start = range[0];
			for (let block in ports[proto + '_block']) {
				if (block[1] < start)
					continue;
				if (block[0] > range[1])
					break;
				if (block[0] > start)
					push(effective, [start, block[0] - 1]);
				start = max(start, block[1] + 1);
				if (start > range[1])
					break;
			}
			if (start <= range[1])
				push(effective, [start, range[1]]);
		}
		ports[key] = effective;
	}
	return ports;
}

function ip(value) {
	if (type(value) != 'string' || !match(value, /^[0-9a-fA-F:.]+$/))
		return null;
	const bytes = iptoarr(value);
	return bytes ? arrtoip(bytes) : null;
}

function domain(value) {
	let name = lc(replace(value ?? '', /\.$/, ''));
	require(length(name) <= 253 && index(name, '.') >= 0 &&
		!match(name, /\.[0-9]+$/), 'Expected a DNS name (use ASCII/Punycode)');
	for (let label in split(name, '.'))
		require(match(label, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/),
			'Expected a DNS name (use ASCII/Punycode)');
	return name;
}

function endpoint(value) {
	const entry = match(value ?? '', /^(https:\/\/)(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(\/[a-zA-Z0-9_./-]+)$/);
	require(entry, 'DNS endpoint must be an HTTPS URL without credentials or query string');
	const host = substr(entry[2], 0, 1) == '[' ? substr(entry[2], 1, length(entry[2]) - 2) : entry[2];
	if (!ip(host))
		domain(host);
	return value;
}

function option(section, name, fallback) {
	require(section[name] == null || section[name] == '0' || section[name] == '1', 'Invalid boolean option: ' + name);
	return (section[name] ?? fallback) == '1';
}

function policy(values, allowIps) {
	let domains = {}, ranges = [];
	for (let value in items(values)) {
		const fields = split(value, '/');
		const host = fields[0], prefix = fields[1], extra = fields[2];
		const address = ip(host);
		if (address) {
			require(allowIps && extra == null && (prefix == null || match(prefix, /^[0-9]{1,3}$/)), 'Invalid IP exception');
			const family = length(iptoarr(address)) == 4 ? 4 : 6;
			const bits = family == 4 ? 32 : 128;
			const width = prefix == null ? bits : +prefix;
			require(width > 0 && width <= bits, 'Invalid CIDR prefix');
			const bytes = iptoarr(address);
			for (let i = 0; i < length(bytes); i++) {
				const keep = width - i * 8;
				bytes[i] = keep >= 8 ? bytes[i] : keep <= 0 ? 0 : bytes[i] & (255 << (8 - keep));
			}
			push(ranges, { family, bytes, width, cidr: arrtoip(bytes) + '/' + width });
		} else {
			domains[domain(value)] = true;
		}
	}
	return { domains, ranges };
}

function intersect(a, b) {
	if (a.family != b.family)
		return false;
	for (let i = 0, limit = min(a.width, b.width); limit > 0; i++, limit -= 8)
		if ((a.bytes[i] ^ b.bytes[i]) & (limit >= 8 ? 255 : 255 << (8 - limit)))
			return false;
	return true;
}

function within(name, suffix) {
	return name == suffix || substr(name, -length(suffix) - 1) == '.' + suffix;
}

function settings(uci) {
	const main = uci.get_all('nagi', 'main') ?? {};
	if (!option(main, 'enabled', '0'))
		return null;

	const port = main.port ?? '';
	require(match(port, /^[0-9]{1,5}$/) && +port >= 1 && +port <= 65535, 'Invalid outbound port');
	const server = ip(main.server) ?? domain(main.server);
	const mode = main.outbound;
	require(mode == 'ss' || mode == 'socks5', 'Choose Shadowsocks or SOCKS5');
	const method = main.method || defaultCipher;
	const noEncryption = method == 'none' || method == 'plain';
	const password = mode == 'ss' && noEncryption ? '' : main.password ?? '';
	const username = main.username ?? '';
	require(!match(password, /[[:cntrl:]]/) && length(password) <= 512, 'Invalid outbound password');
	if (mode == 'ss') {
		require(fs.access('/usr/bin/sslocal', 'x'), 'Install shadowsocks-rust-sslocal first', EX_DEPENDENCY);
		require(method in cipherMethods(), 'Shadowsocks encryption method is unsupported by the installed core');
		require(noEncryption || password, 'Shadowsocks password is required');
		require(validKey(method, password), 'Shadowsocks AEAD-2022 requires a valid Base64 key');
	} else {
		require(fs.access('/usr/bin/hev-socks5-tproxy', 'x'), 'Install hev-socks5-tproxy first', EX_DEPENDENCY);
		require(validSocksCredentials(username, password), 'SOCKS5 authentication requires both credentials (up to 127 bytes each)');
	}
	const dns = uci.get_all('nagi', 'dns') ?? {};
	const rules = uci.get_all('nagi', 'rules') ?? {};
	const ports = portPolicy(rules);
	const domestic = map(items(dns.domestic ?? defaultDomestic), endpoint);
	const foreign = map(items(dns.foreign ?? defaultForeign), endpoint);
	const probeUrl = endpoint(dns.probe_url || 'https://cp.cloudflare.com/generate_204');
	require(length(domestic) >= 1 && length(domestic) <= 3 && length(foreign) >= 1 && length(foreign) <= 3,
		'Configure one to three HTTPS resolvers per group');
	const bypass = { ether: {}, ip: {}, ip6: {} };
	for (let value in items(rules.bypass_device)) {
		const address = ip(value);
		if (address) {
			const family = length(iptoarr(address)) == 4 ? 'ip' : 'ip6';
			bypass[family][address] = true;
		} else {
			require(type(value) == 'string' && match(value, /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/),
				'Invalid LAN device MAC or IP address');
			bypass.ether[lc(value)] = true;
		}
	}
	const direct = policy(rules.direct, true), proxy = policy(rules.proxy, true), allow = policy(rules.allow, false);
	for (let a in direct.ranges)
		for (let b in proxy.ranges)
			require(!intersect(a, b), 'Direct and proxy CIDRs overlap');
	for (let a in keys(direct.domains))
		for (let b in keys(proxy.domains))
			require(!within(a, b) && !within(b, a), 'Direct and proxy domains overlap');
	const lan = items(main.lan_interfaces);
	require(length(lan) >= 1 && length(lan) <= 8, 'Select one to eight trusted LAN networks');
	for (let name in lan)
		require(match(name, /^[a-zA-Z0-9_]+$/), 'Invalid LAN network name');
	return {
		mode, server, port: +port, password, username, method, lan, domestic, foreign, probeUrl, direct, proxy, allow, bypass,
		ports, tcp: !!length(ports.tcp_proxy), udp: !!length(ports.udp_proxy), ipv6: option(main, 'ipv6', '1'),
		ads: option(main, 'ads', '1'), privacy: option(main, 'privacy', '1')
	};
}

function safeNetwork(uci, selected) {
	let defaults = {}, zones = {}, forwarding = [], unsafe = false;
	uci.foreach('firewall', null, (s) => {
		if (s.enabled == '0')
			return;
		switch (s['.type']) {
		case 'defaults':
			defaults = s;
			break;
		case 'zone':
			zones[s.name] = s;
			break;
		case 'forwarding':
			push(forwarding, s);
			break;
		case 'rule':
			// WAN input and ICMP do not change eligible LAN-to-WAN TCP/UDP traffic.
			if ((s.dest == 'wan' || s.dest == '*') && s.src != 'wan' &&
				(!s.proto || length(filter(split(join(' ', items(s.proto)), ' '), (p) => !match(p, /^(icmp|icmpv6|ipv6-icmp|58|1)$/)))))
				unsafe = true;
			break;
		case 'include':
			unsafe = true;
			break;
		}
	});
	require(!unsafe, 'Custom firewall policies require native routing');
	const wan = zones.wan;
	require(wan && length(items(wan.network)) && !wan.device && !wan.subnet,
		'Expected a WAN zone with explicit logical networks');
	for (let network in items(wan.network))
		require(match(network, /^[a-zA-Z0-9_]+$/), 'Unsupported WAN network name');
	for (let network in selected) {
		const matches = filter(values(zones), (z) => network in items(z.network));
		require(length(matches) == 1, 'Selected network must belong to exactly one firewall zone');
		const zone = matches[0];
		require(zone.name != 'wan' && (zone.input ?? defaults.input) == 'ACCEPT' &&
			!zone.device && !zone.subnet && !zone.family &&
			length(filter(forwarding, (f) => f.src == zone.name && f.dest == 'wan')) == 1,
			'Selected LAN requires an unrestricted forwarding policy to WAN');
	}
	const rpc = connect();
	require(rpc, 'Network service is not ready', EX_TRANSIENT);
	let ingress = {}, egress = {};
	function device(network) {
		const status = rpc.call('network.interface.' + network, 'status');
		const name = status?.l3_device;
		require(!name || match(name, /^[a-zA-Z0-9_.-]{1,15}$/), 'Unsupported interface device name');
		return status?.up ? name : null;
	}
	for (let network in items(wan.network)) {
		const name = device(network);
		if (name)
			egress[name] = true;
	}
	require(length(keys(egress)), 'WAN device is not ready', EX_TRANSIENT);
	for (let network in selected) {
		const name = device(network);
		require(name, 'LAN device is not ready', EX_TRANSIENT);
		require(!egress[name], 'LAN device overlaps WAN', EX_CONFIG);
		ingress[name] = true;
	}
	rpc.disconnect();
	return { lan: sort(keys(ingress)), wan: sort(keys(egress)) };
}

function linkLocal6(address) {
	return address && match(address, /^fe[89ab][0-9a-f]:/);
}

function nativeDns(uci) {
	let configs = [];
	uci.foreach('dhcp', 'dnsmasq', (s) => { if (s.disabled != '1') push(configs, s); });
	require(length(configs) == 1, 'Nagi needs one active dnsmasq instance');
	const cfg = configs[0];
	require(!cfg.confdir && !cfg.serversfile && !cfg.queryport && !cfg.port &&
		!cfg.addnmount && index(cfg.resolvfile ?? '', ' ') < 0, 'Unsupported custom dnsmasq forwarding configuration');
	const user = match(fs.readfile('/etc/passwd') ?? '', /(^|\n)dnsmasq:[^:]*:([0-9]+):/);
	require(user, 'Cannot identify the dnsmasq service account');
	const upstream = {}, scoped = {}, conditional = {};
	for (let entry in items(cfg.server)) {
		const parts = split(entry, '/');
		const address = ip(parts[-1]);
		if (parts[0] == '') {
			const host = ip(split(parts[-1], /[#@%]/)[0]);
			if (host)
				conditional[host] = true;
			continue;
		}
		require(address, 'Global dnsmasq server must use a literal IP and port 53');
		upstream[address] = true;
	}
	if (cfg.noresolv != '1') {
		const servers = fs.readfile(cfg.resolvfile ?? '/tmp/resolv.conf.d/resolv.conf.auto') ?? '';
		for (let line in split(servers, '\n')) {
			const entry = match(trim(line), /^nameserver[ \t]+([^ \t#]+)/);
			if (entry) {
				const parts = split(entry[1], '%');
				const address = ip(parts[0]), device = parts[1];
				require(address, 'Native DNS nameserver must use a literal IP address');
				if (device == null) {
					upstream[address] = true;
					continue;
				}
				require(length(parts) == 2 && linkLocal6(address) && match(device, /^[a-zA-Z0-9_.-]{1,15}$/),
					'Native DNS scope must name the link-local IPv6 server interface');
				scoped[address + '%' + device] = { address, device };
			}
		}
	}
	const addresses = sort(keys(upstream)), scopedServers = map(sort(keys(scoped)), (key) => scoped[key]);
	const invalid = filter(addresses, (address) =>
		conditional[address] || linkLocal6(address) || match(address, /^(127\.|::1$|169\.254\.)/));
	const conflicts = filter(scopedServers, (server) => conditional[server.address]);
	const count = length(addresses) + length(scopedServers);
	require(!length(invalid) && !length(conflicts) && count <= 16,
		'Native DNS must have distinct global servers, separate from conditional forwarding');
	if (count == 0)
		require(false, cfg.noresolv != '1' ? 'Native DNS servers are not ready'
			: 'Native DNS must have distinct global servers, separate from conditional forwarding',
			cfg.noresolv != '1' ? EX_TRANSIENT : EX_CONFIG);
	if (length(scopedServers)) {
		const links = {};
		for (let link in json(readCommand('ip -6 -j address show scope link')))
			links[link.ifname] = map(filter(link.addr_info, (a) => !a.tentative && !a.dadfailed), (a) => ip(a.local));
		for (let server in scopedServers) {
			const local = filter(links[server.device] ?? [], linkLocal6);
			require(length(local), 'Native DNS interface IPv6 link-local address is not ready', EX_TRANSIENT);
			require(!(server.address in local), 'Native DNS interface needs a distinct local IPv6 link-local address');
			server.local = local[0];
		}
	}
	return { uid: +user[2], addresses, scoped: scopedServers };
}

export { require, resetError, errorCode, readCommand, items, option, portPolicy, ip, domain, within, settings, safeNetwork, nativeDns, cipherMethods, validKey, ruleSource, validRuleManifest,
	socksAuthority, validSocksCredentials };
