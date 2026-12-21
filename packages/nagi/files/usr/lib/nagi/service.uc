// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import * as socket from 'socket';
import { cursor } from 'uci';
import {
	run, baseRules, currentRules, proxyPort, socksPort, dnsPort, selectDnsPort, directDnsPort, foreignDnsPort, ip, within, require,
	resetError, errorCode, items, option, settings, safeNetwork, nativeDns, readCommand, mark, mask, routeTable, routePriority,
	validRuleManifest, socksAuthority, EX_RUNTIME, EX_TRANSIENT_DNS
} from './config.uc';
import { firewall } from './firewall.uc';

const uci = cursor();

function lines(path) {
	return filter(split(fs.readfile(path) ?? '', '\n'), length);
}

function bareDomain(entry) {
	return (substr(entry, 0, 2) == '-.' || substr(entry, 0, 2) == '*.') ? substr(entry, 2) : entry;
}

function coveredBy(entry, parents) {
	if (!length(parents))
		return false;
	const name = bareDomain(entry);
	for (let parent in parents)
		if (within(name, parent))
			return true;
	return false;
}

function filterRuleFile(src, dst, excluded) {
	if (!length(excluded))
		return { path: src, count: countLines(src) };
	const reader = fs.open(src, 'r');
	if (!reader)
		require(false, 'Cannot prepare filtered rules', EX_RUNTIME);
	const writer = fs.open(dst, 'w');
	if (!writer) {
		reader.close();
		require(false, 'Cannot prepare filtered rules', EX_RUNTIME);
	}
	let count = 0, line;
	while ((line = reader.read('line')) != null) {
		const value = trim(line);
		if (!value || coveredBy(value, excluded))
			continue;
		writer.write(value + '\n');
		count++;
	}
	reader.close();
	writer.close();
	return { path: dst, count };
}

function countLines(path) {
	const file = fs.open(path, 'r');
	if (!file)
		return 0;
	let count = 0, line;
	while ((line = file.read('line')) != null)
		if (trim(line))
			count++;
	file.close();
	return count;
}

function countChinaRanges(rulesPath) {
	const file = fs.open(rulesPath + '/china-ip.txt', 'r');
	if (!file)
		return { 'china-ipv4': 0, 'china-ipv6': 0 };
	let v4 = 0, v6 = 0, line;
	while ((line = file.read('line')) != null) {
		const value = trim(line);
		if (!value)
			continue;
		if (index(value, ':') >= 0)
			v6++;
		else
			v4++;
	}
	file.close();
	return { 'china-ipv4': v4, 'china-ipv6': v6 };
}

function listener(cfg, server) {
	// TCP remains available for the existing health check even with no eligible TCP ports.
	const mode = cfg.udp ? 'tcp_and_udp' : 'tcp_only';
	if (cfg.mode == 'ss') {
		const object = {
			server, server_port: cfg.port, password: cfg.password, method: cfg.method, mode,
			fast_open: cfg.method != 'none' && cfg.method != 'plain',
			locals: [
				{ local_address: '::', local_port: proxyPort, protocol: 'redir', mode, tcp_redir: 'tproxy', udp_redir: 'tproxy' },
				{ local_address: '127.0.0.1', local_port: socksPort, protocol: 'socks', mode: 'tcp_only' }
			]
		};
		fs.writefile(run + '/core.json', sprintf('%J\n', object));
	} else {
		let config = `main:
  workers: 1
socks5:
  port: ${cfg.port}
  address: ${sprintf('%J', server)}
  udp: 'udp'
  tcp-fastopen: true
`;
		if (cfg.username)
			config += '  username: ' + sprintf('%J', cfg.username) + '\n  password: ' + sprintf('%J', cfg.password) + '\n';
		config += `tcp:
  port: ${proxyPort}
  address: '::'
`;
		if (cfg.udp)
			config += `udp:
  port: ${proxyPort}
  address: '::'
`;
		fs.writefile(run + '/core.yaml', config);
	}
}

function dnsConfig(cfg, native, server, rulesPath) {
	const socks = socksAuthority(cfg.mode, server, cfg.port, cfg.username, cfg.password);
	const proxy = 'socks5://' + socks;
	const curl = sprintf('proxy = %J\nurl = %J\n', 'socks5h://' + socks, cfg.probeUrl);
	fs.writefile(run + '/curl.conf', curl);

	const isolated = '-no-rule-nameserver -no-rule-addr -no-rule-ipset -no-speed-check';
	let config = `bind 127.0.0.1:${dnsPort}
bind-tcp 127.0.0.1:${dnsPort}
bind [::1]:${dnsPort}
bind-tcp [::1]:${dnsPort}
bind 127.0.0.1:${directDnsPort} -group direct ${isolated}
bind 127.0.0.1:${foreignDnsPort} -group foreign ${isolated}
server 127.0.0.1:${selectDnsPort}
cache-size 4096
cache-persist no
audit-enable no
log-file /dev/null
log-level error
dualstack-ip-selection no
prefetch-domain no
serve-expired no
rr-ttl-max 60
rr-ttl-min 0
speed-check-mode none
nftset-timeout yes
ca-file /etc/ssl/certs/ca-certificates.crt
proxy-server ${proxy} -name outbound
`;
	for (let server in native.addresses)
		config += 'server ' + server + ' -bootstrap-dns -exclude-default-group\n';
	const scopedListeners = {};
	for (let server in native.scoped) {
		config += `server ${server.address}%${server.device} -bootstrap-dns -exclude-default-group\n`;
		scopedListeners[`[${server.local}%${server.device}]:${dnsPort}`] = true;
	}
	for (let listener in keys(scopedListeners))
		config += `bind ${listener}\nbind-tcp ${listener}\n`;
	for (let server in cfg.domestic)
		config += 'server-https ' + server + ' -group direct -exclude-default-group\n';
	for (let server in cfg.foreign)
		config += 'server-https ' + server + ' -proxy outbound -group foreign -exclude-default-group\n';

	const toIP = (tag) => '#4:inet#nagi#domain_' + tag + '4,#6:inet#nagi#domain_' + tag + '6';
	const domestic = ' -nameserver direct -speed-check-mode ping,tcp:443 -nftset ' + toIP('direct');
	const foreign = ' -nameserver foreign -speed-check-mode none -nftset ' + toIP('proxy');
	const userDirect = keys(cfg.direct.domains);
	const userProxy = keys(cfg.proxy.domains);
	const userBlock = keys(cfg.block.domains);
	const userRouting = [...userDirect, ...userProxy];
	const directSet = filterRuleFile(rulesPath + '/direct-list.txt', run + '/direct-list.txt', userRouting);
	const proxySet = filterRuleFile(rulesPath + '/proxy-list.txt', run + '/proxy-list.txt', userRouting);
	const blockSet = cfg.adblock
		? filterRuleFile(rulesPath + '/block-list.txt', run + '/block-list.txt', userRouting)
		: { path: null, count: 0 };

	config += 'domain-set -name direct -file ' + directSet.path + '\n';
	config += 'domain-set -name proxy -file ' + proxySet.path + '\n';
	config += 'domain-rules /domain-set:direct/' + domestic + '\n';
	config += 'domain-rules /domain-set:proxy/' + foreign + '\n';
	if (cfg.adblock) {
		config += 'domain-set -name block -file ' + blockSet.path + '\n';
		config += 'address /domain-set:block/#\n';
	}
	// Built-in blocks under userRouting are filtered above; only emit -address - when overriding a user block parent
	// because SmartDNS ORs DOMAIN_FLAG_ADDR_IGN across ancestors and would otherwise silence child user blocks.
	for (let name in userBlock)
		config += 'address /' + name + '/#\n';
	for (let name in userDirect)
		config += 'domain-rules /' + name + '/' + (coveredBy(name, userBlock) ? ' -address -' : '') + domestic + '\n';
	for (let name in userProxy)
		config += 'domain-rules /' + name + '/' + (coveredBy(name, userBlock) ? ' -address -' : '') + foreign + '\n';
	if (!ip(cfg.server))
		config += 'address /' + cfg.server + '/-\n';
	config += 'domain-rules /health.nagi.invalid/ -nameserver default -address - -no-cache\n';
	fs.writefile(run + '/smartdns.conf', config);
	const chinaCounts = countChinaRanges(rulesPath);
	return {
		'china-ipv4': chinaCounts['china-ipv4'],
		'china-ipv6': chinaCounts['china-ipv6'],
		direct: directSet.count + length(userDirect) + length(cfg.direct.ranges),
		proxy: proxySet.count + length(userProxy) + length(cfg.proxy.ranges),
		block: blockSet.count + length(userBlock)
	};
}

function portsFree() {
	let occupied = false;
	const ports = map([proxyPort, socksPort, dnsPort, selectDnsPort, directDnsPort, foreignDnsPort],
		(p) => sprintf('%04X', p));
	for (let file in ['/proc/net/tcp', '/proc/net/tcp6', '/proc/net/udp', '/proc/net/udp6']) {
		for (let line in lines(file)) {
			const port = match(line, /^\s*\d+:\s+[0-9A-F]+:([0-9A-F]{4})\s+[0-9A-F:]+\s+([0-9A-F]{2})\s/);
			if (port && port[2] != '06' && port[1] in ports)
				occupied = true;
		}
	}
	require(!occupied, 'A Nagi listener port is already in use', EX_RUNTIME);
}

function netifdFallback(rule) {
	// These IPv6 rejects are evaluated after the normal routing tables.
	const priority = 4200000000;
	const fields = ['priority', 'src', 'srclen', 'iif', 'action'];
	if (!match(rule.iif ?? '', /^[a-zA-Z0-9_.-]{1,15}$/) || length(filter(keys(rule), (key) => !(key in fields))))
		return false;
	if (+rule.action == 7) // RTN_UNREACHABLE
		return rule.priority == priority && index(rule.src ?? '', ':') >= 0 && ip(rule.src) && rule.srclen > 0 && rule.srclen <= 128;
	if (+rule.action != 12 || rule.src != 'all' || rule.srclen != null || rule.priority <= priority) // RTN_FAILED_POLICY
		return false;
	const ifindex = +trim(fs.readfile('/sys/class/net/' + rule.iif + '/ifindex') ?? '');
	return ifindex > 0 && rule.priority == priority + ifindex;
}

function sourcePolicy4(rule) {
	const address = ip(rule.src);
	const prefix = rule.srclen ?? 32;
	const fields = ['priority', 'src', 'srclen', 'table', 'iif', 'protocol'];
	if (!address || length(iptoarr(address)) != 4 || prefix < 1 || prefix > 32 ||
		!match('' + rule.table, /^[1-9][0-9]*$/) || length(filter(keys(rule), (key) => !(key in fields))))
		return null;
	return address + '/' + prefix;
}

function isOwnRule(rule) {
	return +rule.priority == routePriority && +rule.table == routeTable &&
		rule.fwmark != null && int(rule.fwmark, 16) == int(mark, 16) &&
		rule.fwmask != null && int(rule.fwmask, 16) == int(mask, 16);
}

function routeExclusions(ignoreOwn) {
	const nativeSources = {};
	for (let family in ['-4', '-6']) {
		const rules = json(readCommand('ip ' + family + ' -j -N rule show'));
		for (let rule in rules) {
			if (ignoreOwn && isOwnRule(rule))
				continue;
			require(+rule.priority != routePriority && +rule.table != routeTable, 'Nagi policy-routing priority or table is already in use');
			const source = family == '-4' ? sourcePolicy4(rule) : null;
			if (source) {
				nativeSources[source] = true;
				continue;
			}
			require(((rule.src == null || rule.src == 'all') && !rule.iif && !rule.oif &&
				rule.ipproto == null && rule.sport == null && rule.dport == null && rule.uidrange == null) ||
				(family == '-6' && netifdFallback(rule)),
				'Custom source or interface policy routing requires native routing');
			if (rule.fwmark != null) {
				const otherMask = rule.fwmask == null ? 0xffffffff : int(rule.fwmask, 16);
				require(((int(rule.fwmark, 16) ^ int(mark, 16)) & otherMask & int(mask, 16)) != 0,
					'Nagi routing mark overlaps an existing policy rule');
			}
		}
		if (!ignoreOwn) {
			const routes = json(readCommand('ip ' + family + ' -j -N route show table all'));
			require(!length(filter(routes, (r) => +r.table == routeTable)), 'Nagi route table contains foreign routes');
		}
	}
	return sort(keys(nativeSources));
}

function networkFingerprint(devices, native, nativeSources) {
	const scoped = sort(map(native.scoped, (s) => s.address + '%' + s.device + '=' + s.local));
	return sprintf('%J\n', {
		lan: devices.lan,
		wan: devices.wan,
		dns: native.addresses,
		scoped,
		sources: nativeSources
	});
}

function networkState(includeRoutes) {
	const main = uci.get_all('nagi', 'main') ?? {};
	if (!option(main, 'enabled', '0'))
		return 'disabled';
	const lan = items(main.lan_interfaces);
	require(length(lan) >= 1 && length(lan) <= 8, 'Select one to eight trusted LAN networks');
	for (let name in lan)
		require(match(name, /^[a-zA-Z0-9_]+$/), 'Invalid LAN network name');
	const devices = safeNetwork(uci, lan);
	const native = nativeDns(uci);
	const nativeSources = includeRoutes ? routeExclusions(true) : [];
	return includeRoutes ? networkFingerprint(devices, native, nativeSources) : 'ready';
}

function probeDns() {
	const fd = socket.create(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK);
	require(fd && fd.connect({ address: '127.0.0.1', port: dnsPort }), 'SmartDNS health check failed', EX_RUNTIME);
	const query = hexdec('4e4701000001000000000000066865616c7468046e61676907696e76616c69640000010001');
	require(fd.send(query) == length(query), 'SmartDNS health check failed', EX_RUNTIME);
	const ready = socket.poll(2000, [fd, socket.POLLIN]);
	const reply = ready && (ready[0][1] & socket.POLLIN) ? fd.recv(512) : null;
	fd.close();
	require(reply && length(reply) >= 16 && substr(reply, 0, 2) == '\x4e\x47' &&
		(ord(reply, 2) & 0x80) && (ord(reply, 3) & 15) == 0 && (ord(reply, 6) << 8 | ord(reply, 7)) >= 1,
		'SmartDNS health check failed', EX_RUNTIME);
}

function resolveHost(host) {
	const seen = {}, resolved = [];
	for (let entry in socket.addrinfo(host, null, { socktype: socket.SOCK_STREAM }) ?? []) {
		const address = ip(entry?.addr?.address);
		if (address && !seen[address]) {
			seen[address] = true;
			push(resolved, address);
		}
	}
	require(length(resolved) >= 1 && length(resolved) <= 32, 'Outbound bootstrap DNS did not resolve', EX_TRANSIENT_DNS);
	return resolved;
}

function prepare() {
	const cfg = settings(uci);
	if (!cfg)
		return 'disabled';
	const devices = safeNetwork(uci, cfg.lan);
	const native = nativeDns(uci);
	const resolved = ip(cfg.server) ? [cfg.server] : resolveHost(cfg.server);
	for (let target in resolved)
		require(!match(target, /^(127\.|::1$|0\.|::$|169\.254\.|fe80:)/), 'Outbound cannot use loopback or a scoped address');
	const server = resolved[0];
	const trial = getenv('NAGI_RULES_TRIAL') ?? '';
	const active = match(trial, /^\/etc\/nagi\/rules\/[a-f0-9]{16}$/) ? trial :
		fs.stat(currentRules + '/manifest.json') ? currentRules : baseRules;
	// SmartDNS reads domain sets when starting, using the same immutable version as nft.
	const rulesPath = active == currentRules ? fs.realpath(currentRules) : active;
	require(rulesPath && match(rulesPath, /^\/[a-zA-Z0-9_./-]+$/), 'Rules directory is invalid');
	const manifest = json(fs.readfile(rulesPath + '/manifest.json'));
	require(validRuleManifest(manifest), 'Rules manifest is invalid');
	const nativeSources = routeExclusions(false);
	listener(cfg, server);
	const rule_counts = dnsConfig(cfg, native, server, rulesPath);
	fs.writefile(run + '/firewall.nft', firewall(cfg, devices, native, rulesPath, resolved, nativeSources));
	fs.writefile(run + '/rules-path', rulesPath + '\n');
	fs.writefile(run + '/lan.nft', join(', ', map(devices.lan, (name) => sprintf('%J', name))));
	fs.writefile(run + '/net-fingerprint', networkFingerprint(devices, native, nativeSources));
	fs.writefile(run + '/meta.json', sprintf('%J', {
		outbound: cfg.mode, rules: manifest.version, rules_release: manifest.release_version, rule_counts, tcp: cfg.tcp, udp: cfg.udp, ipv6: cfg.ipv6
	}));
	return cfg.mode;
}

resetError();
try {
	switch (ARGV[0]) {
	case 'prepare':
		print(prepare());
		break;
	case 'network-ready':
		print(networkState(false));
		break;
	case 'network-fingerprint':
		print(networkState(true));
		break;
	case 'preflight':
		portsFree();
		break;
	case 'probe-dns':
		probeDns();
		break;
	case 'validate':
		settings(uci);
		break;
	default:
		exit(2);
	}
} catch (error) {
	// The error channel is exposed to LuCI and must contain no raw configuration values.
	const reason = replace(error.message ?? '', /[\r\n].*$/s, '');
	warn(match(reason, /^(Invalid |Unsupported |Expected |Required |Native |Network |Select |Choose |Disable |Custom |WAN |LAN |Selected |SOCKS5 |Shadowsocks |Configure |Install |Outbound |Rules |A Nagi |Nagi |Cannot |Global |Direct )/)
		? reason + '\n' : 'Nagi system check failed\n');
	exit(errorCode());
}
