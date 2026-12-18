// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { cipherMethods, ruleSource } from '/usr/lib/nagi/config.uc';

const run = '/var/run/nagi/';

function output(command) {
	const file = fs.popen(command + ' 2>/dev/null');
	const data = file?.read('all') ?? '';
	return file?.close() == 0 ? data : '';
}

function lease(name) {
	return !!match(output('/usr/sbin/nft list set inet nagi ' + name), /elements\s*=\s*\{[^}]+\}/);
}

function readJson(path) {
	try {
		return json(fs.readfile(path) ?? '{}') ?? {};
	} catch {
		return {};
	}
}

return {
	nagi: {
		status: {
			call: function() {
				const uci = cursor();
				const source = ruleSource(uci);
				const enabled = uci.get('nagi', 'main', 'enabled') == '1';
				const hasGen = !!fs.access(run + 'generation');
				const hasWait = !!fs.access(run + 'wait-token');
				const meta = hasGen ? readJson(run + 'meta.json') : {};
				const parts = hasGen ? split(trim(fs.readfile(run + 'state') ?? ''), ' ') : [];
				const dns = lease('dns_lease'), proxy = dns && lease('proxy_lease');
				const lifecycle = trim(fs.readfile(run + 'lifecycle') ?? '');
				const reason = trim(fs.readfile(run + 'status-reason') ?? 'stopped');
				const proxyState = proxy ? 'active' : (parts[1] == 'healthy' ? 'expired' : parts[1] || 'inactive');
				let serviceStatus;
				if (!enabled || lifecycle == 'disabled')
					serviceStatus = 'disabled';
				else if (hasGen) {
					if (proxy)
						serviceStatus = 'healthy';
					else if (parts[0] == 'degraded' || parts[1] == 'degraded' || proxyState == 'expired')
						serviceStatus = 'degraded';
					else
						serviceStatus = 'starting';
				} else if (hasWait && lifecycle == 'waiting_network')
					serviceStatus = 'waiting_network';
				else if (lifecycle == 'error')
					serviceStatus = 'error';
				else
					serviceStatus = 'stopped';
				const saved = readJson('/etc/nagi/rules/current/manifest.json');
				const installed = saved.version ? saved : readJson('/usr/share/nagi/rules/manifest.json');
				const updatePath = run + 'update-status';
				const updateMtime = fs.stat(updatePath)?.mtime ?? 0;
				return {
					enabled,
					service_status: serviceStatus,
					dns: dns ? 'smartdns' : 'native',
					dns_health: parts[0] || '',
					proxy: proxyState,
					reason: parts[2] && parts[2] != 'none' ? parts[2] : proxy ? 'healthy' : reason,
					rules: meta.rules_release ?? meta.rules ?? installed.release_version ?? installed.version,
					rule_counts: meta.rule_counts ?? {},
					rule_source: source.url && fs.access(source.key) ? 'configured' : 'builtin',
					outbound: meta.outbound ?? '',
					tcp: proxy && meta.tcp == true,
					udp: proxy && meta.udp == true,
					ipv6: proxy && meta.ipv6 == true,
					ss: !!fs.access('/usr/bin/sslocal', 'x'),
					socks5: !!fs.access('/usr/bin/hev-socks5-tproxy', 'x'),
					update: trim(fs.readfile(updatePath) ?? ''),
					update_mtime: updateMtime
				};
			}
		},
		ciphers: {
			call: function() {
				return { methods: cipherMethods() };
			}
		},
		rule_counts: {
			call: function() {
				return fs.access(run + 'generation') ? readJson(run + 'meta.json').rule_counts ?? {} : {};
			}
		},
		test: {
			args: { target: '' },
			call: function(request) {
				const target = request.args.target;
				if (target != 'domestic' && target != 'international')
					return { ok: false };
				const result = match(output('/usr/lib/nagi/connectivity.sh ' + target), /^2[0-9]{2} ([0-9]+\.[0-9]+)/);
				return result ? { ok: true, milliseconds: int(+result[1] * 1000 + 0.5) } : { ok: false };
			}
		},
		logs: {
			call: function() {
				const lines = split(output("/sbin/logread -e 'nagi: (Health:|Rule update:|Service:)' -l 30"), '\n');
				return { lines: filter(lines, length) };
			}
		},
		update: {
			call: function() {
				return { queued: system('/etc/init.d/nagi update </dev/null >/dev/null 2>&1 &') == 0 };
			}
		}
	}
};
