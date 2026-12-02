// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { baseRules, cipherMethods, ruleSource } from '/usr/lib/nagi/config.uc';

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
				const meta = readJson(run + 'meta.json');
				const parts = split(trim(fs.readfile(run + 'state') ?? ''), ' ');
				const dns = lease('dns_lease'), proxy = dns && lease('proxy_lease');
				const reason = trim(fs.readfile(run + 'status-reason') ?? 'stopped');
				const saved = readJson('/etc/nagi/rules/current/manifest.json');
				const installed = saved.version ? saved : readJson('/usr/share/nagi/rules/manifest.json');
				const live = fs.access(run + 'generation') ? meta : {};
				const updatePath = run + 'update-status';
				const updateMtime = fs.stat(updatePath)?.mtime ?? 0;
				return {
					enabled: uci.get('nagi', 'main', 'enabled') == '1',
					dns: dns ? 'smartdns' : 'native',
					dns_health: parts[0] || '',
					proxy: proxy ? 'active' : (parts[1] == 'healthy' ? 'expired' : parts[1] || 'inactive'),
					reason: parts[2] && parts[2] != 'none' ? parts[2] : proxy ? 'healthy' : reason,
					rules: live.rules_release ?? live.rules ?? installed.release_version ?? installed.version,
					rule_source: source.url && fs.access(source.key) ? 'configured' : 'builtin',
					outbound: meta.outbound ?? '',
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
				const names = ['cn-domain', 'cn-ipv4', 'cn-ipv6', 'direct', 'proxy', 'ads', 'privacy', 'allow'];
				const files = filter(map(names, (name) => baseRules + '/' + name + '.txt'), (path) => fs.access(path, 'r'));
			const counts = {};
			if (!length(files))
				return counts;
			for (let line in split(output('wc -l ' + join(' ', files)), '\n')) {
					const count = match(line, /^\s*(\d+)\s+\S+\/([a-z0-9-]+)\.txt$/);
					if (count)
						counts[count[2]] = +count[1];
				}
				return counts;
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
				const lines = split(output("/sbin/logread -e 'nagi: (Health:|Rule update:)' -l 30"), '\n');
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
