// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';
import { domain, ip, require, readCommand, ruleSource, validRuleManifest, run, socksAuthority, validSocksCredentials } from './config.uc';

const uci = cursor();
const cfg = uci.get_all('nagi', 'rules') ?? {};
const names = ['china-ip', 'direct-list', 'proxy-list', 'block-list',
	'license-china-ip', 'license-ruleset-geodata', 'license-gfwlist', 'license-hagezi'];
const budgets = { 'china-ip': 20000, 'direct-list': 50000, 'proxy-list': 100000, 'block-list': 250000 };
try {
	if (ARGV[0] == 'trial') {
		const meta = json(fs.readfile(run + '/meta.json') ?? '{}') ?? {};
		if (meta.rules != ARGV[1])
			exit(1);
		const rpc = connect();
		const list = rpc?.call('service', 'list', { name: 'nagi' });
		rpc?.disconnect();
		const instances = list?.nagi?.instances ?? {};
		for (let name in ['outbound', 'dns', 'dns_selector'])
			if (!instances[name]?.running)
				exit(1);
		exit(0);
	}
	if (ARGV[0] == 'proxy') {
		const main = uci.get_all('nagi', 'main') ?? {};
		if (main.outbound == 'ss' && fs.access(run + '/generation') && fs.access(run + '/core.json')) {
			print(sprintf('proxy = %J\n', 'socks5h://' + socksAuthority('ss')));
		} else if (main.outbound == 'socks5') {
			const port = main.port ?? '', username = main.username ?? '', password = main.password ?? '';
			if (match(port, /^[0-9]{1,5}$/) && +port >= 1 && +port <= 65535 && validSocksCredentials(username, password)) {
				const server = ip(main.server) ?? domain(main.server);
				const socks = socksAuthority('socks5', server, +port, username, password);
				print(sprintf('proxy = %J\n', 'socks5h://' + socks));
			}
		}
		exit(0);
	}
	if (ARGV[0] == 'source') {
		const source = ruleSource(uci);
		const url = replace(source.url, /\/$/, '');
		if (!url || (ARGV[1] == 'automatic' && cfg.auto_update == '0'))
			exit(3);
		require(match(url, /^https:\/\/[a-zA-Z0-9.-]+(\/[a-zA-Z0-9._~-]+)+$/), 'Invalid HTTPS rule update URL');
		print(url, ' ', source.key);
		exit(0);
	}
	const dir = ARGV[1];
	require(match(dir, /^\/tmp\/nagi-update\.[a-zA-Z0-9]+$/), 'Invalid staging path');
	const manifest = json(fs.readfile(dir + '/manifest.json'));
	require(validRuleManifest(manifest), 'Invalid format or rule version');
	require(length(keys(manifest.files)) == length(names), 'Unexpected files in manifest');
	let size = 0;
	for (let name in names) {
		const filename = name + '.txt';
		const path = dir + '/' + filename;
		const info = manifest.files[filename];
		require(info && type(info.size) == 'int' && info.size >= 0 && info.size <= 4000000 &&
			match(info.sha256, /^[a-f0-9]{64}$/), 'Invalid file attributes');
		size += info.size;
		require(size <= 5500000, 'Rule version exceeds size budget');
		if (ARGV[0] == 'list') {
			print(filename, ' ', info.size, '\n');
			continue;
		}
		require(fs.stat(path)?.size == info.size &&
			split(readCommand('sha256sum ' + path), ' ')[0] == info.sha256, 'Incorrect rule file checksum or size');
		if (substr(name, 0, 8) == 'license-')
			continue;
		require(info.size > 0, 'Empty rule file');
		if (name == 'china-ip') {
			const file = fs.open(path, 'r');
			require(file, 'Missing China IP rule file');
			let count = 0, line;
			while ((line = file.read('line')) != null) {
				const value = trim(line);
				if (!value)
					continue;
				const fields = split(value, '/');
				const parsed = ip(fields[0]);
				const width = index(fields[0], ':') >= 0 ? 128 : 32;
				require(parsed && length(iptoarr(parsed)) == width / 8 && fields[2] == null &&
					match(fields[1] ?? '', /^[0-9]{1,3}$/) && +fields[1] >= 8 && +fields[1] <= width,
					'Invalid CIDR in signed rules');
				count++;
			}
			file.close();
			require(count > 0 && count <= budgets[name], 'China IP rules exceed entry budget');
			continue;
		}
		// SmartDNS consumes domain-set lists directly. Scan without allocating an entry array.
		const pattern = name == 'block-list'
			? '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
			: '^(-\\.|\\*\\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$';
		require(system("LC_ALL=C grep -qEv '" + pattern + "' " + path) == 1 &&
			system("LC_ALL=C grep -qE '(^|\\.|^-\\.|^\\*\\.)[0-9]+$' " + path) == 1, 'Invalid domain list');
		const count = +trim(readCommand('wc -l < ' + path));
		require(count > 0 && count <= budgets[name], 'Rule list exceeds entry budget');
	}
	if (ARGV[0] == 'verify')
		print(manifest.version);
} catch (error) {
	warn('Rule update metadata or content is invalid\n');
	exit(1);
}
