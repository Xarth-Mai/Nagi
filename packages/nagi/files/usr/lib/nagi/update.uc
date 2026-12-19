// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';
import { domain, ip, require, readCommand, ruleSource, validRuleManifest, run, socksAuthority, validSocksCredentials } from './config.uc';

const uci = cursor();
const cfg = uci.get_all('nagi', 'rules') ?? {};
const names = ['cn-domain', 'cn-ipv4', 'cn-ipv6', 'direct', 'proxy', 'ads', 'privacy', 'allow',
	'cn-domain-license', 'cn-ip-license'];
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
	let count = 0, size = 0;
	for (let name in names) {
		const filename = name + '.txt';
		const path = dir + '/' + filename;
		const info = manifest.files[filename];
		require(info && type(info.size) == 'int' && info.size >= 0 && info.size <= 3500000 &&
			match(info.sha256, /^[a-f0-9]{64}$/), 'Invalid file attributes');
		size += info.size;
		require(size <= 4500000, 'Rule version exceeds size budget');
		if (ARGV[0] == 'list') {
			print(filename, ' ', info.size, '\n');
			continue;
		}
		require(fs.stat(path)?.size == info.size &&
			split(readCommand('sha256sum ' + path), ' ')[0] == info.sha256, 'Incorrect rule file checksum or size');
		if (name in ['cn-domain-license', 'cn-ip-license'])
			continue;
		if (name == 'cn-domain') {
			// SmartDNS consumes this list directly. Scan it once without allocating an entry array.
			require(system("LC_ALL=C grep -qEv '^[a-z0-9][a-z0-9.-]*$' " + path) == 1,
				'Invalid domestic domain list');
			continue;
		}
		for (let line in split(fs.readfile(path), '\n')) {
			if (!line)
				continue;
			if (name == 'cn-ipv4' || name == 'cn-ipv6') {
				const fields = split(line, '/');
		const address = fields[0], prefix = fields[1], extra = fields[2];
				const parsed = ip(address);
				const width = name == 'cn-ipv4' ? 32 : 128;
				require(parsed && length(iptoarr(parsed)) == width / 8 && extra == null &&
					match(prefix ?? '', /^[0-9]{1,3}$/) && +prefix >= 8 && +prefix <= width, 'Invalid CIDR in signed rules');
			} else {
				require(domain(line) == line, 'Invalid domain rule');
			}
			if (name == 'ads' || name == 'privacy')
				count++;
		}
	}
	require(count <= 50000, 'Protection rules exceed entry budget');
	if (ARGV[0] == 'verify')
		print(manifest.version);
} catch (error) {
	warn('Rule update metadata or content is invalid\n');
	exit(1);
}
