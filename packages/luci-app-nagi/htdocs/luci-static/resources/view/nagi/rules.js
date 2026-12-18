// SPDX-License-Identifier: MPL-2.0
'use strict';
'require view';
'require form';
'require poll';
'require dom';
'require uci';
'require ui';
'require nagi';

return view.extend({
	load() {
		return Promise.all([
			uci.load('nagi'), L.resolveDefault(nagi.status(), {}),
			L.resolveDefault(nagi.hostHints(), {})
		]);
	},

	render([, initial, hosts]) {
		const map = new form.Map('nagi');
		const settings = map.section(form.NamedSection, 'rules', 'rules', _('Updates'));
		const automatic = settings.option(form.Flag, 'auto_update', _('Check for updates weekly'));
		automatic.default = '1';
		automatic.rmempty = false;

		const ports = map.section(form.NamedSection, 'rules', 'rules', _('Port strategy'));
		ports.description = _('Blocked ports take priority over proxy ports. Other ports connect directly.');
		for (const [key, title, fallback, presets] of [
			['tcp_proxy', _('TCP proxy ports'), 'common', [
				['all', _('All (1–65535)')], ['common', _('Common (22, 80, 443, 465, 587, 993, 995, 8080, 8443)')]
			]],
			['udp_proxy', _('UDP proxy ports'), 'dns', [
				['all', _('All (1–65535)')], ['dns', _('DNS (53)')]
			]],
			['tcp_block', _('TCP blocked ports'), 'none', [['none', _('None')]]],
			['udp_block', _('UDP blocked ports'), 'quic', [['none', _('None')], ['quic', _('QUIC (UDP 443)')]]]
		]) {
			const mode = ports.option(form.ListValue, key + '_mode', title);
			mode.default = fallback;
			mode.rmempty = false;
			for (const [value, label] of presets)
				mode.value(value, label);
			mode.value('custom', _('Custom'));
			if (key === 'udp_block')
				mode.description = _('QUIC blocks all UDP traffic on destination port 443, without protocol detection.');

			const list = ports.option(form.DynamicList, key + '_ports', _('Custom ports'),
				_('Enter ports (443) or inclusive ranges (10000-20000). An empty list matches no ports.'));
			list.depends(key + '_mode', 'custom');
			list.retain = true;
			list.placeholder = '10000-20000';
			list.validate = (section, value) => {
				for (const entry of Array.isArray(value) ? value : [value]) {
					if (!entry)
						continue;
					const match = /^([0-9]{1,5})(?:-([0-9]{1,5}))?$/.exec(entry);
					if (!match || match[0] !== entry || +match[1] < 1 || +(match[2] || match[1]) > 65535 ||
						+match[1] > +(match[2] || match[1]))
						return _('Invalid port or port range');
				}
				return true;
			};
		}

		const devices = map.section(form.NamedSection, 'rules', 'rules', _('LAN devices'));
		devices.description = _('Listed devices connect directly and still use Nagi for DNS requests sent to the router.');
		const bypass = devices.option(form.DynamicList, 'bypass_device', _('Devices that connect directly'),
			_('Select a device to add its MAC, or enter a MAC, IPv4 or IPv6 address.'));
		bypass.datatype = 'or(macaddr,ipaddr("nomask"))';
		bypass.placeholder = _('Choose or enter an address');
		const candidates = Object.entries(hosts).map(([mac, hint]) =>
			[mac, hint.name, [...new Set(L.toArray(hint.ipaddrs || hint.ipv4))]]);
		const addressOwners = new Map();
		for (const [mac, , addresses] of candidates)
			for (const address of addresses)
				addressOwners.set(address, addressOwners.has(address) ? null : mac);
		for (const [mac, name, addresses] of candidates) {
			const value = mac.toLowerCase();
			const details = [name, ...addresses.filter(address => addressOwners.get(address) === mac)].filter(Boolean);
			bypass.value(value, E('span', {}, details.length ? `${value} (${details.join(' · ')})` : value));
		}

		const custom = map.section(form.NamedSection, 'rules', 'rules', _('Custom rules'));
		custom.description = _('Direct and proxy targets accept domains, IP addresses and CIDR ranges. Domains excluded from filtering bypass ad and privacy filters.');
		for (const [name, title, example] of [
			['direct', _('Connect directly to'), 'example.com'],
			['proxy', _('Use proxy for'), '203.0.113.0/24'],
			['allow', _('Domains excluded from filtering'), 'ads.example.com']
		])
			custom.option(form.DynamicList, name, title).placeholder = example;

		const version = E('code', {}, initial.rules || '—');
		const outcome = E('span', { 'aria-live': 'polite' });
		const check = E('button', {
			type: 'button', 'class': 'cbi-button cbi-button-action',
			click: ui.createHandlerFn(this, async () => {
				const response = await L.resolveDefault(nagi.update(), {});
				dom.content(outcome, response.queued ? _('Checking for updates…') : _('Could not start rule update'));
			})
		}, _('Check for updates'));
		const counters = [
			['cn-domain', _('Mainland China domains')], ['cn-ipv4', _('Mainland China IPv4 ranges')],
			['cn-ipv6', _('Mainland China IPv6 ranges')], ['direct', _('Direct targets')], ['proxy', _('Proxy targets')],
			['ads', _('Ad filtering')], ['privacy', _('Privacy protection')], ['allow', _('Domains excluded from filtering')]
		].map(([key, title]) => [key, E('dt', {}, title), E('dd')]);
		let previous = initial;
		let showSuccess = false;
		function show(state) {
			if (previous.update !== undefined &&
				(state.update !== previous.update || state.update_mtime !== previous.update_mtime))
				showSuccess = true;
			previous = state;
			dom.content(version, state.rules || '—');
			for (const [key, , node] of counters) {
				const count = state.rule_counts?.[key];
				const text = Number.isFinite(count) ? count.toLocaleString() : '—';
				if (node.textContent !== text)
					dom.content(node, text);
			}
			const success = state.update === 'current' || state.update === 'updated';
			const message = state.update && (!success || showSuccess) ? nagi.updateMessage(state.update) :
				state.rule_source === 'configured' ? '' : _('Using built-in rules');
			if (outcome.textContent !== message)
				dom.content(outcome, message);
			check.disabled = !L.hasViewPermission() || state.update === 'checking';
		}
		show(initial);
		poll.add(async () => {
			const state = await L.resolveDefault(nagi.status(), null);
			if (state)
				show(state);
		}, 3);
		return map.render().then((content) => E('div', { 'class': 'nagi-rules' }, [
			nagi.stylesheet(),
			E('section', { 'class': 'cbi-section nagi-rule-status' }, [
				E('div', {}, [E('h2', {}, _('Rules')), E('p', {}, [_('Rules version'), ' ', version])]),
				E('div', { 'class': 'nagi-rule-actions' }, [check, outcome])
			]),
			E('section', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Loaded rule counts')),
				E('dl', { 'class': 'nagi-rule-counts' }, counters.map(([, label, value]) => E('div', {}, [label, value])))
			]),
			content
		]));
	}
});
