// SPDX-License-Identifier: MPL-2.0
'use strict';
'require view';
'require form';
'require poll';
'require uci';
'require dom';
'require nagi';

const preferred = [
	'chacha20-ietf-poly1305', 'aes-128-gcm', 'aes-256-gcm',
	'2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305', 'none'
];
const unencrypted = (method) => method === 'none' || method === 'plain';
const cardIcons = {
	proxy: 'M4 12h4l6-6h6M8 12l6 6h6M17 3l3 3-3 3m0 6 3 3-3 3',
	dns: 'M6 4h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z M6 13h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2Z M8 7.5h.01M8 16.5h.01',
	domestic: 'M19 10c0 5-7 10-7 10S5 15 5 10a7 7 0 1 1 14 0Z M12 7.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5Z',
	international: 'M21 12a9 9 0 1 0-18 0 9 9 0 0 0 18 0Z M3 12h18M12 3c2.4 2.5 3.6 5.5 3.6 9s-1.2 6.5-3.6 9c-2.4-2.5-3.6-5.5-3.6-9s1.2-6.5 3.6-9Z'
};

function validKey(method, password) {
	const size = method === '2022-blake3-aes-128-gcm' ? 16 : 32;
	const keys = method.startsWith('2022-blake3-aes-') ? password.split(':') : [password];
	return keys.every((key) => {
		if (!/^[A-Za-z0-9+/]+={0,2}$/.test(key))
			return false;
		const padded = key.padEnd(Math.ceil(key.length / 4) * 4, '=');
		try {
			const decoded = atob(padded);
			return decoded.length === size && btoa(decoded) === padded;
		} catch {
			return false;
		}
	});
}

function setState(node, message, tone) {
	node.dataset.tone = tone || '';
	node.textContent = message;
}

function cardIcon(name) {
	const namespace = 'http://www.w3.org/2000/svg';
	const icon = document.createElementNS(namespace, 'svg');
	icon.setAttribute('viewBox', '0 0 24 24');
	icon.setAttribute('class', 'nagi-icon');
	icon.setAttribute('aria-hidden', 'true');
	icon.setAttribute('focusable', 'false');
	const path = document.createElementNS(namespace, 'path');
	path.setAttribute('d', cardIcons[name]);
	icon.appendChild(path);
	return icon;
}

function card(label, icon, action) {
	const value = E('strong', { 'aria-live': 'polite' }, '—');
	const header = E('span', { 'class': 'nagi-card-heading' }, [
		E('span', { 'class': 'nagi-card-symbol', 'aria-hidden': 'true' }, cardIcon(icon)), label
	]);
	const attrs = { 'class': 'nagi-card' };
	if (action) {
		attrs.type = 'button';
		attrs['aria-label'] = label;
		attrs.disabled = !L.hasViewPermission() || null;
		attrs.click = async (event) => {
			const button = event.currentTarget;
			if (button.getAttribute('aria-busy') === 'true')
				return;
			button.setAttribute('aria-busy', 'true');
			setState(value, _('Testing…'));
			try {
				const reply = await nagi.test(action);
				if (reply?.ok && Number.isFinite(reply.milliseconds))
					setState(value, _('Success · %d ms').format(reply.milliseconds), 'ok');
				else
					setState(value, _('Failed'), 'bad');
			} catch {
				setState(value, _('Failed'), 'bad');
			} finally {
				button.removeAttribute('aria-busy');
			}
		};
		setState(value, _('Click to test'));
	}
	return { value, node: E(action ? 'button' : 'div', attrs, [header, value]) };
}

return view.extend({
	load() {
		return Promise.all([uci.load('nagi'), L.resolveDefault(nagi.status(), {}), L.resolveDefault(nagi.ciphers(), [])]);
	},

	render([, initial, installed]) {
		const map = new form.Map('nagi');
		const section = map.section(form.NamedSection, 'main', 'main', _('Connection'));
		const enable = section.option(form.Flag, 'enabled', _('Enable Nagi'));
		enable.rmempty = false;
		const protocol = section.option(form.ListValue, 'outbound', _('Proxy protocol'));
		protocol.value('ss', 'Shadowsocks');
		protocol.value('socks5', 'SOCKS5');
		protocol.rmempty = false;

		const missing = {
			ss: initial.ss === false ? _('Install shadowsocks-rust-sslocal to use Shadowsocks.') : '',
			socks5: initial.socks5 === false ? _('Install hev-socks5-tproxy to use SOCKS5.') : ''
		};
		for (const mode of ['ss', 'socks5']) {
			if (!missing[mode])
				continue;
			const hint = section.option(form.DummyValue, '_missing_' + mode, '');
			hint.depends('outbound', mode);
			hint.cfgvalue = () => missing[mode];
		}

		const server = section.option(form.Value, 'server', _('Server'));
		server.datatype = 'host(0)';
		server.placeholder = _('IP address or hostname');
		const port = section.option(form.Value, 'port', _('Port'));
		port.datatype = 'port';
		port.placeholder = '8388';

		const method = section.option(form.ListValue, 'method', _('Shadowsocks encryption'));
		method.depends('outbound', 'ss');
		method.retain = true;
		method.default = preferred[0];
		const configured = uci.get('nagi', 'main', 'method');
		const methods = installed.length ? [...preferred.filter((name) => installed.includes(name)),
			...installed.filter((name) => !preferred.includes(name) && (name !== 'plain' || !installed.includes('none')))]
			: preferred;
		for (const name of new Set([...methods, ...(configured ? [configured] : [])]))
			method.value(name, unencrypted(name) ? _('None') : name);
		const unsupported = installed.length && configured && !installed.includes(configured);
		const unsupportedMessage = _('Select an encryption method supported by the installed Shadowsocks core.');
		if (unsupported) {
			const hint = section.option(form.DummyValue, '_unsupported_cipher', '');
			hint.depends({ outbound: 'ss', method: configured });
			hint.cfgvalue = () => unsupportedMessage;
		}

		const username = section.option(form.Value, 'username', _('Username'));
		username.depends('outbound', 'socks5');
		username.retain = true;
		const password = section.option(form.Value, 'password', _('Password'));
		password.password = true;
		password.depends('outbound', 'socks5');
		password.depends({ outbound: 'ss', method: /^(?!none$|plain$).+/ });
		password.retain = true;

		const protection = map.section(form.NamedSection, 'rules', 'rules', _('Protection'));
		const adblock = protection.option(form.Flag, 'adblock', _('Ad and privacy blocking'));
		adblock.default = '1';
		adblock.rmempty = false;

		const save = map.save.bind(map);
		map.save = (...args) => {
			const value = (option) => option.formvalue('main') ?? '';
			const mode = value(protocol), cipher = value(method);
			const enabled = value(enable) === '1';
			const passwordValue = value(password);
			const protocolChanged = mode !== uci.get('nagi', 'main', 'outbound');
			const cipherChanged = cipher !== configured;
			let error;
			if (missing[mode] && (enabled || protocolChanged))
				error = missing[mode];
			else if (mode === 'ss' && installed.length && !installed.includes(cipher) && (enabled || cipherChanged))
				error = unsupportedMessage;
			else if (enabled && (!value(server) || !value(port)))
				error = _('Enter the server and port.');
			else if (enabled && mode === 'ss' && !unencrypted(cipher) && !passwordValue)
				error = _('Enter the Shadowsocks password.');
			else if (enabled && mode === 'ss' && cipher.startsWith('2022-') && !validKey(cipher, passwordValue))
				error = _('Enter a valid Base64 key for the selected AEAD-2022 method.');
			else if (enabled && mode === 'socks5' && Boolean(value(username)) !== Boolean(passwordValue))
				error = _('Enter both SOCKS5 credentials or leave both empty.');
			return error ? Promise.reject(new Error(error)) : save(...args);
		};

		const proxy = card(_('Proxy'), 'proxy');
		const dns = card(_('DNS'), 'dns');
		const domestic = card(_('Domestic test'), 'domestic', 'domestic');
		const international = card(_('International test'), 'international', 'international');
		const notice = E('p', { 'class': 'nagi-notice', 'aria-live': 'polite' });
		function show(s) {
			const status = nagi.serviceStatus(s);
			const active = status === 'healthy';
			const dnsActive = s.dns === 'smartdns';
			const dnsFailed = s.dns_health === 'degraded' || s.reason === 'dns_probe';
			const tone = active ? 'ok' : (status === 'degraded' || status === 'error') ? 'bad' : '';
			setState(proxy.value, !s.dns ? _('Unavailable') : nagi.statusLabel(status), tone);
			setState(dns.value, !s.dns ? _('Unavailable') : dnsActive ? _('Running') :
				dnsFailed ? _('Unavailable') : _('Native DNS'), dnsActive ? 'ok' : dnsFailed ? 'bad' : '');
			let message = '';
			if (s.dns && status === 'waiting_network')
				message = _('Nagi is waiting for the network to become ready. Traffic is using the direct connection.');
			else if (s.dns && status === 'error')
				message = _('Nagi failed to initialize: %s').format(nagi.reason(s.reason));
			else if (s.dns && status === 'degraded')
				message = s.reason === 'proxy_probe'
					? _('Proxy node is degraded. Explicit proxy targets still attempt forwarding; unmatched traffic falls back to direct.')
					: s.reason === 'dns_probe'
						? _('SmartDNS is recovering. Explicit proxy targets still attempt forwarding; DNS temporarily uses native resolvers.')
						: _('Transparent proxy is inactive. Traffic is using the direct connection.');
			else if (s.dns && status === 'stopped')
				message = _('Nagi service is stopped. Traffic is using the direct connection.');
			dom.content(notice, message);
			notice.hidden = !message;
		}
		show(initial);
		poll.add(() => L.resolveDefault(nagi.status(), {}).then(show), 5);
		return map.render().then((content) => E('div', { 'class': 'nagi-overview' }, [
			nagi.stylesheet(),
			E('div', { 'class': 'nagi-brand' }, [
				E('h2', {}, 'Nagi · 凪'),
				E('p', { lang: 'en' }, 'Quiet by design.')
			]),
			E('div', { 'class': 'nagi-grid' }, [proxy.node, dns.node, domestic.node, international.node]),
			notice,
			content
		]));
	}
});
