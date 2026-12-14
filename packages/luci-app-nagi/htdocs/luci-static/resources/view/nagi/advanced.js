// SPDX-License-Identifier: MPL-2.0
'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require dom';
'require nagi';

return view.extend({
	load() {
		return Promise.all([uci.load('nagi'), L.resolveDefault(nagi.status(), {}), L.resolveDefault(nagi.logs(), [])]);
	},

	render([, initial, logs]) {
		const map = new form.Map('nagi', _('Advanced settings'));
		const traffic = map.section(form.NamedSection, 'main', 'main', _('Traffic'));
		for (const [name, title] of [['udp', _('Allow UDP proxying')], ['ipv6', _('Allow IPv6 proxying')]]) {
			const flag = traffic.option(form.Flag, name, title);
			flag.default = '1';
			flag.rmempty = false;
		}

		const resolver = map.section(form.NamedSection, 'dns', 'dns', _('DNS'));
		resolver.option(form.DynamicList, 'domestic', _('Domestic HTTPS resolvers'));
		resolver.option(form.DynamicList, 'foreign', _('Foreign HTTPS resolvers'));
		const health = resolver.option(form.Value, 'probe_url', _('Outbound health URL'));
		health.placeholder = 'https://www.gstatic.com/generate_204';
		health.description = _('HTTPS endpoint returning status 204.');

		const details = E('dl', { 'class': 'nagi-runtime-details' });
		const recent = E('pre', { 'class': 'nagi-runtime-log' });
		const empty = E('p', { 'class': 'nagi-runtime-empty' }, _('No recent Nagi events'));
		function show(state, lines) {
			const status = nagi.serviceStatus(state);
			const active = status === 'healthy';
			const protocols = active ? ['TCP', state.udp ? 'UDP' : '', state.ipv6 ? 'IPv4 / IPv6' : 'IPv4']
				.filter(Boolean).join(' · ') : '—';
			let statusText = nagi.statusLabel(status);
			if (status === 'degraded') {
				const detail = state.proxy === 'expired' ? _('Health lease expired') :
					state.reason && state.reason !== 'healthy' ? nagi.reason(state.reason) : '';
				if (detail)
					statusText += ' · ' + detail;
			} else if (status === 'error' && state.reason) {
				statusText += ' · ' + nagi.reason(state.reason);
			}
			const values = [
				[_('Routing'), active ? _('Split routing') : _('Direct routing')],
				[_('DNS'), state.dns === 'smartdns' ? 'SmartDNS' : _('Native DNS')],
				[_('Transparent protocols'), protocols],
				[_('Proxy protocol'), state.outbound === 'ss' ? 'Shadowsocks' : state.outbound === 'socks5' ? 'SOCKS5' : '—'],
				[_('Service status'), statusText]
			];
			dom.content(details, values.map(([label, value]) =>
				E('div', {}, [E('dt', {}, label), E('dd', {}, value)])));
			dom.content(recent, lines.join('\n'));
			recent.hidden = !lines.length;
			empty.hidden = !!lines.length;
		}
		show(initial, logs);
		const refresh = E('button', {
			type: 'button', 'class': 'cbi-button',
			click: ui.createHandlerFn(this, async () => {
				const [state, entries] = await Promise.all([L.resolveDefault(nagi.status(), {}), L.resolveDefault(nagi.logs(), [])]);
				show(state, entries);
			})
		}, _('Refresh'));
		return map.render().then((content) => E('div', { 'class': 'nagi-advanced' }, [
			nagi.stylesheet(),
			content, E('section', { 'class': 'cbi-section nagi-runtime' }, [
				E('h3', {}, _('Runtime details')),
				details,
				E('div', { 'class': 'nagi-runtime-log-header' }, [E('h4', {}, _('Recent events')), refresh]),
				E('div', { 'aria-live': 'polite' }, [recent, empty])
			])
		]));
	}
});
