// SPDX-License-Identifier: MPL-2.0
'use strict';
'require baseclass';
'require rpc';

return baseclass.extend({
	stylesheet() {
		// Keep this revision in sync with CSS changes because LuCI only versions module requests.
		return E('link', { rel: 'stylesheet', href: L.resource('nagi.css') + '?v=2' });
	},

	status: rpc.declare({ object: 'nagi', method: 'status', expect: { '': {} } }),
	ruleCounts: rpc.declare({ object: 'nagi', method: 'rule_counts', expect: { '': {} } }),
	hostHints: rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: { '': {} } }),
	ciphers: rpc.declare({ object: 'nagi', method: 'ciphers', expect: { methods: [] } }),
	test: rpc.declare({ object: 'nagi', method: 'test', params: ['target'], expect: { '': {} } }),
	logs: rpc.declare({ object: 'nagi', method: 'logs', expect: { lines: [] } }),
	update: rpc.declare({ object: 'nagi', method: 'update', expect: { '': {} } }),

	serviceStatus(state) {
		return state.service_status || (state.proxy === 'active' ? 'healthy' :
			!state.enabled ? 'disabled' :
			state.proxy === 'starting' || state.reason === 'starting' ? 'starting' : 'degraded');
	},

	statusLabel(state) {
		return ({
			disabled: _('Disabled'),
			stopped: _('Stopped'),
			waiting_network: _('Waiting for network'),
			starting: _('Starting'),
			healthy: _('Running'),
			degraded: _('Degraded'),
			error: _('Initialization failed')
		})[state] || _('Unavailable');
	},

	reason(value) {
		return ({
			stopped: _('Stopped'),
			healthy: _('Running'),
			disabled: _('Disabled'),
			waiting_network: _('Waiting for network'),
			starting: _('Starting'),
			firewall: _('The active firewall cannot be proxied safely'),
			dns_probe: _('SmartDNS health check failed'),
			proxy_probe: _('Proxy health check failed'),
			'WAN device is not ready': _('Waiting for WAN interface to become ready.'),
			'LAN device is not ready': _('Waiting for LAN interface to become ready.'),
			'Network service is not ready': _('Waiting for the network service to become ready.'),
			'Native DNS servers are not ready': _('Waiting for native DNS servers to become ready.'),
			'Native DNS interface IPv6 link-local address is not ready': _('Waiting for native DNS IPv6 interface to become ready.'),
			'Outbound bootstrap DNS did not resolve': _('Waiting for outbound server hostname resolution.'),
			'LAN device overlaps WAN': _('Selected LAN device overlaps with WAN.'),
			'Custom firewall policies require native routing': _('The active firewall cannot be proxied safely'),
			'Custom source or interface policy routing requires native routing': _('Existing source or interface routing prevents transparent proxying.'),
			'Install shadowsocks-rust-sslocal first': _('Install shadowsocks-rust-sslocal to use Shadowsocks.'),
			'Install hev-socks5-tproxy first': _('Install hev-socks5-tproxy to use SOCKS5.')
		})[value] || value || '—';
	},

	updateMessage(value) {
		return ({
			checking: _('Checking for updates…'),
			current: _('Rules are up to date'),
			updated: _('Rules updated'),
			no_source: _('Using built-in rules'),
			no_key: _('Rule signing key is unavailable'),
			invalid_source: _('Invalid rule source URL'),
			download_failed: _('Download failed. Current rules are still in use.'),
			signature_failed: _('Rule signature could not be verified'),
			manifest_invalid: _('Invalid rule manifest'),
			content_invalid: _('Invalid rule content'),
			version_collision: _('Rule version conflicts with an existing version'),
			update_failed: _('Could not apply the rule update'),
			rolled_back: _('Previous rules restored'),
			rollback_failed: _('Could not restart Nagi with the previous rules')
		})[value] || '—';
	}
});
