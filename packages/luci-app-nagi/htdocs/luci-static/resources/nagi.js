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

	reason(value) {
		return ({
			stopped: _('Stopped'),
			healthy: _('Running'),
			disabled: _('Turned off'),
			starting: _('Starting'),
			firewall: _('The active firewall cannot be proxied safely'),
			dns_probe: _('SmartDNS health check failed'),
			proxy_probe: _('Proxy health check failed'),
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
