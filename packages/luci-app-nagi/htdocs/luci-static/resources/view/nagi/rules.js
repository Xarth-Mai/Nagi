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
		return Promise.all([uci.load('nagi'), L.resolveDefault(nagi.status(), {})]);
	},

	render([, initial]) {
		const map = new form.Map('nagi');
		const settings = map.section(form.NamedSection, 'rules', 'rules', _('Updates'));
		const automatic = settings.option(form.Flag, 'auto_update', _('Check for updates weekly'));
		automatic.default = '1';
		automatic.rmempty = false;

		const custom = map.section(form.NamedSection, 'rules', 'rules', _('Custom rules'));
		custom.description = _('Add one entry at a time. Direct and proxy rules accept domains, IP addresses and CIDR ranges. The protection allowlist accepts domains.');
		for (const [name, title, example] of [
			['direct', _('Direct exceptions'), 'example.com'],
			['proxy', _('Proxy exceptions'), '203.0.113.0/24'],
			['allow', _('Protection allowlist'), 'ads.example.com']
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
		function show(state) {
			dom.content(version, state.rules || '—');
			dom.content(outcome, state.update ? nagi.updateMessage(state.update) :
				state.rule_source === 'configured' ? '' : _('Using built-in rules'));
			check.disabled = !L.hasViewPermission() || state.update === 'checking';
		}
		show(initial);
		poll.add(() => L.resolveDefault(nagi.status(), {}).then(show), 3);
		return map.render().then((content) => E('div', {}, [
			E('div', { 'class': 'cbi-section' }, [
				E('h2', {}, _('Rules')),
				E('p', {}, [_('Rules version'), ' ', version]),
				E('p', {}, [check, ' ', outcome])
			]),
			content
		]));
	}
});
