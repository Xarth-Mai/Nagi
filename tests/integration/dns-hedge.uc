// SPDX-License-Identifier: MPL-2.0
'use strict';

// Run alongside an isolated Selector configured for ports 62085–62087,
// with 1.0.0.0/8 in its fixture mainland ranges.
import * as socket from 'socket';
import * as uloop from 'uloop';

function bind(port) {
	const fd = socket.create(socket.AF_INET, socket.SOCK_DGRAM);
	if (!fd.bind({ address: '127.0.0.1', port })) die('fixture bind failed');
	return fd;
}

uloop.init();
const direct = bind(62086), foreign = bind(62087), client = bind(0);
let phase = 0;
const query = hexdec('123401000001000000000000046661737407696e76616c69640000010001');
function answer(fd, suffix) {
	const peer = {}, wire = fd.recv(512, 0, peer);
	fd.send(substr(wire, 0, 2) + hexdec('81800001000100000000') + substr(wire, 12) +
		hexdec('c00c000100010000001e0004' + suffix), 0, peer);
}
function send() {
	client.send(query, 0, { address: '127.0.0.1', port: 62085 });
}
uloop.handle(direct, () => {
	if (!phase) answer(direct, '01020304');
	else direct.recv(512);
}, uloop.ULOOP_READ);
uloop.handle(foreign, () => {
	if (!phase) die('fast domestic query reached proxy');
	answer(foreign, '08080808');
}, uloop.ULOOP_READ);
uloop.handle(client, () => {
	const reply = client.recv(512);
	if (hexenc(substr(reply, -4)) != (phase ? '08080808' : '01020304')) die('wrong answer');
	if (phase) { print('DNS hedge fixture passed\n'); exit(0); }
	uloop.timer(80, () => { phase = 1; send(); });
}, uloop.ULOOP_READ);
uloop.timer(1500, () => die('hedge fixture timed out'));
send();
uloop.run();
