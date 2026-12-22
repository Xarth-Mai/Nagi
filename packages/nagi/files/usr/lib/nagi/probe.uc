// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as socket from 'socket';
import { connect } from 'ubus';

// Kept standalone so health.sh avoids loading uci, config.uc, and firewall.uc on every poll.
const dnsPort = 61984;

function probeDns() {
	const fd = socket.create(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK);
	if (!fd || !fd.connect({ address: '127.0.0.1', port: dnsPort }))
		exit(1);
	const query = hexdec('4e4701000001000000000000066865616c7468046e61676907696e76616c69640000010001');
	if (fd.send(query) != length(query)) {
		fd.close();
		exit(1);
	}
	const ready = socket.poll(2000, [fd, socket.POLLIN]);
	const reply = ready && (ready[0][1] & socket.POLLIN) ? fd.recv(512) : null;
	fd.close();
	if (!reply || length(reply) < 16 || substr(reply, 0, 2) != '\x4e\x47' ||
		!(ord(reply, 2) & 0x80) || (ord(reply, 3) & 15) != 0 || (ord(reply, 6) << 8 | ord(reply, 7)) < 1)
		exit(1);
}

function dnsPids() {
	const rpc = connect();
	const instances = rpc?.call('service', 'list', { name: 'nagi' })?.nagi?.instances ?? {};
	rpc?.disconnect();
	for (let name in ['dns', 'dns_selector']) {
		const pid = instances[name]?.pid;
		if (type(pid) == 'int' && pid > 1)
			print(pid, '\n');
	}
}

switch (ARGV[0]) {
case 'dns-pids':
	dnsPids();
	break;
case 'probe-dns':
default:
	probeDns();
	break;
}
