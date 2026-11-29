// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as socket from 'socket';
const server = ARGV[0] == 'serve';
const dns = ARGV[1] == 'dns';
const udp = dns || ARGV[1] == 'udp';
const address = ARGV[2];
const port = +ARGV[3];
const sock = socket.create(index(address, ':') >= 0 ? socket.AF_INET6 : socket.AF_INET,
	udp ? socket.SOCK_DGRAM : socket.SOCK_STREAM);
const endpoint = { address, port };
if (!server) {
	if (ARGV[4] && !sock.bind({ address: ARGV[4], port: 0 }))
		die('Client bind failed');
	if (!sock.connect(endpoint))
		die('Client connect failed');
	sock.send('nagi');
	const data = sock.recv(1024);
	if (data == null)
		die('Client read failed');
	print(data, '\n');
	exit(0);
}
sock.setopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1);
if (!sock.bind(endpoint))
	die('Server bind failed');
if (!udp && !sock.listen(8))
	die('Server listen failed');
while (true) {
	if (udp) {
		const sender = {};
		const data = sock.recv(4096, 0, sender);
		if (data == null)
			continue;
		if (dns) {
			const end = index(substr(data, 12), chr(0)) + 17;
			if (end >= 17 && end <= length(data))
				sock.send(substr(data, 0, 2) + hexdec('81800001000100000000') +
					substr(data, 12, end - 12) + hexdec('c00c000100010000001e0004c81e0103'), 0, sender);
		} else {
			sock.send(sender.address, 0, sender);
		}
	} else {
		const peer = sock.accept();
		if (peer) {
			peer.recv(256);
			peer.send(peer.peername().address);
			peer.close();
		}
	}
}
