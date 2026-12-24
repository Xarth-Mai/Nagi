// SPDX-License-Identifier: MPL-2.0
'use strict';

import * as fs from 'fs';
import * as socket from 'socket';
import * as uloop from 'uloop';
import { selectDnsPort, directDnsPort, foreignDnsPort, require } from './config.uc';

// All three sockets are private to the loopback path between SmartDNS listeners.
const packetLimit = 8192;
const pendingLimit = 256;
const hedgeDelay = 25;
const directPreference = 20;
const queryTimeout = 2500;
const foreignFailLimit = 3;
const foreignCooldown = 10;
const degradedFlag = ARGV[1];
const pending = {};
let nextId = 0, outstanding = 0, seq = 0;
let foreignFails = 0, degradedUntil = 0, probingForeign = false, wasFileDegraded = false;

function packIntervals(ranges, width) {
	sort(ranges, (a, b) => a[0] < b[0] ? -1 : a[0] == b[0] ? 0 : 1);
	let merged = [];
	for (let range in ranges) {
		const previous = merged[-1];
		if (!previous || range[0] > previous[1])
			push(merged, range);
		else if (range[1] > previous[1])
			previous[1] = range[1];
	}
	return { intervals: join('', map(merged, (range) => range[0] + range[1])), width };
}

function readMainland(path) {
	const data = fs.readfile(path);
	require(data, 'Rules for smart DNS are missing');
	let v4 = [], v6 = [];
	for (let line in split(data, '\n')) {
		if (!line)
			continue;
		const parts = split(line, '/');
		const size = index(parts[0], ':') >= 0 ? 16 : 4;
		const address = iptoarr(parts[0]), prefix = +parts[1];
		require(length(address) == size && length(parts) == 2 && prefix >= 8 && prefix <= size * 8,
			'Rules for smart DNS contain an invalid range');
		let low = [], high = [];
		for (let i = 0; i < size; i++) {
			const hostBits = max(0, min(8, (i + 1) * 8 - prefix));
			const hostMask = (1 << hostBits) - 1;
			push(low, address[i] & ~hostMask);
			push(high, address[i] | hostMask);
		}
		push(size == 4 ? v4 : v6, [hexenc(chr(...low)), hexenc(chr(...high))]);
	}
	return { '1': packIntervals(v4, 8), '28': packIntervals(v6, 32) };
}

const mainland = readMainland(ARGV[0] + '/china-ip.txt');
gc('collect');

function contains(ranges, address) {
	const intervals = ranges.intervals, width = ranges.width;
	let low = 0, high = length(intervals) / (width * 2);
	while (low < high) {
		const mid = (low + high) >> 1;
		const offset = mid * width * 2;
		if (address < substr(intervals, offset, width))
			high = mid;
		else if (address > substr(intervals, offset + width, width))
			low = mid + 1;
		else
			return true;
	}
	return false;
}

function read16(data, offset) {
	return ord(data, offset) << 8 | ord(data, offset + 1);
}

// Return the position after a wire name. Only answer owners may be compressed.
function afterName(data, offset, compressed) {
	const start = offset;
	while (offset < length(data) && offset - start < 255) {
		const count = ord(data, offset++);
		if (count == 0)
			return offset;
		if (count >= 192 && compressed && offset < length(data))
			return offset + 1;
		if (count > 63)
			break;
		offset += count;
	}
	return null;
}

function question(data) {
	if (length(data) < 17 || read16(data, 4) != 1)
		return null;
	const end = afterName(data, 12, false);
	if (!end || end + 4 > length(data))
		return null;
	return { end: end + 4, type: read16(data, end), cls: read16(data, end + 2),
		key: hexenc(lc(substr(data, 12, end - 13)) + substr(data, end - 1, 5)) };
}

function acceptsDirect(data, q) {
	// TC and nonzero RCODE make the direct response unsuitable for admission.
	if ((ord(data, 2) & 2) || (ord(data, 3) & 15))
		return false;
	const size = q.type == 1 ? 4 : 16;
	let offset = q.end, addressFound = false;
	for (let left = read16(data, 6); left > 0; left--) {
		const rr = afterName(data, offset, true);
		if (!rr || rr + 10 > length(data))
			return false;
		const rdlength = read16(data, rr + 8);
		offset = rr + 10 + rdlength;
		if (offset > length(data))
			return false;
		if (read16(data, rr) == q.type && read16(data, rr + 2) == 1) {
			if (rdlength != size || !contains(mainland['' + q.type], hexenc(substr(data, rr + 10, size))))
				return false;
			addressFound = true;
		}
	}
	return addressFound;
}

function open(port, listener) {
	const fd = socket.create(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK);
	const endpoint = { address: '127.0.0.1', port };
	require(fd && (listener ? fd.bind(endpoint) : fd.connect(endpoint)), 'Cannot open smart DNS socket');
	return fd;
}

const listener = open(selectDnsPort, true);
const direct = open(directDnsPort, false);
const foreign = open(foreignDnsPort, false);

function validReply(data) {
	const rcode = ord(data, 3) & 15;
	// Allow TC=1 so SmartDNS retries over TCP instead of treating truncated UDP replies as failures.
	return rcode == 0 || rcode == 3;
}

function noteForeignFail(item) {
	if (item.countedForeign)
		return;
	item.countedForeign = true;
	if (item.isProbe)
		probingForeign = false;
	if (foreignFails < foreignFailLimit)
		foreignFails++;
	if (foreignFails >= foreignFailLimit)
		degradedUntil = clock(true)[0] + foreignCooldown;
}

function noteForeignOk(item) {
	item.countedForeign = true;
	foreignFails = 0;
	degradedUntil = 0;
	probingForeign = false;
}

function proxyBypass() {
	const fileDegraded = !!(degradedFlag && fs.access(degradedFlag));
	if (fileDegraded) {
		wasFileDegraded = true;
		return true;
	}
	if (wasFileDegraded) {
		wasFileDegraded = false;
		foreignFails = 0;
		degradedUntil = 0;
		probingForeign = false;
	}
	if (foreignFails < foreignFailLimit)
		return false;
	if (clock(true)[0] < degradedUntil || probingForeign)
		return true;
	return false;
}

function errorReply(data, q, peer) {
	const flags = chr(0x80 | (ord(data, 2) & 1), 0x82);
	listener.send(substr(data, 0, 2) + flags + hexdec('0001000000000000') +
		substr(data, 12, q.end - 12), 0, peer);
}

function finish(id, reply) {
	const item = pending[id];
	item.timer.cancel();
	item.hedge?.cancel();
	if (item.isProbe && !item.countedForeign)
		probingForeign = false;
	delete pending[id];
	outstanding--;
	if (reply)
		listener.send(substr(item.query, 0, 2) + substr(reply, 2), 0, item.peer);
	else
		errorReply(item.query, item.q, item.peer);
}

function evictOldestForeign() {
	let victimId = null, victim = null;
	for (let id in pending) {
		const item = pending[id];
		if (!item.waitingDirect && item.sentForeign && (!victim || item.seq < victim.seq)) {
			victimId = id;
			victim = item;
		}
	}
	if (!victim)
		return false;
	noteForeignFail(victim);
	finish(victimId, victim.remote ?? victim.local);
	return true;
}

function fallbackDirect(item) {
	if (item.waitingDirect || item.triedDirect || item.local)
		return false;
	item.triedDirect = true;
	if (direct.send(item.wire) != length(item.wire))
		return false;
	item.directOnly = true;
	item.waitingDirect = true;
	item.timer.set(1000);
	return true;
}

function sendForeign(item) {
	if (item.sentForeign)
		return;
	item.sentForeign = true;
	if (item.isProbe)
		probingForeign = true;
	item.hedge?.cancel();
	foreign.send(item.wire);
}

function receiveQuery() {
	const peer = {};
	const data = listener.recv(packetLimit, 0, peer);
	const q = data && question(data);
	if (!q || ord(data, 2) & 0xf8 || q.cls != 1)
		return;

	// Local liveness probe used by the DNS lease, independent of the proxy uplink.
	if (q.type == 1 && q.key == '066865616c7468046e61676907696e76616c69640000010001') {
		listener.send(substr(data, 0, 2) + hexdec('81800001000100000000') +
			substr(data, 12, q.end - 12) + hexdec('c00c000100010000000000047f000001'), 0, peer);
		return;
	}
	if (outstanding >= pendingLimit && !evictOldestForeign()) {
		errorReply(data, q, peer);
		return;
	}
	const bypass = proxyBypass();
	const isProbe = !bypass && foreignFails >= foreignFailLimit;
	while (pending[nextId])
		nextId = (nextId + 1) & 0xffff;
	const id = nextId;
	nextId = (nextId + 1) & 0xffff;
	const wire = chr(id >> 8, id & 255) + substr(data, 2);
	if (bypass) {
		if (direct.send(wire) != length(wire)) {
			errorReply(data, q, peer);
			return;
		}
		const item = { query: data, q, peer, wire, seq: ++seq, directOnly: true, waitingDirect: true };
		pending[id] = item;
		outstanding++;
		item.timer = uloop.timer(queryTimeout, () => finish(id, null));
		return;
	}
	const waitingDirect = ('' + q.type) in mainland && direct.send(wire) == length(wire);
	const item = { query: data, q, peer, wire, seq: ++seq, isProbe, waitingDirect, triedDirect: waitingDirect };
	pending[id] = item;
	outstanding++;
	item.timer = uloop.timer(queryTimeout, () => {
		if (item.sentForeign && !item.remote)
			noteForeignFail(item);
		if (!item.remote && !item.local && fallbackDirect(item))
			return;
		finish(id, item.remote ?? item.local);
	});
	if (item.waitingDirect)
		item.hedge = uloop.timer(hedgeDelay, () => sendForeign(item));
	else
		sendForeign(item);
}

function receiveReply(fd, isDirect) {
	const data = fd.recv(packetLimit);
	const q = data && question(data);
	if (!q || !(ord(data, 2) & 0x80))
		return;
	const id = read16(data, 0);
	const item = pending[id];
	if (!item || q.key != item.q.key)
		return;
	if (isDirect) {
		if (!item.waitingDirect)
			return;
		if (item.directOnly || acceptsDirect(data, q)) {
			finish(id, data);
		} else {
			if (validReply(data))
				item.local = data;
			item.waitingDirect = false;
			if (item.remote)
				finish(id, item.remote);
			else if (item.foreignFailed)
				finish(id, item.local);
			else
				sendForeign(item);
		}
	} else if (!validReply(data)) {
		noteForeignFail(item);
		item.foreignFailed = true;
		if (!item.waitingDirect) {
			if (!item.local && fallbackDirect(item))
				return;
			finish(id, item.local ?? data);
		}
	} else {
		noteForeignOk(item);
		if (item.waitingDirect) {
			if (item.remote)
				return;
			item.remote = data;
			if (item.timer.remaining() > directPreference)
				item.timer.set(directPreference);
		} else {
			finish(id, data);
		}
	}
}

uloop.init();
uloop.handle(listener, receiveQuery, uloop.ULOOP_READ);
uloop.handle(direct, () => receiveReply(direct, true), uloop.ULOOP_READ);
uloop.handle(foreign, () => receiveReply(foreign, false), uloop.ULOOP_READ);
uloop.run();
