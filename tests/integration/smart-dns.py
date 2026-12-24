#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run in an isolated network namespace against an OpenWrt x86-64 rootfs."""
import collections
import ipaddress
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(sys.argv[1]).resolve()
MODULE = Path(__file__).resolve().parents[2] / "packages/nagi/files/usr/lib/nagi/dns-select.uc"
DIRECT = 62101
REMOTE = 62102
FRONT = ("127.0.0.1", 61984)
SELECTOR = ("127.0.0.1", 61985)


def binary(path, *args):
    return [ROOT / "lib/ld-musl-x86_64.so.1", "--library-path", f"{ROOT}/lib:{ROOT}/usr/lib",
            ROOT / path, *args]


def name_wire(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def record(kind, body, owner=b"\xc0\x0c"):
    return owner + struct.pack("!HHIH", kind, 1, 30, len(body)) + body


def read_name(data, at):
    labels = []
    while data[at]:
        if data[at] & 0xc0:
            return ".".join(labels), at + 2
        length = data[at]
        labels.append(data[at + 1:at + 1 + length].decode())
        at += length + 1
    return ".".join(labels), at + 1


class Resolver(socketserver.ThreadingUDPServer):
    daemon_threads = True

    def __init__(self, port, answers):
        super().__init__(("127.0.0.1", port), Reply)
        self.answers = answers
        self.queries = collections.defaultdict(list)


class Reply(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        name, pos = read_name(query, 12)
        kind = struct.unpack_from("!H", query, pos)[0]
        self.server.queries[name].append(time.monotonic())
        # A null fixture means the resolver received the question but never answered.
        if name not in self.server.answers:
            return
        delay, rcode, records = self.server.answers[name]
        time.sleep(delay)
        answers = []
        owner = b"\xc0\x0c"
        if name == "alias.test" and records:
            owner = name_wire("target.test")
            answers.append(record(5, owner))
        for address in records:
            if kind == 16:
                answers.append(record(kind, bytes([len(address)]) + address.encode()))
            else:
                answers.append(record(kind, ipaddress.ip_address(address).packed, owner))
        flags = 0x8180 | rcode
        if name == "truncated.test":
            flags |= 0x0200
        reply = (query[:2] + struct.pack("!5H", flags, 1, len(answers), 0, 0)
                 + query[12:pos + 4] + b"".join(answers))
        sock.sendto(reply, self.client_address)


def ask(name, kind=1, tcp=False, endpoint=FRONT):
    tid = os.urandom(2)
    query = tid + bytes.fromhex("01000001000000000000") + name_wire(name) + struct.pack("!HH", kind, 1)
    start = time.monotonic()
    if tcp:
        with socket.create_connection(endpoint, timeout=5) as peer, peer.makefile("rb") as reader:
            peer.sendall(struct.pack("!H", len(query)) + query)
            answer = reader.read(struct.unpack("!H", reader.read(2))[0])
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(5)
            peer.connect(endpoint)
            peer.send(query)
            answer = peer.recv(8192)
    assert answer[:2] == tid
    _, at = read_name(answer, 12)
    at += 4
    addresses = set()
    for _ in range(struct.unpack_from("!H", answer, 6)[0]):
        _, at = read_name(answer, at)
        rr, _, _, length = struct.unpack_from("!HHIH", answer, at)
        at += 10
        data = answer[at:at + length]
        if rr in (1, 28):
            addresses.add(str(ipaddress.ip_address(data)))
        elif rr == 16:
            addresses.add(data[1:].decode())
        at += length
    return answer[3] & 15, addresses, time.monotonic() - start


def check():
    direct_answers = {
        "direct.test": (0, 0, ["203.0.113.9"]),
        "both.test": (0.20, 0, ["223.5.5.5"]),
        "remote.test": (0.08, 0, ["203.0.113.2"]),
        "mixed.test": (0.08, 0, ["223.5.5.5", "203.0.113.2"]),
        "v6.test": (0.08, 0, ["2400:3200::1"]),
        "negative.test": (0.08, 3, []),
        "alias.test": (0.08, 0, ["223.5.5.7"]),
        "text.test": (0, 0, ["direct-fallback"]),
        "text-fallback.test": (0, 0, ["direct-txt"]),
        "unusable.test": (0, 0, ["203.0.113.3"]),
        "blackhole.test": (0, 0, ["203.0.113.4"]),
    }
    foreign_answers = {
        "proxy.test": (0, 0, ["223.5.5.4"]),
        "both.test": (0.01, 0, ["203.0.113.8"]),
        "remote.test": (0.01, 0, ["203.0.113.8"]),
        "mixed.test": (0.01, 0, ["203.0.113.8"]),
        "silent.test": (0.01, 0, ["203.0.113.8"]),
        "v6.test": (0.01, 0, ["2001:db8::8"]),
        "negative.test": (0.01, 0, ["203.0.113.8"]),
        "alias.test": (0.01, 0, ["203.0.113.8"]),
        "text.test": (0, 0, ["remote-only"]),
        "truncated.test": (0, 0, []),
    }
    processes = []
    with tempfile.TemporaryDirectory() as tmp, Resolver(DIRECT, direct_answers) as direct, Resolver(REMOTE, foreign_answers) as remote:
        work = Path(tmp)
        for server in (direct, remote):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        (work / "china-ip.txt").write_text("223.0.0.0/8\n2400:3200::/32\n")
        conf = work / "smartdns.conf"
        conf.write_text(f"""bind 127.0.0.1:61984
bind-tcp 127.0.0.1:61984
bind 127.0.0.1:61986 -group direct -no-rule-nameserver -no-rule-addr -no-rule-ipset -no-speed-check -no-cache
bind 127.0.0.1:61987 -group foreign -no-rule-nameserver -no-rule-addr -no-rule-ipset -no-speed-check -no-cache
server 127.0.0.1:61985
server 127.0.0.1:{DIRECT} -group direct -exclude-default-group
server 127.0.0.1:{REMOTE} -group foreign -exclude-default-group
nameserver /direct.test/direct
nameserver /proxy.test/foreign
domain-rules /health.nagi.invalid/ -nameserver default -address - -no-cache
address /blocked.test/#
speed-check-mode none
dualstack-ip-selection no
cache-size 32
cache-persist no
log-file /dev/null
""")
        degraded_flag = work / "proxy-degraded"
        try:
            processes.append(subprocess.Popen(binary("usr/bin/ucode", "-L", ROOT / "usr/lib/ucode", MODULE, work, degraded_flag)))
            processes.append(subprocess.Popen(binary("usr/sbin/smartdns", "-f", "-p", "-", "-c", conf)))
            time.sleep(0.25)
            assert all(p.poll() is None for p in processes)
            assert ask("health.nagi.invalid")[:2] == (0, {"127.0.0.1"})
            for name, kind, tcp, expected in (
                ("direct.test", 1, False, "203.0.113.9"),
                ("proxy.test", 1, False, "223.5.5.4"),
                ("both.test", 1, True, "223.5.5.5"),
                ("remote.test", 1, False, "203.0.113.8"),
                ("mixed.test", 1, False, "203.0.113.8"),
                ("v6.test", 28, False, "2400:3200::1"),
                ("negative.test", 1, False, "203.0.113.8"),
                ("alias.test", 1, False, "223.5.5.7"),
                ("silent.test", 1, False, "203.0.113.8"),
                ("text.test", 16, False, "remote-only"),
            ):
                rcode, values, elapsed = ask(name, kind, tcp)
                assert (rcode, values) == (0, {expected}), (name, rcode, values)
                print(f"{name}: {expected} in {elapsed:.3f}s", flush=True)
            assert abs(direct.queries["both.test"][0] - remote.queries["both.test"][0]) < 0.10
            assert "direct.test" not in remote.queries
            assert "proxy.test" not in direct.queries and "text.test" not in direct.queries
            assert not ask("blocked.test")[1]
            assert "blocked.test" not in direct.queries and "blocked.test" not in remote.queries
            rcode, values, _ = ask("unusable.test", endpoint=SELECTOR)
            assert (rcode, values) == (0, {"203.0.113.3"}), (rcode, values)
            # Non-A/AAAA unmatched query falls back to direct when foreign times out instead of returning SERVFAIL.
            rcode, values, _ = ask("text-fallback.test", kind=16, endpoint=SELECTOR)
            assert (rcode, values) == (0, {"direct-txt"}), (rcode, values)

            # Active proxy-degraded flag routes unmatched A and TXT straight to direct without foreign delay.
            degraded_flag.touch()
            rcode, values, elapsed = ask("text.test", kind=16, endpoint=SELECTOR)
            assert (rcode, values) == (0, {"direct-fallback"}) and elapsed < 0.5, (rcode, values, elapsed)
            rcode, values, elapsed = ask("remote.test", endpoint=SELECTOR)
            assert (rcode, values) == (0, {"203.0.113.2"}) and elapsed < 0.5, (rcode, values, elapsed)
            degraded_flag.unlink()
            rcode, values, _ = ask("text.test", kind=16, endpoint=SELECTOR)
            assert (rcode, values) == (0, {"remote-only"}), (rcode, values)

            # Truncated UDP replies (TC=1) must pass through without tripping the foreign circuit breaker.
            for _ in range(6):
                rcode, _, _ = ask("truncated.test", kind=16, endpoint=SELECTOR)
                assert rcode == 0
            rcode, values, _ = ask("text.test", kind=16, endpoint=SELECTOR)
            assert (rcode, values) == (0, {"remote-only"}), (rcode, values)

            # Queue burst (>256) with blackholed foreign evicts stuck foreign queries and trips passive circuit breaker.
            remote.answers.clear()
            sockets = []
            for i in range(270):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setblocking(False)
                q = struct.pack("!H", i + 1) + bytes.fromhex("01000001000000000000") + name_wire(f"burst{i}.test") + struct.pack("!HH", 65, 1)
                s.sendto(q, SELECTOR)
                sockets.append(s)
            time.sleep(0.2)
            rcode, values, elapsed = ask("blackhole.test", endpoint=SELECTOR)
            assert (rcode, values) == (0, {"203.0.113.4"}) and elapsed < 0.5, (rcode, values, elapsed)
            for s in sockets:
                s.close()
        finally:
            for process in processes:
                process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    check()
