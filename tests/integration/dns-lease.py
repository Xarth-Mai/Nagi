#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run against the matching x86 rootfs inside an isolated user/network namespace."""
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(sys.argv[1]).resolve()
LOADER = ROOT / "lib/ld-musl-x86_64.so.1"
processes = []


def command(name, *args):
    return [LOADER, "--library-path", f"{ROOT}/lib:{ROOT}/usr/lib", ROOT / name, *args]


def nft(batch):
    subprocess.run(command("usr/sbin/nft", "-f", "-"), input=batch, text=True, check=True)


def server(address, port, answer):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))

    def run():
        while True:
            packet, sender = sock.recvfrom(4096)
            # Answer exactly the questions emitted by this fixture.
            end = packet.index(b"\0", 12) + 5
            response = packet[:2] + bytes.fromhex("81800001000100000000") + packet[12:end]
            response += bytes.fromhex("c00c000100010000001e0004") + socket.inet_aton(answer)
            sock.sendto(response, sender)

    threading.Thread(target=run, daemon=True).start()
    return sock


def query(name, expected=None, seconds=1):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(seconds)
    transaction = os.urandom(2)
    encoded = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    request = transaction + bytes.fromhex("01000001000000000000") + encoded + bytes.fromhex("0000010001")
    with sock:
        sock.sendto(request, ("127.0.0.1", 1053))
        answer = sock.recv(4096)
    assert answer[:2] == transaction
    if expected is None:
        assert struct.unpack("!H", answer[6:8])[0] == 0, answer.hex()
    else:
        assert answer[-4:] == socket.inet_aton(expected), answer.hex()
    print(f"{name}: {expected or 'no address'}", flush=True)


def main(tmp):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    native = server("127.20.0.2", 53, "192.0.2.2")
    smart = server("127.20.0.3", 53, "192.0.2.3")
    local = server("127.20.0.4", 53, "192.0.2.4")
    conf = tmp / "smartdns.conf"
    conf.write_text("""bind 127.0.0.1:61984
speed-check-mode none
cache-size 0
log-file /dev/null
server 127.20.0.3
address /ads.example/#
address /allowed.ads.example/-
""")
    processes.append(subprocess.Popen(command("usr/sbin/smartdns", "-x", "-f", "-p", "-", "-c", conf)))
    processes.append(subprocess.Popen(command(
        "usr/sbin/dnsmasq", "--conf-file=/dev/null", "--no-daemon", "--no-resolv",
        "--user=root", "--pid-file=", "--port=1053", "--cache-size=0", "--listen-address=127.0.0.1",
        "--server=127.20.0.2", "--server=/local.example/127.20.0.4")))
    time.sleep(0.5)
    for process in processes:
        assert process.poll() is None, (process.args, process.poll())
    query("before.example", "192.0.2.2")
    nft("""table inet nagi_test {
    set lease { type inet_service; flags timeout; timeout 4s; }
    chain out { type nat hook output priority -101; policy accept;
        meta skuid 0 ip daddr 127.20.0.2 udp dport @lease redirect to :61984
    }
}
add element inet nagi_test lease { 53 }
""")
    query("intercepted.example", "192.0.2.3")
    query("local.example", "192.0.2.4")
    query("ads.example")
    query("allowed.ads.example", "192.0.2.3")
    processes[0].send_signal(signal.SIGSTOP)
    try:
        query("frozen.example")
    except TimeoutError:
        print("SmartDNS SIGSTOP before lease expiry: query timeout", flush=True)
    else:
        raise AssertionError("Frozen SmartDNS unexpectedly answered")
    time.sleep(4)
    query("expired.example", "192.0.2.2")
    for sock in (native, smart, local):
        sock.close()


try:
    with tempfile.TemporaryDirectory() as temp:
        main(Path(temp))
finally:
    for process in processes:
        process.kill()
        process.wait()
