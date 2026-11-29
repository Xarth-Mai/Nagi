#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise additional Shadowsocks methods using official x86_64 packages."""
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(sys.argv[1]).resolve()
LOOPBACK = '127.0.0.1'


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(self.rfile.read(4))


def allocate_port():
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def stop(process):
    process.terminate()
    process.wait(timeout=5)


def start(binary, config, payload, stack):
    config.write_text(json.dumps(payload))
    process = subprocess.Popen([
        ROOT / 'lib/ld-musl-x86_64.so.1', '--library-path', f'{ROOT}/lib:{ROOT}/usr/lib',
        ROOT / f'usr/bin/{binary}', '-c', config
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stack.callback(stop, process)
    return process


def connect(port, process):
    for _ in range(50):
        assert process.poll() is None, 'Shadowsocks local process exited'
        try:
            return socket.create_connection((LOOPBACK, port), timeout=1)
        except ConnectionRefusedError:
            time.sleep(.02)
    raise TimeoutError('Local SOCKS5 port did not open')


def check(method, key, directory, echo_port):
    remote, local = allocate_port(), allocate_port()
    config = dict(server=LOOPBACK, server_port=remote, method=method, password=key, mode='tcp_only')
    with ExitStack() as stack:
        server = start('ssserver', directory / 'server.json', config, stack)
        client = start('sslocal', directory / 'local.json', {
            **config, 'local_address': LOOPBACK, 'local_port': local
        }, stack)
        with connect(local, client) as sock, sock.makefile('rb') as reply:
            assert server.poll() is None
            sock.sendall(b'\x05\x01\x00')
            assert reply.read(2) == b'\x05\x00'
            sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(LOOPBACK) + echo_port.to_bytes(2, 'big'))
            assert reply.read(2) == b'\x05\x00'
            assert reply.read(2) == b'\x00\x01'
            reply.read(6)
            sock.sendall(b'nagi')
            assert reply.read(4) == b'nagi'
    print(f'{method}: SOCKS5 → Shadowsocks → target passed', flush=True)


def main():
    key16 = base64.b64encode(bytes(range(16))).decode()
    key32 = base64.b64encode(bytes(range(32))).decode().rstrip('=')
    with tempfile.TemporaryDirectory() as directory, socketserver.TCPServer((LOOPBACK, 0), Echo) as echo:
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        for method, key in [
            ('chacha20-ietf-poly1305', 'fixture-password'),
            ('aes-128-ctr', 'fixture-password'),
            ('2022-blake3-aes-128-gcm', key16),
            ('2022-blake3-aes-256-gcm', key32),
            ('2022-blake3-chacha20-poly1305', key32),
            ('none', ''),
        ]:
            check(method, key, Path(directory), echo.server_address[1])


if __name__ == '__main__':
    main()
