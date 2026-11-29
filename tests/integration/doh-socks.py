#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""SOCKS5 authentication, TLS validation and DoH hostname bootstrap."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

ROOT = Path(sys.argv[1]).resolve()
TARGET = ("127.20.0.3", 8443)
TUNNEL = ("127.20.0.4", 1080)
BOOTSTRAP = ("127.20.0.5", 15353)
HOSTNAME = "doh.nagi-probe.net"
SENT = threading.Event()
RESOLVED = threading.Event()


class ConnectionErrors:
    def handle_error(self, request, address):
        if not isinstance(sys.exception(), (BrokenPipeError, ConnectionResetError)):
            super().handle_error(request, address)


class FixtureHTTP(ConnectionErrors, ThreadingHTTPServer):
    pass


class FixtureSOCKS(ConnectionErrors, socketserver.ThreadingTCPServer):
    pass


class BootstrapHandler(socketserver.BaseRequestHandler):
    def handle(self):
        message, sock = self.request
        end = message.index(b"\0", 12) + 5
        question = message[12:end]
        if question[:-4] != b"\x03doh\x0anagi-probe\x03net\0":
            return
        ipv4 = question[-4:-2] == b"\0\x01"
        answer = bytes.fromhex("c00c000100010000001e0004") + socket.inet_aton(TARGET[0]) if ipv4 else b""
        header = bytes.fromhex("81800001000100000000" if ipv4 else "81800001000000000000")
        sock.sendto(message[:2] + header + question + answer, self.client_address)
        if ipv4:
            RESOLVED.set()


class DNSHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, packet):
        end = packet.index(b"\0", 12) + 5
        result = packet[:2] + bytes.fromhex("81800001000100000000") + packet[12:end]
        result += bytes.fromhex("c00c000100010000001e0004") + socket.inet_aton("192.0.2.20")
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result)

    def do_GET(self):
        encoded = parse_qs(urlsplit(self.path).query)["dns"][0]
        self.answer(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))

    def do_POST(self):
        self.answer(self.rfile.read(int(self.headers["Content-Length"])))


class SocksHandler(socketserver.StreamRequestHandler):
    def handle(self):
        v, count = self.rfile.read(2)
        assert v == 5 and 2 in self.rfile.read(count)
        self.wfile.write(b"\x05\x02")
        v, count = self.rfile.read(2)
        assert v == 1
        user = self.rfile.read(count)
        password = self.rfile.read(self.rfile.read(1)[0])
        if (user, password) != (b"test:user", b"test@pass/word"):
            self.wfile.write(b"\x01\x01")
            return
        self.wfile.write(b"\x01\x00")
        assert self.rfile.read(4) == b"\x05\x01\x00\x01"
        address = socket.inet_ntoa(self.rfile.read(4))
        port = int.from_bytes(self.rfile.read(2), "big")
        assert (address, port) == TARGET
        with socket.create_connection(TARGET) as endpoint:
            self.wfile.write(b"\x05\x00\x00\x01" + b"\0" * 6)
            SENT.set()
            while True:
                ready, _, _ = select.select([self.connection, endpoint], [], [], 3)
                for source in ready:
                    data = source.recv(8192)
                    if not data:
                        return
                    (endpoint if source is self.connection else self.connection).sendall(data)
                if not ready:
                    return


def query():
    txid = os.urandom(2)
    packet = txid + bytes.fromhex("01000001000000000000") + b"\x07foreign\x07example\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(4)
        client.sendto(packet, ("127.0.0.1", 61984))
        result = client.recv(4096)
    assert result[:2] == txid
    return result[6:8] == b"\0\x01" and result[-4:] == socket.inet_aton("192.0.2.20")


def smartdns(path):
    return subprocess.Popen([
        ROOT / "lib/ld-musl-x86_64.so.1", "--library-path", f"{ROOT}/lib:{ROOT}/usr/lib",
        ROOT / "usr/sbin/smartdns", "-f", "-p", "-", "-c", path
    ])


def main(temp):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    key, cert = temp / "key.pem", temp / "cert.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=fixture", "-addext", f"subjectAltName=IP:{TARGET[0]},DNS:{HOSTNAME}",
        "-keyout", key, "-out", cert
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with (FixtureHTTP(TARGET, DNSHandler) as doh, FixtureSOCKS(TUNNEL, SocksHandler) as socks,
          socketserver.UDPServer(BOOTSTRAP, BootstrapHandler) as bootstrap):
        doh.socket = context.wrap_socket(doh.socket, server_side=True)
        for service in (doh, socks, bootstrap):
            threading.Thread(target=service.serve_forever, daemon=True).start()
        for trusted, credential in [(True, "test%40pass%2Fword"), (False, "test%40pass%2Fword"), (True, "bad")]:
            SENT.clear()
            config = temp / "smartdns.conf"
            config.write_text(f"""bind 127.0.0.1:61984
speed-check-mode none
cache-size 0
log-file /dev/null
{'ca-file ' + str(cert) if trusted else ''}
proxy-server socks5://test%3Auser:{credential}@{TUNNEL[0]}:{TUNNEL[1]} -name fixture
server-https https://{TARGET[0]}:{TARGET[1]}/dns-query -proxy fixture
""")
            process = smartdns(config)
            try:
                time.sleep(0.4)
                assert process.poll() is None
                try:
                    passed = query()
                except TimeoutError:
                    passed = False
                assert passed == (trusted and credential != "bad"), (trusted, credential, passed)
                if credential != "bad":
                    assert SENT.is_set(), "SOCKS CONNECT was not used"
                print(f"Trusted certificate={trusted}, valid auth={credential != 'bad'}: DNS answer={passed}", flush=True)
            finally:
                process.terminate()
                process.wait(timeout=5)

        config.write_text(f"""bind 127.0.0.1:61984 -group direct -no-rule-nameserver
speed-check-mode none
cache-size 0
cache-persist no
log-file /dev/null
ca-file {cert}
server {BOOTSTRAP[0]}:{BOOTSTRAP[1]} -bootstrap-dns -exclude-default-group
server-https https://{HOSTNAME}:{TARGET[1]}/dns-query -group direct -exclude-default-group
""")
        process = smartdns(config)
        try:
            assert RESOLVED.wait(6), "SmartDNS did not resolve its DoH hostname through the bootstrap resolver"
            for _ in range(6):
                time.sleep(1)
                if query():
                    break
            else:
                raise AssertionError("DoH query failed after bootstrap")
            print("Cold start: hostname resolved through bootstrap, TLS validated and DoH answered", flush=True)
        finally:
            process.terminate()
            process.wait(timeout=5)


with tempfile.TemporaryDirectory() as directory:
    main(Path(directory))
