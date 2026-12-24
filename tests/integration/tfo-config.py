#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Emit a ucode test of the production proxy config generator."""
from pathlib import Path

source = Path(__file__).resolve().parents[2] / 'packages/nagi/files/usr/lib/nagi/service.uc'
listener = source.read_text().split('function listener(', 1)[1].split('\nfunction ', 1)[0]
print('''let rendered;
const fs = { writefile: (path, data) => { rendered = data; } };
const run = '/unused', proxyPort = 1234, socksPort = 1235;
function listener(''' + listener)
print('''
for (let method in ['aes-128-gcm', 'none', 'plain']) {
    listener({ mode: 'ss', method, port: 1236 }, '127.0.0.1');
    const config = json(rendered);
    if (config.fast_open !== (method == 'aes-128-gcm')) die('incorrect SS fast_open: ' + method);
    if (config.no_delay !== true || config.keep_alive !== 15) die('incorrect SS latency options: ' + method);
}
listener({ mode: 'socks5', port: 1236 }, '127.0.0.1');
if (index(rendered, '\\n  tcp-fastopen: true\\n') == -1) die('SOCKS5 fast open missing');
if (index(rendered, '\\n  connect-timeout: 5000\\n') == -1) die('SOCKS5 connect-timeout missing');
print('TFO config fixture passed\\n');''')
