# SPDX-License-Identifier: MPL-2.0
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / 'packages/nagi/files/etc/uci-defaults/90-nagi-product'
DEFAULTS = {
    'nagi.rules.adblock': '1',
    'nagi.rules.tcp_proxy_mode': 'common',
    'nagi.rules.udp_proxy_mode': 'dns',
    'nagi.rules.tcp_block_mode': 'none',
    'nagi.rules.udp_block_mode': 'quic',
}


class PortMigrationTest(unittest.TestCase):
    def migrate(self, changes):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            state = path / 'state.json'
            state.write_text(json.dumps({'nagi.main': 'main', 'nagi.rules': 'rules', **changes}))
            uci = path / 'uci'
            uci.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
state = Path(os.environ['UCI_STATE'])
data = json.loads(state.read_text())
args = [arg for arg in sys.argv[1:] if arg != '-q']
command, key = args
if command == 'get':
    if key not in data:
        sys.exit(1)
    value = data[key]
    print(' '.join(value) if isinstance(value, list) else value)
elif command == 'set':
    key, value = key.split('=', 1)
    data[key] = value
elif command == 'delete':
    if key not in data:
        sys.exit(1)
    del data[key]
elif command != 'commit':
    sys.exit(2)
state.write_text(json.dumps(data))
''')
            uci.chmod(0o700)
            env = {**os.environ, 'PATH': directory + ':' + os.environ['PATH'], 'UCI_STATE': str(state)}
            # Never access host rule storage; test UCI migration only.
            script = HOOK.read_text().replace('/etc/nagi/rules', str(path / 'missing-rules'))
            subprocess.run(['sh', '-c', script], env=env, check=True)
            first = json.loads(state.read_text())
            subprocess.run(['sh', '-c', script], env=env, check=True)
            self.assertEqual(first, json.loads(state.read_text()))
            self.assertNotIn('nagi.main.udp', first)
            return {key: value for key, value in first.items() if key.startswith('nagi.rules.')}

    def test_defaults_and_legacy_enabled(self):
        for legacy in ({}, {'nagi.main.udp': '1'}):
            with self.subTest(legacy=legacy):
                self.assertEqual(DEFAULTS, self.migrate(legacy))

    def test_legacy_disabled(self):
        self.assertEqual({**DEFAULTS, 'nagi.rules.udp_proxy_mode': 'custom'},
                         self.migrate({'nagi.main.udp': '0'}))

    def test_preserves_new_config(self):
        custom = {**DEFAULTS, 'nagi.rules.udp_proxy_mode': 'all',
                  'nagi.rules.tcp_proxy_mode': 'custom',
                  'nagi.rules.tcp_proxy_ports': ['80', '10000-20000'],
                  'nagi.rules.udp_block_mode': 'none',
                  'nagi.rules.udp_block_ports': ['8443']}
        self.assertEqual(custom, self.migrate({**custom, 'nagi.main.udp': '0'}))


if __name__ == '__main__':
    unittest.main()
