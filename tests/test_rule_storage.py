# SPDX-License-Identifier: MPL-2.0
import fcntl
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


class RuleStorageTest(unittest.TestCase):
    def test_prune_keeps_current_and_live_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            rules, run = work / 'rules', work / 'run'
            rules.mkdir()
            run.mkdir()
            current, live, old, unrelated = [rules / (digit * 16) for digit in 'abcd']
            for path in (current, live, old, unrelated):
                path.mkdir()
            for path in (current, live, old):
                (path / 'manifest.json').write_text('{}')
            incoming = rules / '.incoming.fixture0'
            incoming.mkdir()
            (rules / 'current').symlink_to(current.name)
            (run / 'rules-path').write_text(str(live) + '\n')
            script = (Path(__file__).resolve().parents[1] / 'packages/nagi/files/usr/lib/nagi/update.sh').read_text()
            for name, original, destination in [
                ('root', '/etc/nagi/rules', rules), ('run', '/var/run/nagi', run)
            ]:
                assignment = f'{name}={original}\n'
                self.assertIn(assignment, script)
                script = script.replace(assignment, f'{name}={shlex.quote(str(destination))}\n', 1)

            with (run / 'update.lock').open('w') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                subprocess.run(['sh', '-s', '--', 'prune'], input=script, text=True, check=True)
                self.assertTrue(old.is_dir())

            subprocess.run(['sh', '-s', '--', 'prune'], input=script, text=True, check=True)
            self.assertFalse(old.exists())
            self.assertFalse(incoming.exists())
            self.assertTrue(current.is_dir())
            self.assertTrue(live.is_dir())
            self.assertTrue(unrelated.is_dir())

            (run / 'rules-path').write_text(str(current) + '\n')
            subprocess.run(['sh', '-s', '--', 'prune'], input=script, text=True, check=True)
            self.assertFalse(live.exists())
            self.assertTrue(current.is_dir())
