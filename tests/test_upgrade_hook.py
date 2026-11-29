# SPDX-License-Identifier: MPL-2.0
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


class UpgradeHookTest(unittest.TestCase):
    def test_stops_only_live_upgrades(self):
        recipe = Path(__file__).resolve().parents[1] / 'packages/nagi/Makefile'
        hook = re.search(r'^define Package/nagi/preinst\n(.*?)^endef$', recipe.read_text(), re.M | re.S)
        if hook is None:
            self.fail('APK needs a pre-upgrade hook')
        with tempfile.TemporaryDirectory() as directory:
            init = Path(directory) / 'nagi'
            init.write_text('#!/bin/sh\nprintf "%s\\n" "$1"\n')
            init.chmod(0o700)
            script = hook[1].replace('$$', '$').replace('/etc/init.d/nagi', str(init))
            for upgrade, root, skip, expected in [
                ('1', '', '', 'stop\n'), ('', '', '', ''),
                ('1', '/image', '', ''), ('1', '', '1', ''),
            ]:
                with self.subTest(upgrade=upgrade, root=root, skip=skip):
                    result = subprocess.check_output(['sh', '-c', script], text=True, env={
                        **os.environ, 'PKG_UPGRADE': upgrade, 'IPKG_INSTROOT': root, 'IPKG_NO_SCRIPT': skip,
                    })
                    self.assertEqual(result, expected)
