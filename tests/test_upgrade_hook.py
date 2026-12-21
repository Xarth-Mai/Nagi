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

    def test_uci_defaults_migrates_only_old_default_probe_url(self):
        script = (Path(__file__).resolve().parents[1] / 'packages/nagi/files/etc/uci-defaults/90-nagi-product').read_text()
        stub = r'''
uci() {
	case "$1 $2 $3" in
		"-q get nagi.main") return 0 ;;
		"-q get nagi.dns.domestic") return 1 ;;
		"-q get nagi.dns.probe_url") printf '%s\n' "$OLD_PROBE" ;;
		"-q get nagi.rules.adblock") return 1 ;;
		"-q get nagi.main.ads") printf '%s\n' "${OLD_ADS:-1}" ;;
		"-q get nagi.main.privacy") printf '%s\n' "${OLD_PRIVACY:-1}" ;;
		"set nagi.dns.probe_url="*|"set nagi.rules.adblock="*) printf '%s\n' "$2" >>"$LOG" ;;
	esac
	return 0
}
'''
        for old, ads, privacy, expected in [
            ('https://www.gstatic.com/generate_204', '1', '1',
             ['nagi.dns.probe_url=https://cp.cloudflare.com/generate_204', 'nagi.rules.adblock=1']),
            ('https://custom.example/204', '0', '0', ['nagi.rules.adblock=0']),
            ('https://custom.example/204', '0', '1', ['nagi.rules.adblock=1']),
        ]:
            with self.subTest(old=old, ads=ads, privacy=privacy), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / 'uci.log'
                subprocess.run(
                    ['sh', '-s'],
                    input=stub + '\n' + script,
                    text=True,
                    env={**os.environ, 'OLD_PROBE': old, 'OLD_ADS': ads, 'OLD_PRIVACY': privacy, 'LOG': str(log)},
                    check=True,
                )
                lines = log.read_text().splitlines() if log.exists() else []
                self.assertEqual(lines, expected)
