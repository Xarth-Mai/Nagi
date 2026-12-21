# SPDX-License-Identifier: MPL-2.0
import fcntl
import os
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

    def test_update_failure_preserves_current_rules_and_reports_outcome(self):
        script = (Path(__file__).resolve().parents[1] / 'packages/nagi/files/usr/lib/nagi/update.sh').read_text()
        script = script.replace('root=/etc/nagi/rules', 'root="$FIXTURE/rules"', 1)
        script = script.replace('run=/var/run/nagi', 'run="$FIXTURE/run"', 1)
        script = script.replace('/etc/init.d/nagi restart', 'restart_nagi')
        fixtures = r'''
ucode() {
    case "$2" in
        source) printf 'https://fixture.invalid/rules %s/key\n' "$FIXTURE" ;;
        verify) printf 'bbbbbbbbbbbbbbbb\n' ;;
        trial) [ "$FAIL_AT" != trial_crash ]; return $? ;;
    esac
}
curl() {
    while [ "$1" != --output ]; do shift; done
    printf 'candidate\n' >"$2"
}
usign() { :; }
uci() { printf '1\n'; }
logger() { :; }
sync() { [ "$FAIL_AT" != sync ]; }
sleep() { :; }
grep() {
    case "$*" in
        */proc/net/tcp*) [ "$FAIL_AT" != trial_crash ]; return $? ;;
    esac
    command grep "$@"
}
mv() {
    if [ "$FAIL_AT" = commit ] && [ "$1" = -Tf ]; then return 1; fi
    command mv "$@"
}
restart_nagi() {
    if [ -n "${NAGI_RULES_TRIAL:-}" ]; then
        printf 'trial\n' >>"$FIXTURE/restarts"
        [ "$FAIL_AT" != trial ] && [ "$FAIL_AT" != restore ] && [ "$FAIL_AT" != restore_error ] || return 1
        printf 'starting\n' >"$FIXTURE/run/lifecycle"
        if [ "$FAIL_AT" = trial_crash ]; then
            printf 'degraded degraded dns_probe\n' >"$FIXTURE/run/state"
        else
            printf 'healthy healthy none\n' >"$FIXTURE/run/state"
        fi
        return 0
    fi
    printf 'restore\n' >>"$FIXTURE/restarts"
    if [ "$FAIL_AT" = restore_error ]; then
        printf 'error\n' >"$FIXTURE/run/lifecycle"
        return 0
    fi
    [ "$FAIL_AT" != restore ] || return 1
    printf 'starting\n' >"$FIXTURE/run/lifecycle"
    return 0
}
'''
        for failure, outcome, restarts in [
            ('sync', 'update_failed', []),
            ('trial', 'rolled_back', ['trial', 'restore']),
            ('trial_crash', 'rolled_back', ['trial', 'restore']),
            ('commit', 'rolled_back', ['trial', 'restore']),
            ('restore', 'rollback_failed', ['trial', 'restore']),
            ('restore_error', 'rollback_failed', ['trial', 'restore']),
        ]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                rules, run = work / 'rules', work / 'run'
                previous = rules / 'aaaaaaaaaaaaaaaa'
                previous.mkdir(parents=True)
                (previous / 'manifest.json').write_text('previous\n')
                (rules / 'current').symlink_to(previous.name)
                run.mkdir()
                (run / 'generation').touch()
                (work / 'key').write_text('fixture\n')
                (work / 'restarts').touch()
                process = subprocess.run(['sh', '-s'], input=fixtures + script, text=True,
                                         env={**os.environ, 'FIXTURE': directory, 'FAIL_AT': failure})
                self.assertNotEqual(process.returncode, 0)
                self.assertEqual((rules / 'current').resolve(), previous)
                self.assertEqual((run / 'update-status').read_text().strip(), outcome)
                self.assertEqual((work / 'restarts').read_text().splitlines(), restarts)

    def test_update_succeeds_with_proxy_fallback_to_direct(self):
        script = (Path(__file__).resolve().parents[1] / 'packages/nagi/files/usr/lib/nagi/update.sh').read_text()
        script = script.replace('root=/etc/nagi/rules', 'root="$FIXTURE/rules"', 1)
        script = script.replace('run=/var/run/nagi', 'run="$FIXTURE/run"', 1)
        script = script.replace('/etc/init.d/nagi restart', 'restart_nagi')
        fixtures = r'''
ucode() {
    case "$2" in
        source) printf 'https://fixture.invalid/rules %s/key\n' "$FIXTURE" ;;
        proxy) printf 'proxy = "socks5h://127.0.0.1:61983"\n' ;;
        list) printf 'direct-list.txt 10\n' ;;
        verify) printf 'bbbbbbbbbbbbbbbb\n' ;;
        trial) [ "$3" = bbbbbbbbbbbbbbbb ]; return $? ;;
    esac
}
pidof() { printf '4242\n'; }
kill() { printf '%s %s\n' "$1" "$2" >>"$FIXTURE/kills"; }
curl() {
    local used_proxy=0 out=
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --config) used_proxy=1; shift 2 ;;
            --output) out="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    printf '%s\n' "$used_proxy" >>"$FIXTURE/curl-modes"
    [ "$used_proxy" = 0 ] || return 7
    printf 'candidate\n' >"$out"
}
usign() { :; }
uci() { printf '1\n'; }
logger() { :; }
sync() { :; }
sleep() { :; }
grep() {
    case "$*" in
        */proc/net/tcp*) return 0 ;;
    esac
    command grep "$@"
}
restart_nagi() {
    printf 'trial\n' >>"$FIXTURE/restarts"
    printf 'starting\n' >"$FIXTURE/run/lifecycle"
    printf 'healthy degraded proxy_probe\n' >"$FIXTURE/run/state"
    printf '%s\n' "$NAGI_RULES_TRIAL" >"$FIXTURE/run/rules-path"
}
'''
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            rules, run = work / 'rules', work / 'run'
            previous = rules / 'aaaaaaaaaaaaaaaa'
            previous.mkdir(parents=True)
            (previous / 'manifest.json').write_text('previous\n')
            (rules / 'current').symlink_to(previous.name)
            run.mkdir()
            (run / 'generation').touch()
            (run / 'rules-path').write_text(str(previous) + '\n')
            (work / 'key').write_text('fixture\n')
            process = subprocess.run(['sh', '-s'], input=fixtures + script, text=True,
                                     env={**os.environ, 'FIXTURE': directory})
            self.assertEqual(process.returncode, 0)
            self.assertEqual((rules / 'current').resolve(), rules / 'bbbbbbbbbbbbbbbb')
            self.assertFalse(previous.exists())
            self.assertEqual((run / 'update-status').read_text().strip(), 'updated')
            self.assertEqual((work / 'restarts').read_text().splitlines(), ['trial'])
            self.assertEqual((work / 'kills').read_text().splitlines(), ['-HUP 4242'])
            self.assertEqual((work / 'curl-modes').read_text().splitlines(), ['1', '0', '0', '0'])
