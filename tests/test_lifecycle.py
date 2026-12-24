# SPDX-License-Identifier: MPL-2.0
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
INIT_SCRIPT = (REPO / 'packages/nagi/files/etc/init.d/nagi').read_text()
WAIT_SCRIPT = (REPO / 'packages/nagi/files/usr/lib/nagi/network-wait.sh').read_text()
HEALTH_SCRIPT = (REPO / 'packages/nagi/files/usr/lib/nagi/health.sh').read_text()
UPDATE_SCRIPT = (REPO / 'packages/nagi/files/usr/lib/nagi/update.sh').read_text()


def _init_body():
    # Strip the rc.common shebang so the init script can run under a test harness.
    return '\n'.join(INIT_SCRIPT.splitlines()[1:])


HARNESS = r'''
set -eu
PROCD_LOCK_FILE="$FIXTURE/procd.lock"
PROCD_INSTANCES=""
PROCD_CUR_INSTANCE=""

procd_lock() {
	if ! flock -n 8 2>/dev/null; then
		exec 8>"$PROCD_LOCK_FILE"
		flock 8
	fi
}

procd_open_service() {
	procd_lock
	PROCD_INSTANCES=""
	printf 'service:open\n' >>"$FIXTURE/procd.log"
}

procd_open_instance() {
	PROCD_CUR_INSTANCE="$1"
	PROCD_INSTANCES="$PROCD_INSTANCES $1"
	printf 'instance:open:%s\n' "$1" >>"$FIXTURE/procd.log"
}

procd_set_param() {
	local kind="$1"
	shift
	printf 'param:%s:%s:%s\n' "$PROCD_CUR_INSTANCE" "$kind" "$*" >>"$FIXTURE/procd.log"
}

procd_close_instance() {
	printf 'instance:close:%s\n' "$PROCD_CUR_INSTANCE" >>"$FIXTURE/procd.log"
}

procd_close_service() {
	service_triggers
	printf 'service:close:%s\n' "${PROCD_INSTANCES# }" >>"$FIXTURE/procd.log"
}

procd_add_config_trigger() {
	printf 'trigger:config:%s\n' "$*" >>"$FIXTURE/procd.log"
}

procd_add_raw_trigger() {
	printf 'trigger:raw:%s\n' "$*" >>"$FIXTURE/procd.log"
}

procd_kill() {
	printf 'service:kill\n' >>"$FIXTURE/procd.log"
}

start() {
	procd_open_service nagi /etc/init.d/nagi
	start_service "$@" || true
	procd_close_service set
}

stop() {
	procd_lock
	stop_service "$@"
	procd_kill nagi
}

restart() {
	stop "$@"
	start "$@"
}

reload() {
	procd_lock
	reload_service "$@"
}

logger() {
	shift 2
	printf '%s\n' "$*" >>"$FIXTURE/syslog.log"
}

uci() {
	cat "$FIXTURE/uci.enabled" 2>/dev/null || echo 0
}

nft() {
	printf 'nft %s\n' "$*" >>"$FIXTURE/net.log"
	case "$1" in
		list)
			[ -f "$FIXTURE/nft.present" ]
			return $?
			;;
		-c)
			[ ! -f "$FIXTURE/fail.nft_check" ]
			return $?
			;;
		-f)
			[ ! -f "$FIXTURE/fail.nft_apply" ] || return 1
			: > "$FIXTURE/nft.present"
			return 0
			;;
		delete)
			rm -f "$FIXTURE/nft.present"
			return 0
			;;
	esac
	return 0
}

ip() {
	printf 'ip %s\n' "$*" >>"$FIXTURE/net.log"
	local fam="$1" obj="$2" verb="$3"
	if [ "$verb" = add ]; then
		if [ "$fam" = -6 ] && [ "$obj" = rule ] && [ -f "$FIXTURE/fail.ip6_rule" ]; then
			return 1
		fi
		: > "$FIXTURE/ip${fam}.${obj}"
	elif [ "$verb" = del ]; then
		rm -f "$FIXTURE/ip${fam}.${obj}"
	fi
	return 0
}

ucode() {
	local cmd="$2"
	printf 'ucode:%s\n' "$cmd" >>"$FIXTURE/ucode.log"
	case "$cmd" in
		prepare)
			local rc
			rc="$(cat "$FIXTURE/prepare.rc" 2>/dev/null || echo 0)"
			if [ "$rc" != 0 ]; then
				cat "$FIXTURE/prepare.err" >&2 2>/dev/null || true
				return "$rc"
			fi
			local out
			out="$(cat "$FIXTURE/prepare.out" 2>/dev/null || echo ss)"
			if [ "$out" != disabled ]; then
				printf 'secret-core\n' >"$RUN/core.json"
				printf 'secret-curl\n' >"$RUN/curl.conf"
				printf 'smartdns\n' >"$RUN/smartdns.conf"
				printf 'table inet nagi {}\n' >"$RUN/firewall.nft"
				printf '"br-lan"' >"$RUN/lan.nft"
				printf '/usr/share/nagi/rules\n' >"$RUN/rules-path"
				printf '{"outbound":"%s"}\n' "$out" >"$RUN/meta.json"
				cat "$FIXTURE/fingerprint" >"$RUN/net-fingerprint" 2>/dev/null || printf '{"wan":["eth0"]}\n' >"$RUN/net-fingerprint"
			fi
			printf '%s\n' "$out"
			return 0
			;;
		preflight)
			[ ! -f "$FIXTURE/fail.preflight" ]
			return $?
			;;
		network-ready)
			local rc
			rc="$(cat "$FIXTURE/ready.rc" 2>/dev/null || echo 0)"
			[ "$rc" = 0 ] && printf 'ready\n'
			return "$rc"
			;;
		network-fingerprint)
			local rc
			rc="$(cat "$FIXTURE/fp.rc" 2>/dev/null || echo 0)"
			if [ "$rc" = 0 ]; then
				cat "$FIXTURE/fp.out" 2>/dev/null || printf '{"wan":["eth0"]}\n'
			fi
			return "$rc"
			;;
	esac
	return 0
}
'''


class LifecycleInitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        self.run_dir = self.work / 'run'
        self.run_dir.mkdir()
        (self.work / 'uci.enabled').write_text('1\n')
        (self.work / 'prepare.rc').write_text('0\n')
        (self.work / 'prepare.out').write_text('ss\n')
        (self.work / 'fingerprint').write_text('{"wan":["eth0"]}\n')
        (self.work / 'fp.out').write_text('{"wan":["eth0"]}\n')

    def tearDown(self):
        self.tmp.cleanup()

    def run_init(self, action, *args):
        body = _init_body().replace('RUN=/var/run/nagi', f'RUN={self.run_dir}', 1)
        cmd_line = ' '.join([action, *args])
        script = HARNESS + '\n' + body + '\n' + cmd_line + '\n'
        return subprocess.run(
            ['sh', '-s'],
            input=script,
            text=True,
            capture_output=True,
            env={**os.environ, 'FIXTURE': str(self.work)},
            check=True,
        )

    def read_lines(self, name):
        path = self.work / name
        return path.read_text().splitlines() if path.exists() else []

    def test_normal_boot_registers_runtime_instances_and_triggers(self):
        self.run_init('start')
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'starting')
        self.assertEqual((self.run_dir / 'status-reason').read_text().strip(), 'starting')
        self.assertTrue((self.run_dir / 'generation').is_file())
        self.assertTrue((self.run_dir / 'active').is_file())
        self.assertFalse((self.run_dir / 'wait-token').exists())
        procd = self.read_lines('procd.log')
        self.assertIn('service:close:outbound dns dns_selector health updater', procd)
        self.assertTrue(any(f'param:dns_selector:command:/usr/bin/ucode /usr/lib/nagi/dns-select.uc /usr/share/nagi/rules {self.run_dir}/proxy-degraded' == line for line in procd))
        self.assertTrue(any('trigger:raw:interface.* 3000 /etc/init.d/nagi reload interface' in line for line in procd))
        self.assertTrue(any('trigger:raw:nagi.network_ready 500 /etc/init.d/nagi recover' in line for line in procd))
        self.assertEqual(self.read_lines('syslog.log'), ['Service: starting'])

    def test_transient_network_enters_wait_and_deduplicates_events(self):
        (self.work / 'prepare.rc').write_text('10\n')
        (self.work / 'prepare.err').write_text('WAN device is not ready\n')
        (self.work / 'ready.rc').write_text('10\n')

        self.run_init('start')
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'waiting_network')
        self.assertEqual((self.run_dir / 'status-reason').read_text().strip(), 'WAN device is not ready')
        self.assertTrue((self.run_dir / 'wait-token').is_file())
        self.assertTrue((self.run_dir / 'wait-since').is_file())
        self.assertFalse((self.run_dir / 'generation').exists())
        self.assertFalse((self.work / 'nft.present').exists())
        token = (self.run_dir / 'wait-token').read_text().strip()
        since = (self.run_dir / 'wait-since').read_text().strip()
        self.assertIn(f'param:network_wait:command:/usr/lib/nagi/network-wait.sh {token} network', self.read_lines('procd.log'))

        # Duplicate interface events while still not ready must keep wait-token, wait-since, and emit no extra log.
        (self.work / 'procd.log').unlink()
        self.run_init('reload', 'interface')
        self.run_init('reload', 'interface')
        self.assertEqual(self.read_lines('procd.log'), [])
        self.assertEqual((self.run_dir / 'wait-token').read_text().strip(), token)
        self.assertEqual((self.run_dir / 'wait-since').read_text().strip(), since)
        self.assertEqual(self.read_lines('syslog.log'), ['Service: waiting for network (WAN device is not ready)'])

    def test_transient_dns_enters_dns_wait_mode_and_preserves_wait_since(self):
        (self.work / 'prepare.rc').write_text('11\n')
        (self.work / 'prepare.err').write_text('Outbound bootstrap DNS did not resolve\n')
        self.run_init('start')
        token = (self.run_dir / 'wait-token').read_text().strip()
        self.assertIn(f'param:network_wait:command:/usr/lib/nagi/network-wait.sh {token} dns', self.read_lines('procd.log'))

    def test_recover_transitions_from_wait_to_running_and_clears_wait_state(self):
        (self.work / 'prepare.rc').write_text('10\n')
        (self.work / 'prepare.err').write_text('WAN device is not ready\n')
        self.run_init('start')
        self.assertTrue((self.run_dir / 'wait-token').is_file())

        (self.work / 'prepare.rc').write_text('0\n')
        (self.work / 'procd.log').unlink()
        self.run_init('recover')
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'starting')
        self.assertTrue((self.run_dir / 'generation').is_file())
        self.assertFalse((self.run_dir / 'wait-token').exists())
        self.assertFalse((self.run_dir / 'wait-since').exists())
        self.assertIn('service:close:outbound dns dns_selector health updater', self.read_lines('procd.log'))
        self.assertEqual(
            self.read_lines('syslog.log'),
            ['Service: waiting for network (WAN device is not ready)', 'Service: network ready, starting'],
        )

    def test_stop_while_waiting_blocks_queued_recover_and_reloads(self):
        (self.work / 'prepare.rc').write_text('10\n')
        (self.work / 'prepare.err').write_text('WAN device is not ready\n')
        self.run_init('start')

        self.run_init('stop')
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'stopped')
        self.assertFalse((self.run_dir / 'wait-token').exists())
        self.assertFalse((self.run_dir / 'active').exists())

        # Network is now ready, but queued events must not revive a stopped service.
        (self.work / 'prepare.rc').write_text('0\n')
        (self.work / 'ready.rc').write_text('0\n')
        (self.work / 'procd.log').unlink()
        self.run_init('recover')
        self.run_init('reload', 'interface')
        self.run_init('reload', 'config')
        self.assertEqual(self.read_lines('procd.log'), [])
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'stopped')
        self.assertFalse((self.run_dir / 'generation').exists())

    def test_disable_while_waiting_stops_wait_and_ignores_network_events(self):
        (self.work / 'prepare.rc').write_text('10\n')
        (self.work / 'prepare.err').write_text('WAN device is not ready\n')
        self.run_init('start')

        (self.work / 'uci.enabled').write_text('0\n')
        (self.work / 'prepare.rc').write_text('0\n')
        (self.work / 'prepare.out').write_text('disabled\n')
        (self.work / 'procd.log').unlink()
        self.run_init('reload', 'config')
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'disabled')
        self.assertFalse((self.run_dir / 'wait-token').exists())
        self.assertIn('service:close:', self.read_lines('procd.log'))

        (self.work / 'procd.log').unlink()
        self.run_init('reload', 'interface')
        self.assertEqual(self.read_lines('procd.log'), [])

    def test_permanent_errors_never_wait_or_retry_on_interface_events(self):
        for rc, msg in [(12, 'Custom firewall policies require native routing'), (13, 'Install hev-socks5-tproxy first')]:
            with self.subTest(rc=rc):
                (self.work / 'prepare.rc').write_text(f'{rc}\n')
                (self.work / 'prepare.err').write_text(f'{msg}\n')
                self.run_init('start')
                self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'error')
                self.assertEqual((self.run_dir / 'status-reason').read_text().strip(), msg)
                self.assertFalse((self.run_dir / 'wait-token').exists())
                self.assertFalse((self.run_dir / 'active').exists())

                (self.work / 'procd.log').unlink()
                self.run_init('reload', 'interface')
                self.assertEqual(self.read_lines('procd.log'), [])

    def test_mid_setup_failure_rolls_back_nft_routes_and_runtime_secrets(self):
        (self.work / 'fail.ip6_rule').touch()
        self.run_init('start')
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'error')
        self.assertEqual((self.run_dir / 'status-reason').read_text().strip(), 'Nagi policy-routing setup failed')
        self.assertFalse((self.work / 'nft.present').exists())
        self.assertFalse((self.work / 'ip-4.route').exists())
        self.assertFalse((self.work / 'ip-4.rule').exists())
        self.assertFalse((self.work / 'ip-6.route').exists())
        self.assertFalse((self.run_dir / 'generation').exists())
        for secret in ('core.json', 'curl.conf', 'smartdns.conf', 'firewall.nft', 'meta.json', 'net-fingerprint'):
            self.assertFalse((self.run_dir / secret).exists(), secret)

    def test_interface_reload_skips_unchanged_fingerprint_and_restarts_on_change(self):
        self.run_init('start')
        gen1 = (self.run_dir / 'generation').read_text().strip()

        # Identical fingerprint (e.g. DHCP renew with same L3 device and DNS): no restart.
        (self.work / 'procd.log').unlink()
        self.run_init('reload', 'interface')
        self.assertEqual(self.read_lines('procd.log'), [])
        self.assertEqual((self.run_dir / 'generation').read_text().strip(), gen1)

        # Dual WAN / IPv6 DNS change: fingerprint differs -> restarts cleanly.
        (self.work / 'fp.out').write_text('{"wan":["eth0","eth1"]}\n')
        (self.work / 'fingerprint').write_text('{"wan":["eth0","eth1"]}\n')
        self.run_init('reload', 'interface')
        self.assertIn('service:kill', self.read_lines('procd.log'))
        self.assertNotEqual((self.run_dir / 'generation').read_text().strip(), gen1)

        # All WANs dropped while running -> transitions to waiting_network.
        (self.work / 'fp.rc').write_text('10\n')
        (self.work / 'prepare.rc').write_text('10\n')
        (self.work / 'prepare.err').write_text('WAN device is not ready\n')
        self.run_init('reload', 'interface')
        self.assertEqual((self.run_dir / 'lifecycle').read_text().strip(), 'waiting_network')
        self.assertTrue((self.run_dir / 'wait-token').is_file())
        self.assertFalse((self.work / 'nft.present').exists())


class NetworkWaitScriptTest(unittest.TestCase):
    def _run_wait(self, work, mode, ready_rcs, since_offset):
        run_dir = work / 'run'
        run_dir.mkdir(exist_ok=True)
        (run_dir / 'wait-token').write_text('tok123\n')
        uptime = 1000
        (work / 'uptime').write_text(f'{uptime}.00 0.00\n')
        (run_dir / 'wait-since').write_text(f'{uptime - since_offset}\n')
        (work / 'rcs').write_text('\n'.join(str(rc) for rc in ready_rcs) + '\n')

        stub = r'''
ucode() {
	local rc
	rc="$(head -n 1 "$FIXTURE/rcs" 2>/dev/null || echo 0)"
	tail -n +2 "$FIXTURE/rcs" >"$FIXTURE/rcs.next" 2>/dev/null || true
	mv -f "$FIXTURE/rcs.next" "$FIXTURE/rcs"
	printf 'check:%s\n' "$rc" >>"$FIXTURE/events"
	return "$rc"
}
ubus() {
	printf 'ubus:%s\n' "$*" >>"$FIXTURE/events"
	rm -f "$RUN/wait-token"
	return 0
}
sleep() {
	printf 'sleep:%s\n' "$1" >>"$FIXTURE/events"
	if [ ! -s "$FIXTURE/rcs" ]; then
		rm -f "$RUN/wait-token"
	fi
}
'''
        body = '\n'.join(WAIT_SCRIPT.splitlines()[1:])
        body = body.replace('RUN=/var/run/nagi', f'RUN={run_dir}', 1)
        body = body.replace('</proc/uptime', '<"$FIXTURE/uptime"', 1)
        subprocess.run(
            ['sh', '-s', '--', 'tok123', mode],
            input=stub + '\n' + body,
            text=True,
            env={**os.environ, 'FIXTURE': str(work)},
            check=True,
        )
        return (work / 'events').read_text().splitlines()

    def test_network_mode_catches_race_immediately_without_sleeping(self):
        with tempfile.TemporaryDirectory() as d:
            events = self._run_wait(Path(d), 'network', [0], 0)
            self.assertEqual(events[0], 'check:0')
            self.assertEqual(events[1], 'ubus:call service event {"type":"nagi.network_ready","data":{}}')

    def test_dns_mode_sleeps_before_first_check(self):
        with tempfile.TemporaryDirectory() as d:
            events = self._run_wait(Path(d), 'dns', [0], 0)
            self.assertEqual(events[0], 'sleep:3')
            self.assertEqual(events[1], 'check:0')
            self.assertEqual(events[2], 'ubus:call service event {"type":"nagi.network_ready","data":{}}')

    def test_backoff_schedule_3_10_30(self):
        for offset, expected_sleep in [(5, 'sleep:3'), (45, 'sleep:10'), (150, 'sleep:30')]:
            with self.subTest(offset=offset), tempfile.TemporaryDirectory() as d:
                events = self._run_wait(Path(d), 'network', [10], offset)
                self.assertEqual(events, ['check:10', expected_sleep])


class UpdateScheduleTest(unittest.TestCase):
    def _run_schedule(self, work, token, initial_due=None):
        run_dir = work / 'run'
        run_dir.mkdir(exist_ok=True)
        (run_dir / 'generation').write_text('tok123\n')
        if initial_due is not None:
            (run_dir / 'update-due').write_text(initial_due)
        (work / 'uptime').write_text('1000.00 0.00\n')
        stub = r'''
od() { printf 'od must not be called\n' >&2; return 127; }
grep() {
	case "$*" in
		*/proc/net/tcp*) return 0 ;;
	esac
	command grep "$@"
}
pidof() { printf '4242\n'; }
kill() {
	if [ "$1" = -0 ]; then return 0; fi
	printf '%s %s\n' "$1" "$2" >>"$FIXTURE/kills"
}
uci() {
	case "$*" in
		*auto_update*) printf '1\n' ;;
		*update_url*) printf 'https://fixture.invalid/rules\n' ;;
	esac
}
sleep() {
	if [ -f "$FIXTURE/once" ]; then
		rm -f "$RUN/generation"
	else
		: >"$FIXTURE/once"
		printf '100000.00 0.00\n' >"$FIXTURE/uptime"
	fi
}
'''
        body = '\n'.join(UPDATE_SCRIPT.splitlines()[1:])
        body = body.replace('run=/var/run/nagi', f'run={run_dir}', 1)
        body = body.replace('lib=/usr/lib/nagi', f'lib={work}', 1)
        body = body.replace('</proc/uptime', '<"$FIXTURE/uptime"', 1)
        body = body.replace('"$lib/update.sh" automatic </dev/null >/dev/null 2>&1 &', 'printf "automatic\\n" >"$FIXTURE/called" &', 1)
        body = body.replace('\texit 0\n', '\twait\n\texit 0\n', 1)
        subprocess.run(
            ['sh', '-s', '--', 'schedule', token],
            input=stub + f'\nRUN={run_dir}\n' + body,
            text=True,
            env={**os.environ, 'FIXTURE': str(work)},
            check=True,
        )
        return run_dir

    def test_schedule_recovers_from_empty_due_and_triggers_automatic_update(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            run_dir = self._run_schedule(work, 'tok123', initial_due='\n')
            self.assertEqual((work / 'called').read_text().strip(), 'automatic')
            due = int((run_dir / 'update-due').read_text().strip())
            self.assertGreaterEqual(due, 100000 + 86400)
            self.assertLess(due, 100000 + 86400 + 3600)
            self.assertFalse((run_dir / 'update-due.new').exists())

    def test_schedule_exits_immediately_on_mismatched_token(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            run_dir = self._run_schedule(work, 'stale')
            self.assertFalse((work / 'called').exists())
            self.assertFalse((run_dir / 'update-due').exists())


class HealthFaultIsolationTest(unittest.TestCase):
    def _run_health(self, steps):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            run_dir = work / 'run'
            run_dir.mkdir()
            (run_dir / 'generation').write_text('tok123\n')
            (run_dir / 'lan.nft').write_text('"br-lan"\n')
            (work / 'steps').write_text(''.join(f'{dns_rc} {proxy_rc} {fw4} {now}\n' for dns_rc, proxy_rc, fw4, now in steps))
            stub = r'''
next_step() {
	local line
	IFS= read -r line <"$FIXTURE/steps" || line='0 0 1 0'
	tail -n +2 "$FIXTURE/steps" >"$FIXTURE/steps.next" 2>/dev/null || true
	mv -f "$FIXTURE/steps.next" "$FIXTURE/steps"
	set -- $line
	DNS_RC="$1"
	PROXY_RC="$2"
	FW4_OK="$3"
	printf '%s.00 0.00\n' "$4" >"$FIXTURE/uptime"
}
ucode() {
	if [ "$2" = dns-pids ]; then
		printf '1111\n2222\n'
		return 0
	fi
	next_step
	return "$DNS_RC"
}
grep() {
	case "$*" in
		*/proc/net/tcp*) return 0 ;;
	esac
	command grep "$@"
}
connectivity_probe() {
	printf 'probe\n' >>"$FIXTURE/probes"
	[ "$PROXY_RC" = 0 ] && printf '204 0.120\n' && return 0
	printf '000 5.000\n'
	return 28
}
flock() { return 0; }
nft() {
	if [ "$1" = list ]; then
		[ "$FW4_OK" = 1 ] && printf 'table inet fw4\n'
		return 0
	fi
	local batch
	batch="$(cat)"
	DNS_LEASE=0
	LAN_LEASE=0
	PROXY_LEASE=0
	printf '%s\n' "$batch" | command grep -q 'dns_lease { 53 }' && DNS_LEASE=1
	printf '%s\n' "$batch" | command grep -q 'lan_lease { "br-lan" }' && LAN_LEASE=1
	printf '%s\n' "$batch" | command grep -q 'proxy_lease { "br-lan" }' && PROXY_LEASE=1
	printf '%s %s %s\n' "$DNS_LEASE" "$LAN_LEASE" "$PROXY_LEASE" >"$FIXTURE/leases"
}
pidof() { printf '4242\n'; }
kill() {
	if [ "$1" = -0 ]; then return 0; fi
	printf '%s %s\n' "$1" "$2" >>"$FIXTURE/kills"
}
logger() { return 0; }
sleep() {
	local flag=0
	[ -f "$RUN/proxy-degraded" ] && flag=1
	printf '%s leases=%s flag=%s sleep=%s\n' "$(cat "$RUN/state")" "$(cat "$FIXTURE/leases")" "$flag" "$1" >>"$FIXTURE/trace"
	[ -s "$FIXTURE/steps" ] || rm -f "$RUN/generation"
}
'''
            body = '\n'.join(HEALTH_SCRIPT.splitlines()[1:])
            body = body.replace('RUN=/var/run/nagi', f'RUN={run_dir}', 1)
            body = body.replace('"$LIB/connectivity.sh" international', 'connectivity_probe', 1)
            body = body.replace('ucode "$LIB/probe.uc" probe-dns', 'ucode "$LIB/service.uc" probe-dns', 1)
            body = body.replace('ucode "$LIB/probe.uc" dns-pids', 'ucode "$LIB/service.uc" dns-pids', 1)
            body = body.replace('</proc/uptime', '<"$FIXTURE/uptime"', 1)
            subprocess.run(
                ['sh', '-s', '--', 'tok123'],
                input=stub + '\n' + body,
                text=True,
                env={**os.environ, 'FIXTURE': str(work)},
                check=True,
            )
            kills = (work / 'kills').read_text().splitlines() if (work / 'kills').exists() else []
            probes = len((work / 'probes').read_text().splitlines()) if (work / 'probes').exists() else 0
            return (work / 'trace').read_text().splitlines(), kills, probes

    def test_proxy_blackhole_keeps_dns_lease_and_recovers_on_first_success(self):
        trace, kills, _ = self._run_health([
            (0, 0, 1, 10),
            (0, 1, 1, 30), (0, 1, 1, 35),
            (0, 1, 1, 40),
            (0, 0, 1, 45),
        ])
        self.assertEqual(kills, ['-HUP 4242'])
        self.assertEqual(trace[0], 'healthy healthy none leases=1 1 1 flag=0 sleep=6')
        for row in trace[1:3]:
            self.assertEqual(row, 'healthy healthy none leases=1 1 1 flag=0 sleep=6')
        # Proxy degradation drops unmatched proxy_lease while keeping lan_lease active so explicit proxy targets never leak direct.
        self.assertEqual(trace[3], 'healthy degraded proxy_probe leases=1 1 0 flag=1 sleep=2')
        self.assertEqual(trace[4], 'healthy healthy none leases=1 1 1 flag=0 sleep=6')

    def test_startup_proxy_outage_keeps_lan_lease_active_for_explicit_proxy(self):
        trace, kills, _ = self._run_health([
            (0, 1, 1, 10), (0, 1, 1, 15),
            (0, 1, 1, 20),
            (0, 0, 1, 25),
        ])
        self.assertEqual(kills, ['-HUP 4242'])
        for row in trace[:2]:
            self.assertEqual(row, 'healthy starting none leases=1 1 0 flag=0 sleep=2')
        self.assertEqual(trace[2], 'healthy degraded proxy_probe leases=1 1 0 flag=1 sleep=2')
        self.assertEqual(trace[3], 'healthy healthy none leases=1 1 1 flag=0 sleep=6')

    def test_proxy_probe_decoupled_while_healthy(self):
        trace, _, probes = self._run_health([
            (0, 0, 1, 10),
            (0, 1, 1, 20),  # skipped because proxy_next_at=30
            (0, 1, 1, 28),  # skipped because proxy_next_at=30
            (0, 1, 1, 30),  # runs (1st failure, still healthy)
        ])
        self.assertEqual(probes, 2)
        self.assertEqual(trace, [
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
        ])

    def test_preflight_waits_past_procd_term_timeout(self):
        self.assertIn('for ready in 1 2 3 4 5 6 7 8 9; do', INIT_SCRIPT)
        self.assertIn('[ "$ready" != 9 ]', INIT_SCRIPT)

    def test_smartdns_crash_drops_dns_and_unmatched_leases_while_keeping_lan_lease(self):
        trace, kills, _ = self._run_health([
            (0, 0, 1, 10),
            (1, 0, 1, 16),
            (1, 0, 1, 22),
            (0, 0, 1, 24),
        ])
        self.assertEqual(kills, ['-HUP 4242', '-HUP 4242'])
        self.assertEqual(trace, [
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
            'degraded healthy dns_probe leases=0 1 0 flag=0 sleep=2',
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
        ])

    def test_missing_fw4_table_blocks_lan_and_proxy_leases_and_sets_degraded_flag(self):
        trace, _, _ = self._run_health([(0, 0, 0, 10)])
        self.assertEqual(trace, ['healthy degraded firewall leases=1 0 0 flag=1 sleep=6'])

    def test_startup_dns_grace_avoids_spurious_degraded_log(self):
        trace, kills, _ = self._run_health([
            (1, 0, 1, 10),
            (1, 0, 1, 12),
            (0, 0, 1, 14),
        ])
        self.assertEqual(kills, ['-HUP 4242'])
        self.assertEqual(trace, [
            'starting healthy none leases=0 1 0 flag=0 sleep=2',
            'starting healthy none leases=0 1 0 flag=0 sleep=2',
            'healthy healthy none leases=1 1 1 flag=0 sleep=6',
        ])

    def test_persistent_dns_stall_restarts_dns_workers_with_cooldown(self):
        trace, kills, _ = self._run_health([
            (0, 0, 1, 10),
            (1, 0, 1, 16),
            (1, 0, 1, 20),
            (1, 0, 1, 46),
            (1, 0, 1, 100),
            (1, 0, 1, 170),
            (0, 0, 1, 172),
        ])
        self.assertEqual(trace[2], 'degraded healthy dns_probe leases=0 1 0 flag=0 sleep=2')
        self.assertEqual(trace[-1], 'healthy healthy none leases=1 1 1 flag=0 sleep=6')
        self.assertEqual(kills, ['-HUP 4242',
                                 '-TERM 1111', '-TERM 2222', '-KILL 1111', '-KILL 2222',
                                 '-TERM 1111', '-TERM 2222', '-KILL 1111', '-KILL 2222',
                                 '-HUP 4242'])

    def test_anti_leak_and_latency_config_contracts(self):
        fw = (REPO / 'packages/nagi/files/usr/lib/nagi/firewall.uc').read_text()
        svc = (REPO / 'packages/nagi/files/usr/lib/nagi/service.uc').read_text()
        self.assertIn("set('lan_lease'", fw)
        self.assertIn("timeout 3600s; size 32768;", fw)
        self.assertIn("iifname @lan_lease ct direction original", fw)
        self.assertIn("iifname @proxy_lease goto divert", fw)
        self.assertIn("meta l4proto tcp reject with tcp reset", fw)
        self.assertIn("speed-check-mode none", svc)
        self.assertIn("response-mode fastest-response", svc)
        self.assertIn("nftset-timeout no", svc)
        self.assertNotIn("speed-check-mode ping", svc)
        self.assertIn("no_delay: true", svc)
        self.assertIn("keep_alive: 15", svc)
        self.assertIn("connect-timeout: 5000", svc)
        self.assertIn("-no-speed-check -no-cache", svc)
        self.assertIn("'/ -address - -nameserver direct -speed-check-mode none\\n'", svc)
        sel = (REPO / 'packages/nagi/files/usr/lib/nagi/dns-select.uc').read_text()
        self.assertIn("const foreignFailLimit = 3;", sel)
        self.assertIn("const foreignCooldown = 10;", sel)
        self.assertIn("function fallbackDirect(", sel)


class LuciStatusAndLogContractTest(unittest.TestCase):
    def test_rpcd_log_filter_includes_service_lifecycle_events(self):
        rpcd = (REPO / 'packages/luci-app-nagi/root/usr/share/rpcd/ucode/nagi.uc').read_text()
        self.assertIn("nagi: (Health:|Rule update:|Service:)", rpcd)
        for status in ('disabled', 'stopped', 'waiting_network', 'starting', 'healthy', 'degraded', 'error'):
            self.assertIn(f"'{status}'", rpcd)

    def test_chinese_translations_cover_all_seven_service_statuses(self):
        po = (REPO / 'packages/luci-app-nagi/po/zh_Hans/nagi.po').read_text()
        expected = {
            'Disabled': '未启用',
            'Stopped': '已停止',
            'Waiting for network': '等待网络就绪',
            'Starting': '正在启动',
            'Running': '正常运行',
            'Degraded': '已降级',
            'Initialization failed': '初始化失败',
        }
        for msgid, msgstr in expected.items():
            pattern = rf'msgid "{re.escape(msgid)}"\nmsgstr "{re.escape(msgstr)}"'
            self.assertRegex(po, pattern)
        self.assertIn('msgid "Proxy node is degraded. Explicit proxy targets still attempt forwarding; unmatched traffic falls back to direct."', po)
        self.assertIn('msgid "SmartDNS is recovering. Explicit proxy targets still attempt forwarding; DNS temporarily uses native resolvers."', po)
