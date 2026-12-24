# Service Lifecycle and Health Leases

Status: implemented

## Background

OpenWrt boot, PPPoE/DHCP renewals, dual-WAN transitions, and live upgrades frequently race with Nagi startup. Previously, transient startup failures left Nagi permanently stopped or partially applied, and duplicate `interface.*` events triggered unnecessary restarts. After a temporary healthless interval (see [static-healthless-routing.md](../archived/static-healthless-routing.md)), Nagi also required lightweight, fault-isolated runtime leases so DNS stalls or firewall removal recover safely without tearing down working domestic DNS.

## Design

### Lifecycle State Machine (`init.d/nagi`)

- Tracks lifecycle in `/var/run/nagi/lifecycle` and `/var/run/nagi/status-reason` across seven states exposed to LuCI: `disabled`, `stopped`, `waiting_network`, `starting`, `healthy`, `degraded`, `error`
- `service.uc` classifies failures with distinct exit codes:
  - `10` (`EX_TRANSIENT`): network service, LAN/WAN L3 device, native DNS server, or link-local IPv6 address not ready → `enter_wait network`
  - `11` (`EX_TRANSIENT_DNS`): outbound bootstrap DNS failed → `enter_wait dns`
  - `12` (`EX_CONFIG`) / `13` (`EX_DEPENDENCY`) / `1` (`EX_RUNTIME`): permanent errors → `error` state, no wait loop, no auto-retry on interface events
- `network-wait.sh` runs under `procd` with backoff `3s` (<30s) → `10s` (<120s) → `30s` (≥120s), preserving `wait-since` across duplicate interface events; in `network` mode it checks immediately before sleeping to catch boot races, in `dns` mode it sleeps first; emits `ubus` event `nagi.network_ready` to trigger `recover`
- Explicit `stop` or `enabled=0` clears `wait-token`/`wait-since`/`active` so queued `recover`, `reload interface`, or `reload config` events never revive a stopped or disabled service
- `reload interface` compares `network-fingerprint` (`lan`, `wan`, `dns`, `scoped`, `sources`) against `/var/run/nagi/net-fingerprint` and skips restarts on unchanged renewals (e.g., DHCP lease renewal); transitions cleanly to `waiting_network` if all WANs drop
- Before installing `table inet nagi`, `setup()` polls `service.uc preflight` up to 9s (past `procd`'s 5s `term_timeout`), validates with `nft -c -f`, writes atomic `generation` token, and rolls back `nft`, `ip rule`/`ip route`, and runtime secrets on any mid-setup failure
- `packages/nagi/Makefile` defines a `preinst` hook that calls `/etc/init.d/nagi stop` only during live upgrades (`PKG_UPGRADE=1`, empty `IPKG_INSTROOT`, `IPKG_NO_SCRIPT!=1`)

### procd Instances and Health Leases (`health.sh`)

- Registers five `procd` instances under `respawn 60 5 5`: `outbound`, `dns` (`smartdns`), `dns_selector` (`dns-select.uc`), `health` (`health.sh <token>`), and `updater` (`update.sh schedule <token>`)
- `health.sh` exits automatically if `/var/run/nagi/generation` no longer matches `<token>`
- Polls `probe_dns` locally first and renews `dns_lease` (`20s` timeout) immediately so slow HTTPS proxy probes never starve DNS; grants a 6-poll startup grace (`starting` → `degraded`) before dropping leases on DNS failure, and drops after 2 consecutive failures once healthy; sends `SIGHUP` to `dnsmasq` when DNS transitions back to `healthy`
- Probes outbound proxy via `connectivity.sh international` after confirming TCP listener `:61982` (`:F21E`) is in `LISTEN` state; verifies `table inet fw4` exists before renewing LAN interception leases
- Writes `/var/run/nagi/state` atomically (`state.new` → `state`) and logs state transitions via `logger -t nagi "Health: ..."`
- **Supersedes** [static-healthless-routing.md](../archived/static-healthless-routing.md)
- **Updated in working tree (commit `7e01029`, pending QEMU/device verification)**: splitting `lan_lease` from `proxy_lease` so explicit proxy rules stay fail-closed during proxy outages, plus reducing proxy degrade cadence from 5 failures / 60s to 3 failures / 10s, are tracked in [fail-closed-proxy-and-low-latency-routing.md](../proposed/fail-closed-proxy-and-low-latency-routing.md)

## Implementation

- Init script, triggers, rollback, and `flock` serialization: `packages/nagi/files/etc/init.d/nagi`
- Transient-error waiter and backoff: `packages/nagi/files/usr/lib/nagi/network-wait.sh`
- Health lease daemon: `packages/nagi/files/usr/lib/nagi/health.sh`
- Live-upgrade stop hook: `packages/nagi/Makefile` (`Package/nagi/preinst`)
- Historical commits: `acbb974` (`preinst` hook), `5755385` (wait/recover state machine & fingerprint), `e5cd743` (Dash-safe tests), `1eafc1b` (restored decoupled health leases), `2bfdb62` (startup DNS grace, `probe.uc`, `recover_dns`), `7e01029` (split leases & faster degrade)

## Verification

- Host unit tests covering init lifecycle, wait deduplication, stop/disable cancellation, mid-setup rollback, fingerprint reload, `network-wait.sh` backoff, `health.sh` fault isolation, and `preinst` hook: `python3 -m unittest discover -s tests -v` (42/42 OK on 2026-12-24)
- End-to-end QEMU lifecycle tests (require OpenWrt guest, not run in this host session): `tests/integration/qemu-router.sh` (`lifecycle_tests`: boot with WAN down, dedup, stop/disable while waiting, config error while waiting, single/dual WAN recovery, outage fallback)
