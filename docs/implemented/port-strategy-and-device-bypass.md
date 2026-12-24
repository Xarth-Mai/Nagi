# Port Strategy and LAN Device Bypass

Status: implemented

## Background

Users need granular control over which TCP and UDP destination ports are proxied or blocked (for example, blocking UDP 443 QUIC or proxying non-standard ports) and a way to exempt specific LAN devices from transparent proxying without losing router-hosted DNS or breaking legacy configurations during upgrades.

## Design

### Configurable TCP/UDP Port Policy

- Stored under UCI `nagi.rules` with four pairs of `<key>_mode` and `<key>_ports`:
  - `tcp_proxy`: presets `common` (`22, 80, 443, 465, 587, 993, 995, 8080, 8443`, default), `all` (`1-65535`), `custom`
  - `udp_proxy`: presets `dns` (`53`, default), `all` (`1-65535`), `custom`
  - `tcp_block`: presets `none` (default), `custom`
  - `udp_block`: presets `quic` (`443`, default, port-only match without DPI), `none`, `custom`
- `portPolicy()` in `config.uc` parses single ports and inclusive ranges (`1`–`65535`, `start <= end`), sorts and merges overlapping/adjacent intervals, validates saved custom lists even when another preset is active, and subtracts blocked ranges from effective proxy ranges so block always takes priority over proxy
- Empty custom lists match no ports; if effective `udp_proxy` is empty, `service.uc:listener()` omits the UDP listener in `core.yaml` (and runs `sslocal` in `tcp_only`), while TCP remains available for health checks
- `firewall.uc` renders the four canonical interval sets (`@tcp_proxy`, `@udp_proxy`, `@tcp_block`, `@udp_block`) inside `chain eligible`, scoped strictly to managed LAN-to-WAN traffic (router-bound DNS continues using `dns_output`)
- **Updated in working tree (commit `7e01029`, pending QEMU/device verification)**: blocked ports transitioned from `drop` in `prerouting` to `ct mark 0x4e470003` + `reject` in `chain block_forward` for fast QUIC fallback; see [fail-closed-proxy-and-low-latency-routing.md](../proposed/fail-closed-proxy-and-low-latency-routing.md)

### LAN Device Bypass

- `nagi.rules.bypass_device` accepts MAC addresses (normalized lowercase), IPv4 addresses, and IPv6 addresses
- `firewall.uc` creates `@bypass_ether`, `@bypass_ip`, and `@bypass_ip6` sets only when non-empty and returns matching traffic at the top of `chain capture`, preserving direct WAN routing while keeping router-bound DNS handled by Nagi
- LuCI `rules.js` populates MAC candidates from `luci-rpc.getHostHints`, hiding IP annotations that are shared across multiple MACs to prevent misleading labels

### Legacy UCI Migration (`90-nagi-product`)

- Idempotent migration in `packages/nagi/files/etc/uci-defaults/90-nagi-product`:
  - Drops obsolete `udp_verified`, `ipv6_verified`, `main.udp`, `main.ads`, `main.privacy`, and `rules.allow`
  - Migrates legacy `nagi.main.udp=0` to `udp_proxy_mode=custom` with empty `udp_proxy_ports`; preserves explicit new port configs
  - Migrates `main.ads`/`main.privacy` to `rules.adblock` (`0` only when both were `0`, otherwise `1`)
  - Updates old default `domestic` resolvers (`1.12.12.12`/`223.5.5.5`) to `doh.pub`/`dns.alidns.com` and old default `probe_url` (`gstatic`) to `https://cp.cloudflare.com/generate_204` without overwriting custom user values
  - Runs `update.sh prune` if `/etc/nagi/rules` exists

## Implementation

- Port policy parser/subtractor and device bypass validation: `packages/nagi/files/usr/lib/nagi/config.uc`
- Conditional UDP listener: `packages/nagi/files/usr/lib/nagi/service.uc`
- nftables sets and capture bypass rules: `packages/nagi/files/usr/lib/nagi/firewall.uc`
- UCI defaults & migration: `packages/nagi/files/etc/config/nagi`, `packages/nagi/files/etc/uci-defaults/90-nagi-product`
- LuCI UI: `packages/luci-app-nagi/htdocs/luci-static/resources/view/nagi/rules.js`
- Historical commits: `e70e970` (LAN device bypass), `62d3d2a` (host hint disambiguation), `1fe90ce` (port strategies & migration), `3fc892e` (`probe_url` migration), `f20781d` (`adblock` migration)

## Verification

- Host unit tests covering port/legacy migrations: `python3 -m unittest discover -s tests -v` (`test_port_migration.py`, `test_upgrade_hook.py`, all passing in 42/42 run on 2026-12-24)
- End-to-end QEMU checks (require OpenWrt guest, not run in this host session): `tests/integration/qemu-router.sh` (`nagi-port-policy.uc` parser/overlap/reject tests, bypassed device keeping direct UDP 443, custom port ranges with empty UDP proxy listener and active blocking, lease-expiry restoration)
