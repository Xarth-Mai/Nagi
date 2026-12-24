# Transparent Proxy and Policy Routing

Status: implemented

## Background

Nagi transparently proxies eligible LAN-to-WAN TCP and UDP traffic on OpenWrt without adding extra packet-processing daemons or altering native direct routing, firewall isolation, IPv6 semantics, or existing source/interface policy routing. It reuses OpenWrt `firewall4`/`nftables`, Linux policy routing (`ip rule` / `ip route`), and the user-selected outbound executable (`shadowsocks-rust-sslocal` or `hev-socks5-tproxy`).

## Design

### Outbound Modes and Listeners

- Supports two outbound protocols in `service.uc:listener()`:
  - `ss` (`shadowsocks-rust-sslocal`): generates `/var/run/nagi/core.json` with a dual-stack TPROXY listener on `[::]:61982` (`tcp_and_udp` or `tcp_only` based on effective UDP proxy ranges) and a loopback SOCKS listener on `127.0.0.1:61983` (`tcp_only`) for SmartDNS DoH, health probes, and rule updates; enables `fast_open` for encrypted ciphers (disabled for `none`/`plain`)
  - `socks5` (`hev-socks5-tproxy`): generates `/var/run/nagi/core.yaml` with `workers: 1`, `udp: 'udp'`, `tcp-fastopen: true`, optional `username`/`password` auth, TCP TPROXY listener on `[::]:61982`, and UDP TPROXY listener only when effective UDP proxy ranges are non-empty; SmartDNS, health probes, and rule updates connect directly to the upstream SOCKS5 endpoint via `socksAuthority()`
- Secret runtime files (`core.json`, `core.yaml`, `curl.conf`, `smartdns.conf`) are created under `/var/run/nagi/` with `umask 077` and directory mode `0700`
- Validates installed Shadowsocks ciphers dynamically from `sslocal --help` and enforces Base64 key length for `2022-*` methods; validates SOCKS5 credential pairing, control characters, and 127-byte length limit
- Resolves non-IP outbound server hostnames with `socket.addrinfo()` and rejects loopback/scoped addresses (`127.*`, `::1`, `0.*`, `::`, `169.254.*`, `fe80:*`); adds all resolved IPs to `@upstream4`/`@upstream6` to prevent proxy loops

### Policy Routing and Safety Checks

- Uses reserved fwmark `0x4e470000/0xffff0000`, route table `61982`, and rule priority `11982` for both IPv4 and IPv6 (`local default dev lo table 61982`)
- `safeNetwork()` in `config.uc` requires an explicit WAN zone (`network` list, no raw `device`/`subnet`), each selected LAN network (1–8) belonging to exactly one non-WAN zone with `input=ACCEPT` and a single unrestricted forwarding to WAN, no custom non-ICMP WAN rules or firewall `include` sections, and distinct live L3 devices via `ubus`
- `routeExclusions()` in `service.uc` refuses startup if priority `11982` or table `61982` collides, if table `61982` holds foreign routes, if an fwmark rule overlaps `0x4e470000/0xffff0000`, or if non-supported source/interface policy rules exist
- Tolerates two native routing cases without breaking them:
  - Stock IPv6 `netifdFallback` rules (`priority 4200000000` `RTN_UNREACHABLE` and `priority 4200000000 + ifindex` `RTN_FAILED_POLICY`)
  - Simple IPv4 source policy rules (`sourcePolicy4`): collected into `@native_source4` and returned directly before interception

### nftables Data Path and `ct mark` Fast Path

- `table inet nagi` (`firewall.uc`) isolates traffic strictly to original, non-DNAT LAN-to-WAN TCP/UDP flows:
  - `chain shield` (`input` priority `-10`): drops non-loopback packets to `:61984`, and drops non-loopback packets without `0x4e470000/0xffff0000` to `:61982`/`:61983`
  - `chain capture` (`prerouting` priority `-90`): returns bypassed devices and `@native_source4` first, then jumps eligible original non-DNAT TCP/UDP packets to `eligible_entry`
  - `chain eligible_entry`: ignores packets carrying `meta mark & 0xffff0000 != 0` (preventing loops), short-circuits cached proxy flows (`ct mark 0x4e470002 goto divert`), returns cached direct flows (`ct mark 0x4e470001 return`), and only then performs `fib daddr oifname @wan goto eligible`
  - `chain eligible`: returns `@reserved4/6`, `@upstream4/6`, and (when `ipv6=0`) IPv6 as direct; enforces port block/proxy policy (see [port-strategy-and-device-bypass.md](port-strategy-and-device-bypass.md)); evaluates `@direct4/6` (direct), `@proxy4/6` (divert), `@domain_proxy4/6` (divert), `@domain_direct4/6` (direct), `@china4/6` (direct), then falls through to `divert`
  - `chain divert`: sets `ct mark 0x4e470002`, executes `tproxy to :61982`, and preserves low 16 bits of `meta mark` while setting `0x4e470000`
- Direct flows return to `fw4` with `ct mark 0x4e470001` so established Mainland China and direct flows bypass user space and remain eligible for `fw4` software/hardware flow offloading
- **Updated in working tree (commit `7e01029`, pending QEMU/device verification)**: split `lan_lease`/`proxy_lease` fail-closed explicit proxy behavior, `ct mark 0x4e470003` + `chain block_forward` fast reject, `3600s` `domain_proxy` timeout, `no_delay`/`keep_alive` for `sslocal`, and `misc.connect-timeout: 5000` for `hev-socks5-tproxy` are tracked in [fail-closed-proxy-and-low-latency-routing.md](../proposed/fail-closed-proxy-and-low-latency-routing.md)

## Implementation

- Configuration, validation, safety checks, and SOCKS URI encoding: `packages/nagi/files/usr/lib/nagi/config.uc`
- Outbound config generation, `routeExclusions()`, and `resolveHost()`: `packages/nagi/files/usr/lib/nagi/service.uc`
- nftables generation and `ct mark` fast path: `packages/nagi/files/usr/lib/nagi/firewall.uc`
- Policy route installation and teardown: `packages/nagi/files/etc/init.d/nagi`
- Historical commits: `5e6f3fa` (initial implementation), `8f1a89c` (TFO), `c933aea` (`socket.addrinfo` bootstrap replacing `resolveip`), `2bfdb62` (`ct mark` fast path), `7e01029` (fail-closed/low-latency follow-up)

## Verification

- Host unit tests covering policy/lifecycle/rollback and config contracts: `python3 -m unittest discover -s tests -v` (42/42 OK on 2026-12-24)
- End-to-end integration fixtures (require OpenWrt rootfs/QEMU guest, not run in this host session): `tests/integration/qemu-router.sh` (SS & SOCKS5 dual-stack TCP/UDP TPROXY, `flow_offloading=1`, pinned IPv4 source routing, teardown restoring `ip rule`), `tests/integration/tfo-config.py`, `tests/integration/ss-methods.py`
- Platform validation notes in `README.md`: ImmortalWrt 25.12.2 (`ramips/mt7621`, SS + SOCKS5) and OpenWrt 25.12.6 (`ramips/mt7621`, SOCKS5); dual-WAN SOCKS5 dual-stack TCP/UDP TPROXY validated historically before `7e01029`
