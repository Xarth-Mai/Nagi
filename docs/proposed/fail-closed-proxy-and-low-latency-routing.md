# Fail-Closed Explicit Proxy Routing, DNS Fault Isolation, and Low-Latency Tuning

Status: proposed
Decision: accepted

## Background

Previously, when the proxy health probe (`health.sh`) marked the outbound node degraded, Nagi flushed `proxy_lease` completely and fell back all LAN-to-WAN traffic to direct routing. That caused explicitly proxied domains (`proxy-list.txt`, custom `proxy` domains) and explicit proxy CIDRs to leak directly over WAN during proxy outages or startup when the node was temporarily unavailable. At the same time, router-side latency and glitch handling were hurt by global `speed-check-mode ping` (which caused ICMP waits and direct WAN ping probes on unmatched foreign domains), `nftset-timeout yes` expiring cached `@domain_proxy` entries in 3s during `serve-expired`, silent `drop` on QUIC UDP 443 causing client fallback stalls, 60–90s proxy degrade detection delays for unmatched sites, missing direct DNS fallback for unmatched non-A/AAAA (`HTTPS`/type 65, `TXT`) queries, and un-tuned TCP/connect timeouts on outbound cores.

## Design

### Split Leases and Fail-Closed Explicit Proxy

- Maintain two LAN leases in `table inet nagi` (`firewall.uc`, `health.sh`): `lan_lease` (30s timeout) and `proxy_lease` (30s timeout), alongside `dns_lease` (20s timeout)
- Renew `lan_lease` whenever `table inet fw4` is present regardless of proxy or SmartDNS probe state; drop both `lan_lease` and `proxy_lease` if `fw4` is absent, and rely on the 30s timeout / `withdraw()` for crash or stop recovery
- Gate `chain capture` and `chain block_forward` on `lan_lease` so `@proxy4/6`, `@domain_proxy4/6`, and established `ctProxy` (`0x4e470002`) flows always `goto divert` and attempt TPROXY forwarding to `:61982` rather than leaking direct
- Renew `proxy_lease` only when `fw4` is present and both `dns` and `proxy` are `healthy`; gate only the unmatched non-China fallthrough at the end of `chain eligible` on `iifname @proxy_lease goto divert`, falling back unmatched non-China traffic to `ct mark set 0x4e470001 return` when `proxy_lease` is empty
- Keep explicit direct (`@direct4/6`, `@domain_direct4/6`) and Mainland China IPs (`@china4/6`) on `ct mark set 0x4e470001 return` so subsequent packets take the `ct mark` fast path or `fw4` SW/HW flow offloading without touching user space

### DNS Fault Isolation

- Keep `probe_dns` purely local (`health.nagi.invalid` over loopback) so proxy failures never drop `dns_lease` or impact global DNS
- Pin `domain-set:direct` and custom `direct` domains strictly to `-group direct` (domestic DoH), and pin non-IP outbound server hostnames (`cfg.server`) to `-address - -nameserver direct -speed-check-mode none`
- Pin `domain-set:proxy` and custom `proxy` domains strictly to `-group foreign` (foreign DoH over `-proxy outbound`), never querying domestic DNS
- Add `-no-cache` to internal loopback SmartDNS listeners (`:61986` direct and `:61987` foreign) so only frontend `:61984` caches results, preventing 3x cache bloat, dead-proxy prefetch amplification, and stale `serve-expired` answers from fooling `dns-select.uc` half-open probes
- Set `nftset-timeout no` in SmartDNS with `domain_proxy4/6` set timeout `3600s` (matching `serve-expired-ttl 3600`) and `domain_direct4/6` set timeout `600s` so `serve-expired-reply-ttl 3` never evicts cached proxy IPs after 3s
- In `dns-select.uc`, lower `foreignFailLimit` from `5` to `3` and `foreignCooldown` from `30s` to `10s`, and fall back unmatched non-A/AAAA queries (`HTTPS`/type 65, `TXT`) to `direct` when `foreign` times out or returns an error
- In `health.sh`, probe healthy proxies every `20s`, retry failures every `5s`, and mark `proxy=degraded` after `3` consecutive failures spanning at least `10s` (recovering on the first passing probe), since degradation only switches unmatched traffic to direct

### Latency and Handshake Tuning

- Set global and domestic `speed-check-mode none` with `response-mode fastest-response` in SmartDNS to avoid ICMP wait stalls and direct WAN pings on unmatched foreign IPs
- Mark blocked ports (`@tcp_block`, `@udp_block`) with `ct mark set 0x4e470003 return` in `eligible` and reject in `chain block_forward` (`forward` priority `-10`, guarded by `ct mark != 0x4e470003 accept` and `iifname != @lan_lease accept`) using `meta l4proto tcp reject with tcp reset` and `reject` (ICMP/ICMPv6 Port Unreachable) so QUIC falls back to TCP in under 1ms
- Enable `no_delay: true` and `keep_alive: 15` for `sslocal`, and set `misc.connect-timeout: 5000` for `hev-socks5-tproxy`

## Alternatives

- Keep a single `proxy_lease` active during proxy outages so unmatched non-China traffic also fails closed: rejected because unlisted websites reachable directly from China (e.g., overseas/HK CDNs) would break during a proxy outage, whereas splitting `lan_lease` and `proxy_lease` keeps explicit proxy targets fail-closed while preserving reachability for unmatched sites
- Enable `socks5.pipeline: true` in `hev-socks5-tproxy`: skipped to avoid handshake incompatibility with strict SOCKS5 servers
- Drop blocked ports in `prerouting`: replaced with `ct mark` + `forward` `reject` because Linux nftables forbids `reject` in `prerouting` and silent `drop` stalls QUIC fallback by 250–300ms+

## Acceptance Criteria

- During proxy startup failure, sustained proxy outage, or SmartDNS recovery (with `fw4` present), `lan_lease` remains active and explicit `@proxy4/6` / `@domain_proxy4/6` traffic continues to divert to `:61982` without leaking direct
- During proxy outage, `dns_lease` remains active, explicit direct domains resolve via domestic DoH, explicit proxy domains query only foreign DoH, and unmatched domains (including non-A/AAAA) fall back to direct DNS and direct routing within ~10s and recover on the first passing probe
- Blocked UDP 443 and blocked TCP ports return ICMP Port Unreachable / TCP RST in `forward`, and direct Mainland China flows bypass user space via `ct mark` / `fw4` flow offloading
- Host unit tests pass and OpenWrt QEMU / device integration tests (`qemu-router.sh`, `smart-dns.py`, `tfo-config.py`) pass on target environment

## Implementation

Implemented in working tree (pending QEMU / real-device verification before moving to `docs/implemented/`):

- Firewall split leases, `3600s` `domain_proxy` timeout, and `block_forward` fast reject: `packages/nagi/files/usr/lib/nagi/firewall.uc`
- Lease renewal and `3` failures / `10s` proxy degrade cadence: `packages/nagi/files/usr/lib/nagi/health.sh`
- SmartDNS tuning (`speed-check-mode none`, `response-mode fastest-response`, `nftset-timeout no`, `-no-cache` on isolated listeners, `cfg.server` direct rule) and outbound core options (`no_delay`, `keep_alive`, `connect-timeout`): `packages/nagi/files/usr/lib/nagi/service.uc`
- Smart DNS passive breaker tuning (`3` failures / `10s` cooldown) and non-A/AAAA direct fallback: `packages/nagi/files/usr/lib/nagi/dns-select.uc`
- LuCI degraded notices, Chinese translations, and README updates: `packages/luci-app-nagi/htdocs/luci-static/resources/view/nagi/overview.js`, `packages/luci-app-nagi/po/zh_Hans/nagi.po`, `README.md`
- Tests updated: `tests/test_lifecycle.py`, `tests/integration/smart-dns.py`, `tests/integration/tfo-config.py`, `tests/integration/qemu-router.sh`

Verification evidence:

- Passed on host (2026-12-24): `python3 -m unittest discover -s /home/lzzz/MyProjects/Nagi/tests -v` (42/42 OK), `sh -n` on `health.sh`, `init.d/nagi`, `qemu-router.sh`, and `python3 -m py_compile` on `smart-dns.py` and `tfo-config.py`
- Pending verification (missing local `ucode` and OpenWrt rootfs/QEMU image): end-to-end execution of `tests/integration/qemu-router.sh`, `tests/integration/smart-dns.py`, `tests/integration/tfo-config.py`, and real router validation
