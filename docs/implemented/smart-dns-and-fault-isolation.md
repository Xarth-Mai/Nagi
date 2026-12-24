# Smart DNS and Fault Isolation

Status: implemented

## Background

Nagi routes DNS through existing `dnsmasq` and `SmartDNS` without replacing DHCP or local name resolution. Unmatched domains must choose accurately between domestic and foreign resolvers without delaying domestic queries or letting proxy outages break domestic or global DNS.

## Design

### Listener Topology and NAT Interception

- `dnsmasq` stays on port 53 for DHCP, local names, and conditional forwarding; `nativeDns()` in `config.uc` enforces a single active `dnsmasq` instance with distinct global IP servers (or link-local IPv6 scoped servers) separate from conditional forwarding
- `chain dns_output` (`nat` `output` priority `-101`) intercepts only `meta skuid <dnsmasq_uid>` queries to `@native4`/`@native6` on ports in `@dns_lease` (`53`), redirecting them to SmartDNS `:61984`; scoped link-local IPv6 servers use interface-scoped `dnat ip6 to [<local>]:61984` to preserve the egress interface
- SmartDNS runs three listeners (`service.uc:dnsConfig()`):
  - `:61984` (IPv4/IPv6 loopback + scoped link-local, TCP/UDP): main entry, caching (`cache-size 4096`, `prefetch-domain yes`, `serve-expired yes`, `serve-expired-ttl 3600`, `serve-expired-reply-ttl 3`, `rr-ttl-min 60`, `rr-ttl-max 300`, `rr-ttl-reply-max 60`), forwards unmatched queries to `dns-select.uc` at `127.0.0.1:61985`
  - `:61986` (`-group direct`): isolated domestic DoH group (`defaultDomestic`: `doh.pub`, `dns.alidns.com`)
  - `:61987` (`-group foreign`): isolated foreign DoH group (`defaultForeign`: `1.1.1.1`, `8.8.8.8`) via `-proxy outbound`
- Domain routing rules in SmartDNS:
  - `domain-set:direct` and custom `direct` domains → `-nameserver direct -nftset #4:inet#nagi#domain_direct4,#6:inet#nagi#domain_direct6`
  - `domain-set:proxy` and custom `proxy` domains → `-nameserver foreign -speed-check-mode none -nftset #4:inet#nagi#domain_proxy4,#6:inet#nagi#domain_proxy6`
  - `domain-set:block` (when `adblock=1`) and custom `block` domains → `address /.../ #`
  - Custom `direct`/`proxy` overriding a user `block` parent emit `-address -` only when `coveredBy(name, userBlock)` is true so ancestor `DOMAIN_FLAG_ADDR_IGN` does not silence unrelated child blocks
  - `health.nagi.invalid` → `-nameserver default -address - -no-cache`

### Dual-Path Selector (`dns-select.uc`)

- Loads `china-ip.txt` into packed binary-searchable IPv4/IPv6 interval arrays in memory (`readMainland()`, followed by `gc('collect')`)
- Answers local liveness probe `health.nagi.invalid` (`A`) directly with `127.0.0.1` regardless of proxy health
- For unmatched `A`/`AAAA` queries, queries `direct` (`:61986`) immediately and starts a `25ms` hedge timer (`hedgeDelay`) before querying `foreign` (`:61987`); fast mainland answers finish without ever touching the proxy
- Accepts a `direct` answer immediately only when RCODE is `0`, `TC=0`, and every matching answer RR falls inside `china-ip.txt`; otherwise retains any valid `direct` reply (`item.local`) as fallback and waits for `foreign`
- When `foreign` answers first while `direct` is still in flight, caps remaining wait to `20ms` (`directPreference`) so fast domestic CDN replies are still preferred over overseas answers
- Treats `TC=1` with `RCODE` `0` or `3` as valid (`validReply`) so SmartDNS retries over TCP instead of tripping the foreign circuit breaker
- Bounds total wait with `queryTimeout = 2500ms` and pending table with `pendingLimit = 256`; under burst load (>256), `evictOldestForeign()` evicts the oldest in-flight foreign query and counts it as a failure rather than dropping domestic queries

### Fault Isolation and Passive Circuit Breaker

- When `/var/run/nagi/proxy-degraded` exists (`health.sh` active signal), `proxyBypass()` routes unmatched selector queries straight to `direct` and resets the passive breaker when the flag clears
- Consecutive foreign failures trigger a passive circuit breaker (`foreignFails`, cooldown period, single half-open probe tracked by `probingForeign`) so domestic/unmatched lookups stop stalling on a dead proxy
- Standalone `probe.uc` queries `health.nagi.invalid` via loopback UDP with a `2000ms` poll timeout (avoiding `uci`/`config.uc`/`firewall.uc` imports on every poll); if SmartDNS stalls for `>=30s`, `health.sh:recover_dns()` restarts `dns` and `dns_selector` PIDs obtained via `ubus` (`TERM`, wait `2s`, `KILL`) with a `120s` cooldown
- **Updated in working tree (commit `7e01029`, pending QEMU/device verification)**: `-no-cache` on `:61986`/`:61987`, `speed-check-mode none` + `response-mode fastest-response`, `nftset-timeout no`, direct pinning for non-IP `cfg.server`, `foreignFailLimit = 3`, `foreignCooldown = 10s`, and `fallbackDirect()` for unmatched non-A/AAAA queries are tracked in [fail-closed-proxy-and-low-latency-routing.md](../proposed/fail-closed-proxy-and-low-latency-routing.md)

## Implementation

- SmartDNS config generation and rule filtering: `packages/nagi/files/usr/lib/nagi/service.uc`
- Dual-path selector, hedging, and passive circuit breaker: `packages/nagi/files/usr/lib/nagi/dns-select.uc`
- Standalone DNS liveness probe and worker PID lookup: `packages/nagi/files/usr/lib/nagi/probe.uc`
- Stalled DNS recovery: `packages/nagi/files/usr/lib/nagi/health.sh`
- Historical commits: `5e6f3fa`, `8f1a89c` (DNS hedging), `1eafc1b` (fault isolation & passive circuit breaker), `2bfdb62` (SmartDNS tuning, `TC=1` fix, `probe.uc`, deadlock recovery), `7e01029` (no-cache isolated listeners, non-A/AAAA fallback, latency tuning)

## Verification

- Host unit tests covering `health.sh` DNS lease/grace/recovery and selector contracts: `python3 -m unittest discover -s tests -v` (42/42 OK on 2026-12-24)
- Integration test suites (require OpenWrt rootfs/QEMU/`ucode`, not run in this host session): `tests/integration/smart-dns.py`, `tests/integration/dns-hedge.py`, `tests/integration/doh-socks.py`, `tests/integration/qemu-router.sh` (stopped `dns_selector` and stopped `dns`+`health` native DNS recovery cases)
