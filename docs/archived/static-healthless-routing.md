# Static Healthless Routing

Status: archived

## Background

In commit `cdd809d` (shipped in `v0.2.2-r1` and `v0.2.3-r1`), Nagi removed `health.sh`, nftables timeout leases (`dns_lease`, `proxy_lease`), and automatic degrade/recovery logic in favor of static `@lan` and port 53 rules. The goal was to simplify the runtime, eliminate periodic polling overhead, and move rule update scheduling and delayed `dnsmasq` `SIGHUP` into `update.sh schedule`.

## Design (Historical)

- Dropped `health.sh` and `tests/integration/dns-lease.py`
- Replaced nftables timeout lease sets with static `@lan` and port 53 redirection rules
- Simplified `rpcd` and LuCI status handling from seven states down to five states
- Validated rule update trials only by checking running `procd` instances and listening sockets
- Switched default connectivity probe URLs to `https://wifi.vivo.com.cn/generate_204` (domestic) and `https://cp.cloudflare.com/generate_204` (international)

## Archive Reason

Superseded by commit `1eafc1b` (`v0.2.4-r1`) and further refined in `2bfdb62` and `7e01029`. Without timeout leases or fault isolation, a stalled SmartDNS or `dns_selector` could hang LAN DNS until manual intervention, and an unresponsive proxy could blackhole DNS and unmatched traffic. The replacement designs restore decoupled leases with purely local DNS liveness probing, passive circuit breaking, and `fw4` checks; only the updated default probe URLs and `update.sh schedule` architecture were retained.

- Replacement Specs:
  - [service-lifecycle-and-health-leases.md](../implemented/service-lifecycle-and-health-leases.md)
  - [smart-dns-and-fault-isolation.md](../implemented/smart-dns-and-fault-isolation.md)
  - [fail-closed-proxy-and-low-latency-routing.md](../proposed/fail-closed-proxy-and-low-latency-routing.md)
