# LuCI Control Interface and APK Packaging

Status: implemented

## Background

Nagi needs a minimal native LuCI JS control plane that exposes configuration, status, connectivity tests, rule counts, and sanitized logs without exposing credentials or query histories, plus reproducible APK packaging for OpenWrt and ImmortalWrt `ramips/mt7621` targets using minimal external dependencies.

## Design

### LuCI Views and RPC Boundary

- Registers three pages under `admin/services/nagi` (`luci-app-nagi.json`):
  - `overview.js`: service/DNS/connectivity test cards (`domestic` via `wifi.vivo.com.cn`, `international` via configured `probe_url`), protocol/server/cipher/auth form with client-side AEAD-2022 Base64 key validation and installed-core warnings, `adblock` toggle, and lifecycle notices polled every 5s
  - `rules.js`: daily auto-update toggle, TCP/UDP port strategy presets and custom range validation, LAN device bypass with host hints, custom `direct`/`proxy`/`block` lists, rule version, loaded rule counts, and manual update trigger polled every 3s
  - `advanced.js`: IPv6 proxy toggle, domestic/foreign HTTPS DoH resolver lists, `probe_url`, runtime details table, and recent event log refresh
- `rpcd/ucode/nagi.uc` exposes five endpoints gated by `luci-app-nagi` ACL (`status`, `ciphers`, `logs` read; `test`, `update` write):
  - `status`: computes seven-state `service_status` from UCI `enabled`, `/var/run/nagi/{generation,wait-token,lifecycle,status-reason,state,meta.json,update-status}`, and live `nft` lease sets (`dns_lease`, `proxy_lease`)
  - `ciphers`: lists encryption methods supported by the installed `sslocal`
  - `test`: invokes `connectivity.sh domestic|international` (HTTPS only, 5s max, 3s connect, 64 KiB cap) and returns `{ ok, milliseconds }`
  - `logs`: filters `logread` strictly to `nagi: (Health:|Rule update:|Service:)` (last 30 lines) to avoid leaking credentials or query histories
  - `update`: spawns `/etc/init.d/nagi update` asynchronously
- `service.uc` sanitizes stderr through an allowlist regex before exposing failure reasons to LuCI; `zh_Hans` translations live in `packages/luci-app-nagi/po/zh_Hans/nagi.po`

### Minimal Dependencies and Reproducible APK Packaging

- `packages/nagi/Makefile` depends on `+nagi-rules +dnsmasq +smartdns +firewall4 +kmod-nft-tproxy +ip-full +curl +ca-bundle +ucode +ucode-mod-fs +ucode-mod-socket +ucode-mod-uloop +ucode-mod-uci +ucode-mod-ubus +usign` (trimmed `dnsmasq-full`, `resolveip`, `jsonfilter`, and `od` in `c933aea`)
- `scripts/build-apk.sh` downloads and SHA-256-verifies pinned SDKs from `scripts/sdk.sha256` (`immortalwrt-sdk-25.12.2` and `openwrt-sdk-25.12.6`, `ramips/mt7621`), compiles only Nagi's four `all`-arch APKs (`nagi`, `nagi-rules`, `luci-app-nagi`, `luci-i18n-nagi-zh-cn`) with `po2lmo`/`jsmin`, verifies APKs with `apk verify`, captures `APK-METADATA.txt` + `rules-manifest.json` + `SHA256SUMS`
- `scripts/bundle-apks.py` validates exact 4-APK + manifest checksums and produces `nagi-v<version>-<target>.zip` (stored APKs, deflated metadata) plus `.zip.sha256`
- `.github/workflows/apk.yml` runs on push/PR/dispatch for both flavors: executes `unittest`, `sh -n`, `node --check`, compiles every `.uc` file with pinned `ucode` (`c26214c683b6b1ff3d2b1ec1a37a4796b456d7db`), builds APKs, and optionally publishes tagged GitHub Releases (`vX.Y.Z-rN`) with generated changelogs

## Implementation

- LuCI views, shared client, CSS, menu, ACL, RPC, and translations: `packages/luci-app-nagi/`
- Connectivity probe helper: `packages/nagi/files/usr/lib/nagi/connectivity.sh`
- Package Makefiles: `packages/nagi/Makefile`, `packages/nagi-rules/Makefile`, `packages/luci-app-nagi/Makefile`
- Build & bundle scripts and CI: `scripts/build-apk.sh`, `scripts/bundle-apks.py`, `scripts/sdk.sha256`, `.github/workflows/apk.yml`
- Historical commits: `5e6f3fa`, `e8c2151`, `66d1b96`, `e70e970`, `5755385`, `1fe90ce`, `3fc892e`, `9d76a5a`, `6815f3e`, `c933aea`, `1eafc1b`, `f20781d`, `7e01029`

## Verification

- Host unit tests covering `rpcd` log filter, all seven `service_status` states, and `zh_Hans` translations: `python3 -m unittest discover -s tests -v` (`LuciStatusAndLogContractTest`, passing in 42/42 run on 2026-12-24)
- CI checks defined in `.github/workflows/apk.yml` (`unittest`, `sh -n`, `node --check`, pinned `ucode -c`, dual-flavor SDK APK build) cover tagged releases (`v0.2.0-r6`, `v0.2.0-r9`, `v0.2.0-r10`, `v0.2.0-r11`, `v0.2.1-r1`) and version bumps through `0.3.1-r1`; `node --check`, `ucode -c`, and SDK build were not re-run locally in this host session
