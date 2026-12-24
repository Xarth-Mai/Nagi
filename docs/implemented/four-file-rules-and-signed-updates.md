# Four-File Smart Routing Rules and Signed Updates

Status: implemented

## Background

Earlier rule bundles split ads and privacy separately and required heavier runtime filtering. Nagi standardized on a compact format-2 four-file rule set with deterministic build-time conflict resolution, pinned verifiable upstream sources, automated daily `usign`-signed releases, and atomic trial-and-rollback updates on flash-constrained routers.

## Design

### Format-2 Rule Bundle and Build Pipeline (`scripts/build-rules.py`)

- Builds four routing files from hash-pinned sources in `rules/sources.json` (each capped at `8 MiB`):
  - `china-ip.txt` (from `gaoyifan/china-operator-ip` `china46.txt`, MIT): collapsed IPv4/IPv6 global CIDRs with prefix ≥ 8
  - `direct-list.txt` (from `DustinWin/ruleset_geodata` `cn-lite`, `private`, `apple-cn`, `games-cn`, GPL-3.0-only, plus `rules/overrides/direct.txt`)
  - `proxy-list.txt` (from `DustinWin/ruleset_geodata` `proxy`, GPL-3.0-only AND LGPL-2.1-only, plus `rules/overrides/proxy.txt`)
  - `block-list.txt` (from `hagezi/dns-blocklists` `wildcard/light-onlydomains.txt`, GPL-3.0-only, plus `rules/overrides/block.txt`, verified never to overlap `rules/overrides/allow.txt` connectivity probes)
- Ships four matching license texts (`license-china-ip.txt`, `license-ruleset-geodata.txt`, `license-gfwlist.txt`, `license-hagezi.txt`) and `manifest.json` containing `format: 2`, `release_version` (`yyyy.mm.dd[a-z]?`), source metadata, per-file size/SHA-256, build stats, and a 16-hex `version` digest
- Resolves domain conflicts at build time for SmartDNS ART semantics (`resolve_routing()`): exact same-domain conflicts default to `proxy` unless listed in `rules/overrides/direct.txt`; cross-kind exact-vs-suffix conflicts convert the suffix side to sub-only `*.domain` and mark exact rules as `-.domain`; redundant same-action children are compacted while preserving longest-suffix-first overrides
- Normalizes domains (including IDNA/Punycode) and rejects context/regex/keyword syntax and numeric TLDs; records unconvertible upstream keys in `manifest.stats.unconvertible`
- Enforces entry bounds at build time (`china-ip`: 1,000–20,000; `direct`: 1,000–50,000; `proxy`: 5,000–100,000; `block`: 10,000–250,000)

### Automated Daily Release Workflow (`.github/workflows/rules.yml`)

- Runs daily via cron (`27 3 * * *`), on rule PRs, or via `workflow_dispatch`
- Builds pinned sources, fetches latest upstream revisions for `china-operator-ip` and `hagezi/dns-blocklists`, advances `release_version` via `next_version()`, skips publishing when `manifest.files` is unchanged, signs `manifest.json` with `usign` using `secrets.NAGI_RULES_SIGNING_KEY`, verifies with `rules/official/rules.pub`, and updates the fixed `rules` prerelease tag
- `scripts/build-apk.sh` embeds the latest verified official signed bundle when reachable and valid (falling back to building pinned repo sources), plus `/usr/share/nagi/official-rules/{url,rules.pub}`

### On-Router Verification, Trial, and Rollback (`update.sh`, `update.uc`)

- Daily scheduler (`update.sh schedule <token>`) uses `/proc/sys/kernel/random/uuid` (no `od` dependency) to jitter initial checks (`+900s..4500s`) and subsequent checks (`+86400s..90000s`) in `/var/run/nagi/update-due`, recovering cleanly from empty/corrupt state
- Acquires non-blocking `flock` on `/var/run/nagi/update.lock`
- Resolves update source (custom UCI `nagi.rules.update_url` + `/etc/nagi/rules.pub`, or official built-in URL + public key); requires HTTPS URLs without redirects off HTTPS (`--proto '=https' --proto-redir '=https' --max-redirs 5`)
- Tries active/saved SOCKS5 proxy first (`update.uc proxy`), falling back to direct HTTPS on download failure
- Verifies `usign -V`, exact file set (8 files), per-file limit (`<= 4,000,000` bytes), total limit (`<= 5,500,000` bytes), SHA-256, CIDR syntax/bounds, domain syntax (streaming `grep` without loading large arrays into RAM), and entry budgets (`china-ip`: 20k, `direct`: 50k, `proxy`: 100k, `block`: 250k)
- Stages atomically into `/etc/nagi/rules/<version>` via `.incoming.XXXXXXXX` + `sync`; when Nagi is running, restarts with `NAGI_RULES_TRIAL=<dest>` and waits up to 25s for `state` starting with `healthy ` and `update.uc trial <version>` confirming `meta.rules` and running `outbound`/`dns`/`dns_selector` instances
- Atomically switches relative symlink `/etc/nagi/rules/current` via `mv -Tf`, sends `SIGHUP` to `dnsmasq`, and prunes obsolete versions while preserving both `current` and live `/var/run/nagi/rules-path`; on trial/commit failure rolls back to previous rules and reports `rolled_back` or `rollback_failed`
- At runtime, `service.uc:filterRuleFile()` uses `grep -qE` first so non-overlapping custom domains avoid copying rule files into tmpfs

## Implementation

- Builder, overrides, sources, and licenses: `scripts/build-rules.py`, `rules/sources.json`, `rules/overrides/{direct,proxy,block,allow}.txt`, `rules/LICENSES/*.txt`, `rules/official/{url,rules.pub}`, `rules/version`
- CI rule signing and publishing: `.github/workflows/rules.yml`
- Router updater and validator: `packages/nagi/files/usr/lib/nagi/update.sh`, `packages/nagi/files/usr/lib/nagi/update.uc`, `packages/nagi/files/usr/lib/nagi/service.uc` (`filterRuleFile`)
- Package recipe: `packages/nagi-rules/Makefile`
- Historical commits: `5e6f3fa`, `3fc892e`, `c933aea` (trimmed `od`/`jsonfilter`, automated `rules.yml`), `f20781d` (four-file smart routing rules & daily updates), `e7b8266` (license install fix)

## Verification

- Host unit tests covering syntax, IDNA normalization, `china46` collapse, longest-match conflict resolution, `next_version`, pruning, proxy-to-direct fallback, and failure/rollback outcomes: `python3 -m unittest discover -s tests -v` (`test_rules.py`, `test_rule_storage.py`, all passing in 42/42 run on 2026-12-24)
- End-to-end QEMU update tests (require OpenWrt guest, not run in this host session): `tests/integration/qemu-router.sh` (signed update via HTTPS, bad signature rejected, saved SOCKS5 update while stopped with direct HTTPS blocked, unreachable SOCKS5 fallback to direct)
