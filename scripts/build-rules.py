#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
import argparse
from datetime import date
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 8 * 1024 * 1024
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
DIRECT_SOURCES = ("cn-lite", "private", "apple-cn", "games-cn")
LICENSE_FILES = {
    "license-china-ip.txt": "rules/LICENSES/china-ip.txt",
    "license-ruleset-geodata.txt": "rules/LICENSES/ruleset-geodata.txt",
    "license-gfwlist.txt": "rules/LICENSES/gfwlist.txt",
    "license-hagezi.txt": "rules/LICENSES/hagezi.txt",
}
RULE_FILES = ("china-ip.txt", "direct-list.txt", "proxy-list.txt", "block-list.txt")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def rule_version(value):
    if not re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}[a-z]?", value):
        raise ValueError("Rule release version must be yyyy.mm.dd with an optional a-z suffix")
    date.fromisoformat(value[:10].replace(".", "-"))
    return value


def next_version(today, previous=""):
    today = rule_version(today)
    if len(today) != 10:
        raise ValueError("Base date must be yyyy.mm.dd")
    if not previous:
        return today
    previous = rule_version(previous)
    if today > previous[:10]:
        return today
    if today < previous[:10]:
        raise ValueError("Current date is older than previous rule release version")
    if len(previous) == 10:
        return today + "a"
    if previous[-1] < "z":
        return today + chr(ord(previous[-1]) + 1)
    raise ValueError("Exhausted daily rule release revisions")


def domain(value, allow_single=False):
    raw = value.strip()
    if raw.startswith("."):
        raw = raw[1:]
    value = raw.rstrip(".").encode("idna").decode("ascii").lower()
    labels = value.split(".")
    min_labels = 1 if allow_single else 2
    if len(value) > 253 or len(labels) < min_labels or not all(map(LABEL.fullmatch, labels)):
        raise ValueError(f"Invalid domain: {value!r}")
    if labels[-1].isdigit():
        raise ValueError(f"Numeric top-level label: {value!r}")
    return value


def overlaps(first, second):
    return first == second or first.endswith("." + second) or second.endswith("." + first)


def longest_parent(name, suffixes):
    labels = name.split(".")
    for i in range(1, len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in suffixes:
            return candidate
    return None


def covered_eq_or_parent(name, suffixes):
    labels = name.split(".")
    return any(".".join(labels[i:]) in suffixes for i in range(len(labels)))


def compact_suffixes(names):
    """Eliminate an entry only when an already-included parent covers it."""
    def covered(name):
        labels = name.split(".")
        return any(".".join(labels[i:]) in names for i in range(1, len(labels)))
    return sorted(name for name in names if not covered(name))


def compact_routing_suffixes(own_suffix, other_suffix):
    """Drop a suffix only when its longest parent across both sets has the same action."""
    kept = set()
    for name in own_suffix:
        parent_own = longest_parent(name, own_suffix)
        parent_other = longest_parent(name, other_suffix)
        if parent_own and (not parent_other or len(parent_own) > len(parent_other)):
            continue
        kept.add(name)
    return kept


def prune_exact_rules(own_exact, own_suffix, other_suffix):
    """Drop an exact rule only when its longest parent across both sets has the same action."""
    kept = set()
    for name in own_exact:
        parent_own = longest_parent(name, own_suffix)
        parent_other = longest_parent(name, other_suffix)
        if parent_own and (not parent_other or len(parent_own) > len(parent_other)):
            continue
        kept.add(name)
    return kept


def resolve_routing(d_exact, d_suffix, p_exact, p_suffix, direct_exceptions=()):
    """Resolve same-domain conflicts at build time and emit SmartDNS domain-set syntax."""
    d_exact, d_suffix = set(d_exact), set(d_suffix)
    p_exact, p_suffix = set(p_exact), set(p_suffix)
    exceptions = set(direct_exceptions)

    exact_conflicts = sorted(d_exact & p_exact)
    suffix_conflicts = sorted(d_suffix & p_suffix)
    exact_to_direct, exact_to_proxy = [], []
    suffix_to_direct, suffix_to_proxy = [], []

    for name in exact_conflicts:
        if name in exceptions:
            p_exact.discard(name)
            exact_to_direct.append(name)
        else:
            d_exact.discard(name)
            exact_to_proxy.append(name)
    for name in suffix_conflicts:
        if name in exceptions:
            p_suffix.discard(name)
            suffix_to_direct.append(name)
        else:
            d_suffix.discard(name)
            suffix_to_proxy.append(name)

    # In SmartDNS ART, a suffix rule `.foo.` is longer than exact `-.foo` (`.foo`),
    # so convert a cross-set suffix on the same domain into sub-only `*.foo`.
    d_sub_only = p_exact & d_suffix
    p_sub_only = d_exact & p_suffix

    d_exact_pruned = prune_exact_rules(d_exact, d_suffix, p_suffix)
    p_exact_pruned = prune_exact_rules(p_exact, p_suffix, d_suffix)
    d_suffix_comp = compact_routing_suffixes(d_suffix, p_suffix)
    p_suffix_comp = compact_routing_suffixes(p_suffix, d_suffix)

    def format_rules(exact_set, suffix_set, sub_only_set):
        items = []
        for name in exact_set:
            items.append("-." + name)
        for name in suffix_set:
            items.append(("*." + name) if name in sub_only_set else name)
        return sorted(items, key=lambda entry: entry[::-1])

    conflicts = {
        "exact_same_to_direct": exact_to_direct,
        "exact_same_to_proxy": exact_to_proxy,
        "suffix_same_to_direct": suffix_to_direct,
        "suffix_same_to_proxy": suffix_to_proxy,
        "cross_kind_sub_only": sorted(d_sub_only | p_sub_only),
    }
    stats = {
        "direct_exact": len(d_exact_pruned),
        "direct_suffix": len(d_suffix_comp),
        "proxy_exact": len(p_exact_pruned),
        "proxy_suffix": len(p_suffix_comp),
    }
    return (
        format_rules(d_exact_pruned, d_suffix_comp, d_sub_only),
        format_rules(p_exact_pruned, p_suffix_comp, p_sub_only),
        conflicts,
        stats,
    )


def lines(raw):
    return [line.strip() for line in raw.decode("utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def source_url(record):
    if "release" in record:
        return (f"https://github.com/{record['repository']}/releases/download/"
                f"{record['release']}/{record['asset']}")
    return (f"https://raw.githubusercontent.com/{record['repository']}/"
            f"{record['revision']}/{record['path']}")


def source_bytes(name, record, local):
    if local:
        raw = (local / name).read_bytes()
    else:
        req = urllib.request.Request(source_url(record), headers={"User-Agent": "nagi-rules-builder"})
        with urllib.request.urlopen(req, timeout=60) as response:
            raw = response.read(LIMIT + 1)
    if len(raw) > LIMIT or digest(raw) != record["sha256"]:
        raise ValueError(f"Source checksum/size mismatch: {name}")
    return raw


def parse_singbox_ruleset(raw, source_name):
    data = json.loads(raw)
    exact, suffix, unconvertible = set(), set(), {}
    for rule in data.get("rules", []):
        for key, value in rule.items():
            if key == "domain":
                for entry in value:
                    exact.add(domain(entry, allow_single=True))
            elif key == "domain_suffix":
                for entry in value:
                    suffix.add(domain(entry, allow_single=True))
            else:
                count = len(value) if isinstance(value, list) else 1
                unconvertible[f"{source_name}:{key}"] = unconvertible.get(f"{source_name}:{key}", 0) + count
    return exact, suffix, unconvertible


def parse_china46(raw):
    v4, v6 = [], []
    for line in lines(raw):
        net = ipaddress.ip_network(line, strict=True)
        if net.prefixlen < 8 or not net.is_global:
            raise ValueError(f"Unexpected address range in china46: {line!r}")
        (v4 if net.version == 4 else v6).append(net)
    c4 = list(map(str, ipaddress.collapse_addresses(v4)))
    c6 = list(map(str, ipaddress.collapse_addresses(v6)))
    return c4, c6


def load_overrides(name):
    path = ROOT / f"rules/overrides/{name}.txt"
    if not path.exists():
        return set()
    return {domain(line, allow_single=True) for line in lines(path.read_bytes())}


def build(output, local=None, sources_path=None, version=None):
    release_version = rule_version(version or (ROOT / "rules/version").read_text().strip())
    sources = json.loads((sources_path or (ROOT / "rules/sources.json")).read_bytes())
    inputs = {name: source_bytes(name, record, local) for name, record in sources.items()}

    c4, c6 = parse_china46(inputs["china46"])
    if len(c4) < 1000 or len(c6) < 200 or len(c4) + len(c6) > 20_000:
        raise ValueError(f"China IP coverage outside expected bounds: v4={len(c4)} v6={len(c6)}")

    d_exact, d_suffix, unconvertible = set(), set(), {}
    for name in DIRECT_SOURCES:
        ex, su, skipped = parse_singbox_ruleset(inputs[name], name)
        d_exact |= ex
        d_suffix |= su
        unconvertible.update(skipped)
    p_exact, p_suffix, skipped = parse_singbox_ruleset(inputs["proxy"], "proxy")
    unconvertible.update(skipped)

    block_raw = {domain(line, allow_single=True) for line in lines(inputs["hagezi-light"])}

    ov_direct = load_overrides("direct")
    ov_proxy = load_overrides("proxy")
    ov_block = load_overrides("block")
    ov_allow = load_overrides("allow")

    if ov_direct & ov_proxy:
        raise ValueError(f"Exact conflict between direct and proxy overrides: {sorted(ov_direct & ov_proxy)}")
    if any(overlaps(a, b) for a in ov_allow for b in ov_block):
        raise ValueError("Protected probe domain overlaps block overrides")

    d_suffix |= ov_direct
    p_suffix |= ov_proxy
    block_raw |= ov_block

    blocked_probes = sorted(name for name in ov_allow if covered_eq_or_parent(name, block_raw))
    if blocked_probes:
        raise ValueError(f"Block list would block connectivity probes: {blocked_probes}")

    direct_rules, proxy_rules, conflicts, routing_stats = resolve_routing(
        d_exact, d_suffix, p_exact, p_suffix, direct_exceptions=ov_direct
    )
    block_rules = sorted(compact_suffixes(block_raw), key=lambda entry: entry[::-1])
    china_ip_rules = c4 + c6

    if not 1_000 <= len(direct_rules) <= 50_000:
        raise ValueError(f"Direct rules outside expected bounds: {len(direct_rules)}")
    if not 5_000 <= len(proxy_rules) <= 100_000:
        raise ValueError(f"Proxy rules outside expected bounds: {len(proxy_rules)}")
    if not 10_000 <= len(block_rules) <= 250_000:
        raise ValueError(f"Block rules outside expected bounds: {len(block_rules)}")

    output.mkdir(parents=True, exist_ok=True)
    files = {}
    for name, items in (
        ("china-ip.txt", china_ip_rules),
        ("direct-list.txt", direct_rules),
        ("proxy-list.txt", proxy_rules),
        ("block-list.txt", block_rules),
    ):
        files[name] = ("\n".join(items) + ("\n" if items else "")).encode()
        print(f"{name}: {len(items)} entries ({len(files[name])} bytes)")

    for out_name, repo_path in LICENSE_FILES.items():
        files[out_name] = (ROOT / repo_path).read_bytes()

    if unconvertible:
        print(f"Unconvertible upstream rules skipped: {unconvertible}")
    print(f"Resolved conflicts: {conflicts}")

    metadata = {name: {"size": len(raw), "sha256": digest(raw)} for name, raw in sorted(files.items())}
    stats = {
        "china_ipv4": len(c4),
        "china_ipv6": len(c6),
        **routing_stats,
        "block_suffix": len(block_rules),
        "unconvertible": unconvertible,
        "conflicts": conflicts,
    }
    manifest = {
        "format": 2,
        "release_version": release_version,
        "sources": sources,
        "files": metadata,
        "stats": stats,
    }
    manifest["version"] = digest(json.dumps(manifest, sort_keys=True).encode())[:16]
    for name, raw in files.items():
        (output / name).write_bytes(raw)
    (output / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    print(f"Rules {release_version} ({manifest['version']}): {sum(map(len, files.values()))} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--source-dir", type=Path, help="Use cached, hash-verified source files")
    parser.add_argument("--sources", type=Path, help="Override rules/sources.json")
    parser.add_argument("--version", help="Override rules/version")
    args = parser.parse_args()
    build(args.output, args.source_dir, args.sources, args.version)
