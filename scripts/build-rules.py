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


def domain(value):
    value = value.rstrip(".").encode("idna").decode("ascii").lower()
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or not all(map(LABEL.fullmatch, labels)):
        raise ValueError(f"Invalid domain: {value!r}")
    if labels[-1].isdigit():
        raise ValueError(f"Numeric top-level label: {value!r}")
    return value


def compact_suffixes(names):
    """Eliminate an entry only when an already-included parent covers it."""
    def covered(name):
        labels = name.split(".")
        return any(".".join(labels[i:]) in names for i in range(1, len(labels)))
    return sorted(name for name in names if not covered(name))


def overlaps(first, second):
    return first == second or first.endswith("." + second) or second.endswith("." + first)


def lines(raw):
    return [line.strip() for line in raw.decode("utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def source_bytes(name, record, local):
    if local:
        raw = (local / name).read_bytes()
    else:
        url = ("https://raw.githubusercontent.com/" + record["repository"] + "/"
               + record["revision"] + "/" + record["path"])
        with urllib.request.urlopen(url, timeout=60) as response:
            raw = response.read(LIMIT + 1)
    if len(raw) > LIMIT or digest(raw) != record["sha256"]:
        raise ValueError(f"Source checksum/size mismatch: {name}")
    return raw


def build(output, local=None, sources_path=None, version=None):
    release_version = rule_version(version or (ROOT / "rules/version").read_text().strip())
    sources = json.loads((sources_path or (ROOT / "rules/sources.json")).read_bytes())
    inputs = {name: source_bytes(name, record, local) for name, record in sources.items()}
    domestic = set()
    for line in lines(inputs["cn-domain"]):
        match = re.fullmatch(r"server=/([^/]+)/114\.114\.114\.114", line)
        if not match:
            raise ValueError(f"Unexpected dnsmasq directive: {line!r}")
        domestic.add(match[1] if match[1] in {"cn", "top", "wang", "xn--55qx5d", "xn--fiqs8s", "xn--io0a7i"} else domain(match[1]))
    networks = {}
    for family in (4, 6):
        key = f"cn-ipv{family}"
        values = [ipaddress.ip_network(line) for line in lines(inputs[key])]
        if any(net.version != family or net.prefixlen < 8 or not net.is_global for net in values):
            raise ValueError(f"Unexpected address range: {key}")
        networks[key] = list(map(str, ipaddress.collapse_addresses(values)))

    policies = {}
    for name in ("direct", "proxy", "ads", "privacy", "allow"):
        raw = (ROOT / f"rules/overrides/{name}.txt").read_bytes()
        policies[name] = {domain(line) for line in lines(raw)}
    if any(overlaps(a, b) for a in policies["direct"] for b in policies["proxy"]):
        raise ValueError("Intersecting direct and proxy suffixes")
    if any(overlaps(a, b) for a in policies["allow"] for b in policies["ads"] | policies["privacy"]):
        raise ValueError("Built-in allow overlaps a block suffix")
    if len(policies["ads"] | policies["privacy"]) > 50_000:
        raise ValueError("Protection rules exceed budget")
    if not 10_000 <= len(domestic) <= 200_000 or any(not n for n in networks.values()):
        raise ValueError("Domestic rule coverage outside expected bounds")

    output.mkdir(parents=True, exist_ok=True)
    files = {}
    # Cluster common DNS suffixes and their preceding labels for APK compression.
    domestic_rules = sorted(compact_suffixes(domestic), key=lambda name: name[::-1])
    rules = {"cn-domain": domestic_rules, **networks,
             **{key: sorted(items) for key, items in policies.items()}}
    for name, items in rules.items():
        files[name + ".txt"] = ("\n".join(items) + ("\n" if items else "")).encode()
        print(f"{name}: {len(items)} entries")
    for name in ("cn-domain-license", "cn-ip-license"):
        files[name + ".txt"] = inputs[name]
    metadata = {name: {"size": len(raw), "sha256": digest(raw)} for name, raw in sorted(files.items())}
    manifest = {"format": 1, "release_version": release_version, "sources": sources, "files": metadata}
    # Existing clients use this identifier for immutable rule directories.
    manifest["version"] = digest(json.dumps(manifest, sort_keys=True).encode())[:16]
    for name, raw in files.items():
        (output / name).write_bytes(raw)
    (output / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    print(f"Rules {release_version}: {sum(map(len, files.values()))} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--source-dir", type=Path, help="Use cached, hash-verified source files")
    parser.add_argument("--sources", type=Path, help="Override rules/sources.json")
    parser.add_argument("--version", help="Override rules/version")
    args = parser.parse_args()
    build(args.output, args.source_dir, args.sources, args.version)
