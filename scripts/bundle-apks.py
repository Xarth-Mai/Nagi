#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
import hashlib
from pathlib import Path
import sys
import zipfile

PACKAGES = ("nagi", "nagi-rules", "luci-app-nagi", "luci-i18n-nagi-zh-cn")


def bundle(directory, version):
    apk_names = {f"{name}-{version}.apk" for name in PACKAGES}
    checked = apk_names | {"rules-manifest.json"}
    checksums = directory / "SHA256SUMS"
    entries = [line.split() for line in checksums.read_text().splitlines()]
    expected = {name: digest for digest, name in entries}
    if len(entries) != len(checked) or expected.keys() != checked:
        raise ValueError("Expected checksums for all four APKs and their rule manifest")
    if {apk.name for apk in directory.glob("*.apk")} != apk_names:
        raise ValueError("Expected exactly four APKs and their rule manifest")
    for name, digest in expected.items():
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Checksum mismatch: {name}")

    output = directory.parent / "release"
    output.mkdir(exist_ok=True)
    archive = output / f"nagi-v{version}-{directory.name}.zip"
    with zipfile.ZipFile(archive, "w") as package:
        for name in sorted(checked | {"SHA256SUMS", "APK-METADATA.txt"}):
            mode = zipfile.ZIP_STORED if name in apk_names else zipfile.ZIP_DEFLATED
            package.writestr(zipfile.ZipInfo(name), (directory / name).read_bytes(), compress_type=mode)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n")
    print(f"{archive.name}: {archive.stat().st_size} bytes")


if __name__ == "__main__":
    bundle(Path(sys.argv[1]), sys.argv[2])
