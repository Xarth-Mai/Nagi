#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

repo="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
flavor="${1:-immortalwrt}"
recipe="$repo/packages/nagi/Makefile"
version="$(sed -n 's/^PKG_VERSION:=//p' "$recipe")"
revision="$(sed -n 's/^PKG_RELEASE:=//p' "$recipe")"
pkg_version="$version-r$revision"
printf '%s\n' "$pkg_version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-r[1-9][0-9]*$' || {
	echo 'Invalid Nagi package version' >&2
	exit 1
}
case "$flavor" in immortalwrt|openwrt) ;; *) echo 'Choose immortalwrt or openwrt' >&2; exit 2 ;; esac
checksum="$(grep -F " *$flavor-sdk-" "$repo/scripts/sdk.sha256")"
archive="${checksum##* }"
archive="${archive#\*}"
name="${archive%.tar.zst}"
firmware="${name#"$flavor-sdk-"}"
firmware="${firmware%%-ramips-mt7621_*}"
target="$flavor-$firmware-ramips-mt7621"
base="${NAGI_BUILD_DIR:-$repo/build}/$flavor"
mkdir -p "$base"
base="$(CDPATH='' cd -- "$base" && pwd)"
sdk="$base/$name"
cd "$base"
if [ ! -d "$sdk" ]; then
	curl --fail --show-error --silent --location --retry 3 \
		"https://downloads.$flavor.org/releases/$firmware/targets/ramips/mt7621/$archive" -o "$archive"
	printf '%s\n' "$checksum" | sha256sum -c -
	stage="$(mktemp -d "$base/.sdk.XXXXXXXX")"
	trap 'rm -rf "$stage"' EXIT
	trap 'exit 1' HUP INT TERM
	tar --zstd -xf "$archive" -C "$stage"
	mv -T "$stage/$name" "$sdk"
	rmdir "$stage"
	trap - EXIT HUP INT TERM
fi
cd "$sdk"
# The SDK embeds immutable feed revisions. Install feed metadata for dependency resolution,
# then compile only Nagi's packages. The firmware supplies the dependencies at install time.
if [ ! -f .nagi-feeds-ready ]; then
	./scripts/feeds update base packages luci
	./scripts/feeds install dnsmasq smartdns firewall4 ip-full curl ca-bundle \
		ucode-mod-uci ucode-mod-fs ucode-mod-ubus ucode-mod-socket ucode-mod-uloop usign luci-base kmod-nft-tproxy
	touch .nagi-feeds-ready
fi
mkdir -p package/nagi-local
for name in nagi nagi-rules luci-app-nagi; do
	mkdir -p "package/nagi-local/$name"
	rsync -a --delete "$repo/packages/$name/" "package/nagi-local/$name/"
done
data=package/nagi-local/nagi-rules/data
rm -rf "$data" && mkdir -p "$data"
bundled_official=0
if [ -s "$repo/rules/official/url" ]; then
	url="$(cat "$repo/rules/official/url")"
	printf '%s\n' "$url" | grep -Eq '^https://[a-zA-Z0-9.-]+(/[a-zA-Z0-9._~-]+)+$'
	# Only package a key and URL that already serve usable updates without credentials.
	public="$repo/rules/official/rules.pub"
	official_stage="$(mktemp -d "$base/.official.XXXXXXXX")"
	trap 'rm -rf "$official_stage"' EXIT
	manifest_ok=1
	for pair in 'manifest.json 65536' 'manifest.sig 8192'; do
		file="${pair% *}"
		limit="${pair#* }"
		if ! curl -q --proto '=https' --proto-redir '=https' --location --max-redirs 5 \
			--fail --silent --show-error --max-time 20 --max-filesize "$limit" \
			-o "$official_stage/$file" "$url/$file"; then
			manifest_ok=0
			break
		fi
	done
	if [ "$manifest_ok" = 1 ]; then
		"$sdk/staging_dir/host/bin/usign" -V -q -p "$public" \
			-m "$official_stage/manifest.json" -x "$official_stage/manifest.sig"
	fi
	if [ "$manifest_ok" = 1 ] && python3 - "$official_stage/manifest.json" "$repo/rules/version" >"$official_stage/files" <<'PY'
import json, pathlib, re, sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
repo_version = pathlib.Path(sys.argv[2]).read_text().strip()
expected = {
    "china-ip.txt", "direct-list.txt", "proxy-list.txt", "block-list.txt",
    "license-china-ip.txt", "license-ruleset-geodata.txt", "license-gfwlist.txt", "license-hagezi.txt",
}
if manifest.get("format") != 2 or not re.fullmatch(r"[a-f0-9]{16}", manifest.get("version", "")):
    sys.exit(1)
release_version = manifest.get("release_version", "")
if not re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}[a-z]?", release_version) or release_version < repo_version:
    sys.exit(1)
files = manifest.get("files")
if not isinstance(files, dict) or set(files) != expected:
    sys.exit(1)
total = 0
for name in sorted(expected):
    info = files[name]
    size = info.get("size")
    digest = info.get("sha256", "")
    if type(size) is not int or not (0 <= size <= 4000000) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        sys.exit(1)
    total += size
    if total > 5500000:
        sys.exit(1)
    print(f"{name} {size} {digest}")
PY
	then
		ok=1
		while read -r name size digest; do
			limit="$size"
			[ "$limit" -gt 0 ] || limit=1
			if ! curl -q --proto '=https' --proto-redir '=https' --location --max-redirs 5 \
				--fail --silent --show-error --max-time 45 --max-filesize "$limit" \
				-o "$official_stage/$name" "$url/$name" ||
				[ "$(wc -c <"$official_stage/$name")" -ne "$size" ] ||
				[ "$(sha256sum "$official_stage/$name" | awk '{print $1}')" != "$digest" ]; then
				ok=0
				break
			fi
		done <"$official_stage/files"
		if [ "$ok" = 1 ]; then
			cp "$official_stage"/*.txt "$official_stage/manifest.json" "$data/"
			bundled_official=1
			echo "Bundled signed official rules from $url"
		fi
	fi
	if [ "$bundled_official" != 1 ]; then
		echo "Falling back to pinned repository rules" >&2
	fi
	mkdir -p "$data/official"
	cp "$repo/rules/official/url" "$public" "$data/official/"
	rm -rf "$official_stage"
	trap - EXIT
fi
if [ "$bundled_official" != 1 ]; then
	python3 "$repo/scripts/build-rules.py" "$data"
fi
cat >.config <<'CONFIG'
CONFIG_PACKAGE_nagi=m
CONFIG_PACKAGE_nagi-rules=m
CONFIG_PACKAGE_luci-app-nagi=m
CONFIG_LUCI_LANG_zh_Hans=m
CONFIG_PACKAGE_luci-i18n-nagi-zh-cn=m
CONFIG_SIGNED_PACKAGES=n
CONFIG
make defconfig
# Only LuCI's native host generators are needed for these all-architecture packages.
make -C feeds/luci/modules/luci-base/src po2lmo jsmin
export PATH="$sdk/feeds/luci/modules/luci-base/src:$sdk/staging_dir/host/bin:$PATH"
for name in nagi-rules nagi luci-app-nagi; do
	make -C "package/nagi-local/$name" TOPDIR="$sdk" clean
	make -C "package/nagi-local/$name" TOPDIR="$sdk" "CONFIG_PACKAGE_$name=m" CONFIG_PACKAGE_luci-i18n-nagi-zh-cn=m V=s compile
done
out="$repo/dist/$target"
# Stage exactly one version so previous APKs cannot leak into a new release.
mkdir -p "$repo/dist"
stage="$(mktemp -d "$repo/dist/.apk.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
for name in nagi nagi-rules luci-app-nagi luci-i18n-nagi-zh-cn; do
	file="$(find bin -type f -name "$name-$pkg_version.apk" -print)"
	[ -f "$file" ] || { echo "Missing APK: $name" >&2; exit 1; }
	cp "$file" "$stage/"
done
cp package/nagi-local/nagi-rules/data/manifest.json "$stage/rules-manifest.json"
(
	cd "$stage"
	sha256sum -- *.apk rules-manifest.json >SHA256SUMS
	for apk in *.apk; do
		"$sdk/staging_dir/host/bin/apk" verify --allow-untrusted "$apk" >&2
		"$sdk/staging_dir/host/bin/apk" adbdump "$apk" |
			awk '/^# |package-info:|^  (name|version|arch|installed-size|depends|provides|replaces):|^    - / {print} /paths:/{exit}'
	done >APK-METADATA.txt
)
mkdir -p "$out"
rsync -a --delete "$stage/" "$out/"
python3 "$repo/scripts/bundle-apks.py" "$out" "$pkg_version"
