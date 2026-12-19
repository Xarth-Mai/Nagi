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
	./scripts/feeds install dnsmasq-full smartdns firewall4 ip-full resolveip curl ca-bundle flock \
		ucode-mod-uci ucode-mod-fs ucode-mod-ubus ucode-mod-socket ucode-mod-uloop jsonfilter usign luci-base kmod-nft-tproxy
	touch .nagi-feeds-ready
fi
mkdir -p package/nagi-local
for name in nagi nagi-rules luci-app-nagi; do
	mkdir -p "package/nagi-local/$name"
	rsync -a --delete "$repo/packages/$name/" "package/nagi-local/$name/"
done
ucode_dyn='dynlink=fs,dynlink=uci,dynlink=ubus,dynlink=socket,dynlink=uloop,dynlink=/usr/lib/nagi/config.uc'
for file in "$repo"/packages/nagi/files/usr/lib/nagi/*.uc "$repo"/packages/luci-app-nagi/root/usr/share/rpcd/ucode/*.uc; do
	case "$file" in
		*/config.uc|*/firewall.uc) flag="module,$ucode_dyn" ;;
		*) flag="$ucode_dyn" ;;
	esac
	"$sdk/staging_dir/host/bin/ucode" "-c$flag" -o - "$file" >/dev/null
done
data=package/nagi-local/nagi-rules/data
python3 "$repo/scripts/build-rules.py" "$data"
if [ -s "$repo/rules/official/url" ]; then
	url="$(cat "$repo/rules/official/url")"
	printf '%s\n' "$url" | grep -Eq '^https://[a-zA-Z0-9.-]+(/[a-zA-Z0-9._~-]+)+$'
	# Only package a key and URL that already serve usable updates without credentials.
	public="$repo/rules/official/rules.pub"
	for file in manifest.json manifest.sig; do
		curl -q --proto '=https' --proto-redir '=https' --location --max-redirs 5 \
			--fail --silent --show-error --max-time 20 --max-filesize 65536 \
			-o "$data/.official-$file" "$url/$file"
	done
	"$sdk/staging_dir/host/bin/usign" -V -q -p "$public" \
		-m "$data/.official-manifest.json" -x "$data/.official-manifest.sig"
	mkdir -p "$data/official"
	cp "$repo/rules/official/url" "$public" "$data/official/"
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
