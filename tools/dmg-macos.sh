#!/bin/bash
# Makes the disk image of Aegis for macOS from dist/Aegis.app (M4.3 of PLAN-MACOS.md).
#
# The image is dist/aegis-macos-arm64.dmg: Aegis.app, a link to the Applications folder to drop it
# on, and the license. It is signed with the certificate of the bundle and not notarized (Q5):
# whoever downloads it allows the first opening in System Settings > Privacy & Security.
# dist/Aegis.app is only read. The finished image is opened again, out of sight, and what is in it
# is compared with the bundle.
#
# Run it from anywhere, after tools/package-macos.sh:  tools/dmg-macos.sh
#   --ad-hoc   take a bundle signed without the certificate, and leave the image unsigned (a trial)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

identity="Aegis Code Signing"
ad_hoc=0
for arg in "$@"; do
    case "$arg" in
        --ad-hoc) ad_hoc=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

app="dist/Aegis.app"
dmg="dist/aegis-macos-arm64.dmg"
if [ ! -d "$app" ]; then
    echo "$app is not there: run tools/package-macos.sh first" >&2
    exit 1
fi

# the Safari extension is for one Mac, and its signature names the person it belongs to (Q14)
if [ -e "$app/Contents/PlugIns" ]; then
    echo "$app has the Safari extension in it, which is not for others: run tools/package-macos.sh again without --safari" >&2
    exit 1
fi

# an image of an old or damaged bundle is worse than none
codesign --verify --strict --deep "$app"
version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
bundled="$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")"
if [ -z "$version" ] || [ "$bundled" != "$version" ]; then
    echo "$app is version $bundled and Cargo.toml says $version: run tools/package-macos.sh again" >&2
    exit 1
fi
if [ "$(lipo -archs "$app/Contents/MacOS/aegis")" != "arm64" ]; then
    echo "the program in $app is not for Apple silicon alone, as the name of the image says" >&2
    exit 1
fi
# kept aside and not piped into `grep -q`, which leaves early and makes codesign fail
signature="$(codesign --display --verbose=2 "$app" 2>&1)"
if [ "$ad_hoc" -eq 0 ] && ! grep -qxF "Authority=$identity" <<<"$signature"; then
    echo "$app is not signed with \"$identity\" (--ad-hoc takes it as it is)" >&2
    exit 1
fi

work="$(mktemp -d)"
mounted=0
cleanup() {
    if [ "$mounted" -eq 1 ]; then
        hdiutil detach "$work/mount" -quiet || hdiutil detach "$work/mount" -force -quiet || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

mkdir "$work/content" "$work/mount"
# ditto keeps the signature as it is
ditto "$app" "$work/content/Aegis.app"
ln -s /Applications "$work/content/Applications"
cp LICENSE "$work/content/LICENSE.txt"

# made aside: a failure leaves the image of before
hdiutil create -quiet -volname "Aegis" -srcfolder "$work/content" -fs APFS -format ULFO "$work/new.dmg"
if [ "$ad_hoc" -eq 0 ]; then
    codesign --sign "$identity" --identifier io.github.lucabertani.aegis.dmg --timestamp=none "$work/new.dmg"
    codesign --verify --strict "$work/new.dmg"
fi

hdiutil verify -quiet "$work/new.dmg"
hdiutil attach -quiet -nobrowse -noautoopen -readonly -mountpoint "$work/mount" "$work/new.dmg"
mounted=1
codesign --verify --strict --deep "$work/mount/Aegis.app"
diff -r "$app" "$work/mount/Aegis.app"
if [ "$(readlink "$work/mount/Applications")" != "/Applications" ]; then
    echo "the link to the Applications folder is not in the image" >&2
    exit 1
fi
hdiutil detach "$work/mount" -quiet
mounted=0

mv -f "$work/new.dmg" "$dmg"
echo "Image:   $root/$dmg"
echo "Version: $version, $(($(stat -f %z "$dmg") / 1024 / 1024)) MB"
echo "SHA-256: $(shasum -a 256 "$dmg" | cut -d' ' -f1)"
