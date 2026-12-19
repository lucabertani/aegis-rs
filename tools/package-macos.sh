#!/bin/bash
# Builds the release of Aegis and makes Aegis.app (M4.1 of PLAN-MACOS.md).
#
# The bundle is dist/Aegis.app: the executable, Info.plist (identifier io.github.lucabertani.aegis,
# Q20; version from [workspace.package] of Cargo.toml; MallocLargeCache=0 in LSEnvironment, A5;
# LSUIElement, so that the icon in the Dock comes only with the window, Q6),
# the icon drawn from the shield (crates/platform/src/icon.rs) and the license of the icon font.
# Signed with the Hardened Runtime and our own certificate, "Aegis Code Signing" (M4.2): macOS knows
# the program by its identifier and that certificate, so a new version keeps the permissions and the
# item of the Keychain of the one before. A signature without a certificate is of one build only.
#
# Run it from anywhere:  tools/package-macos.sh
#   --skip-build   use the target/release/aegis already there
#   --ad-hoc       sign without the certificate (a trial on a Mac that does not have it)
#   --safari       put the Safari extension in it (M5.9), for this Mac only: see "The Safari extension" below
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

identity="Aegis Code Signing"
skip_build=0
ad_hoc=0
safari=0
for arg in "$@"; do
    case "$arg" in
        --skip-build) skip_build=1 ;;
        --ad-hoc) ad_hoc=1 ;;
        --safari) safari=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
if [ -z "$version" ]; then
    echo "the version is not in the [workspace.package] table of Cargo.toml" >&2
    exit 1
fi

# asked before the build, which takes minutes
# (the list is kept aside and not piped into `grep -q`, which leaves early and can make it fail)
identities="$(security find-identity -v -p codesigning)"
if [ "$ad_hoc" -eq 0 ] && ! grep -qF "\"$identity\"" <<<"$identities"; then
    echo "the certificate \"$identity\" is not in the Keychain, or is not trusted for code signing" >&2
    echo "(--ad-hoc signs without it)" >&2
    exit 1
fi

# Safari takes an extension signed by Apple's own certificates, the free one included. It is named by
# its hash: its name holds the address of whoever it belongs to.
if [ "$safari" -eq 1 ]; then
    apple="$(awk '/"Apple Development: /{print $2; exit}' <<<"$identities")"
    if [ -z "$apple" ]; then
        echo "no \"Apple Development\" certificate in the Keychain: Safari takes no extension without it" >&2
        exit 1
    fi
    if [ ! -d extension/node_modules ]; then
        echo "extension/node_modules is not there: run npm ci --ignore-scripts in extension first" >&2
        exit 1
    fi
fi

if [ "$skip_build" -eq 0 ]; then
    packages=(-p aegis)
    if [ "$safari" -eq 1 ]; then packages+=(-p aegis-safari); fi
    cargo build --release --locked "${packages[@]}"
fi
exe="target/release/aegis"
if [ ! -x "$exe" ]; then
    echo "$exe is not there" >&2
    exit 1
fi

app="dist/Aegis.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$exe" "$app/Contents/MacOS/aegis"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cargo run --release --locked -q -p aegis-platform --example app_icon -- "$work/AppIcon.iconset"
iconutil -c icns "$work/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
cp crates/ui-slint/fonts/LICENSE.txt "$app/Contents/Resources/LICENSE-icon-font.txt"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Aegis</string>
    <key>CFBundleExecutable</key>
    <string>aegis</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.lucabertani.aegis</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <!-- the buttons macOS puts in its own dialogs: in the language of the user if it is one of these -->
    <key>CFBundleLocalizations</key>
    <array>
        <string>en</string>
        <string>it</string>
    </array>
    <key>CFBundleName</key>
    <string>Aegis</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${version}</string>
    <key>CFBundleVersion</key>
    <string>${version}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSEnvironment</key>
    <dict>
        <key>MallocLargeCache</key>
        <string>0</string>
    </dict>
    <key>LSMinimumSystemVersion</key>
    <string>27.3</string>
    <!-- no icon in the Dock until a window opens (Q6): Aegis puts itself there with its window -->
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSHumanReadableCopyright</key>
    <string>Aegis, Apache License 2.0</string>
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist" >/dev/null

# what the bundle says must be what Cargo.toml says: a package without it is wrong
if [ "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" != "$version" ]; then
    echo "the version in Info.plist is not the one of Cargo.toml ($version)" >&2
    exit 1
fi

# The Safari extension (M5.4): its pages and a small program Safari starts in a sandbox. It has the
# certificate of Apple and Aegis keeps its own, so that macOS knows Aegis as before. The sandbox lets
# it open the socket of Aegis (crates/ipc/src/pipe.rs) and nothing else of the user's; there is no
# entitlement for a socket, only this rule.
if [ "$safari" -eq 1 ]; then
    component="$app/Contents/PlugIns/AegisSafari.appex"
    mkdir -p "$component/Contents/MacOS" "$component/Contents/Resources"
    cp target/release/aegis-safari "$component/Contents/MacOS/AegisSafari"
    node extension/build.mjs safari >/dev/null
    cp -R extension/dist/safari/ "$component/Contents/Resources/"
    cat > "$component/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Aegis</string>
    <key>CFBundleExecutable</key>
    <string>AegisSafari</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.lucabertani.aegis.safari</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>AegisSafari</string>
    <key>CFBundlePackageType</key>
    <string>XPC!</string>
    <key>CFBundleShortVersionString</key>
    <string>${version}</string>
    <key>CFBundleSupportedPlatforms</key>
    <array>
        <string>MacOSX</string>
    </array>
    <key>CFBundleVersion</key>
    <string>${version}</string>
    <key>LSMinimumSystemVersion</key>
    <string>27.3</string>
    <key>NSExtension</key>
    <dict>
        <key>NSExtensionPointIdentifier</key>
        <string>com.apple.Safari.web-extension</string>
        <key>NSExtensionPrincipalClass</key>
        <string>AegisSafariRequest</string>
    </dict>
</dict>
</plist>
PLIST
    cat > "$work/safari.entitlements" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
    <key>com.apple.security.temporary-exception.sbpl</key>
    <array>
        <string>(allow network-outbound (home-literal "/Library/Application Support/Aegis/nm.sock"))</string>
    </array>
</dict>
</plist>
PLIST
    plutil -lint "$component/Contents/Info.plist" "$work/safari.entitlements" >/dev/null
    # before the app: the signature of the app covers what is in it
    codesign --force --sign "$apple" --options runtime --timestamp=none \
        --entitlements "$work/safari.entitlements" "$component"
fi

if [ "$ad_hoc" -eq 1 ]; then
    codesign --force --sign - --options runtime "$app"
    signed="ad hoc"
else
    # no timestamp: the server of Apple gives one only to Apple's own certificates
    codesign --force --sign "$identity" --options runtime --timestamp=none "$app"
    signed="with \"$identity\""
fi
codesign --verify --strict --deep "$app"

# what macOS will know the program by: with the certificate it must not name this build (cdhash)
requirement="$(codesign --display --requirements - "$app" 2>/dev/null | sed -n 's/^.*designated => //p')"
if [ "$ad_hoc" -eq 0 ] && [[ "$requirement" != *"certificate leaf"* ]]; then
    echo "the signature is tied to this build and not to the certificate: $requirement" >&2
    exit 1
fi

size="$(du -sk "$app" | cut -f1)"
echo "Bundle:  $root/$app"
echo "Version: $version, $((size / 1024)) MB, signed $signed"
echo "Known as: $requirement"
