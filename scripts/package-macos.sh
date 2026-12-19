#!/bin/bash
# Build MockMini.app and an installer PKG.
# The app is ad-hoc signed. Apple Silicon then reports an unidentified developer
# ("不安全") instead of claiming the app is damaged. There is no Developer ID
# certificate here, so the package is not notarized.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
version="${MOCKMINI_VERSION:-0.2.0}"
dist="$root/dist"
app="$dist/MockMini.app"
rm -rf "$dist"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"

sdk="$(xcrun --sdk macosx --show-sdk-path)"
target="arm64-apple-macosx13.0"
if [[ "$(uname -m)" == "x86_64" ]]; then
  target="x86_64-apple-macosx13.0"
fi

xcrun swiftc -swift-version 5 -parse-as-library -O \
  -target "$target" -sdk "$sdk" \
  -framework SwiftUI -framework AppKit -framework Network -framework Security -framework CryptoKit \
  Sources/VPN/*.swift Sources/Client/LocalProxy.swift Sources/Client/SystemProxy.swift Sources/Client/MockMiniApp.swift \
  -o "$app/Contents/MacOS/MockMini"

cp Sources/Client/Info.plist "$app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $version" "$app/Contents/Info.plist"

# Ad-hoc signature. Without this, Gatekeeper on Apple Silicon says the app is damaged.
codesign --force --deep --sign - --timestamp=none "$app"
codesign --verify --verbose=2 "$app"

pkgbuild \
  --component "$app" \
  --install-location /Applications \
  --identifier com.mockmini.client \
  --version "$version" \
  "$dist/MockMini-${version}-component.pkg"

productbuild \
  --package "$dist/MockMini-${version}-component.pkg" \
  "$dist/MockMini-${version}.pkg"

rm -f "$dist/MockMini-${version}-component.pkg"
echo "Wrote $dist/MockMini-${version}.pkg"
codesign -dv "$app" 2>&1 | sed -n '1,12p'
