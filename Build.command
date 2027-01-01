#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Run this on your Mac, not Linux."
  exit 1
fi
if ! /usr/bin/xcode-select -p >/dev/null 2>&1; then
  echo "Apple Command Line Tools are required. Install them and run this script again."
  /usr/bin/xcode-select --install || true
  exit 1
fi
/usr/bin/xcrun --sdk macosx --show-sdk-path >/dev/null
APP="$PWD/QuietMount.app"
if [[ -e "$APP" ]]; then
  echo "Move the existing QuietMount.app out of this folder before rebuilding."
  exit 1
fi
TEMP="$(/usr/bin/mktemp -d "$PWD/.quietmount-build.XXXXXX")"
trap '/bin/rm -rf "$TEMP"' EXIT
BUNDLE="$TEMP/QuietMount.app"
mkdir -p "$BUNDLE/Contents/MacOS" "$BUNDLE/Contents/Resources"
/bin/cp Info.plist "$BUNDLE/Contents/Info.plist"
# Generate the official macOS multi-resolution icon from the approved artwork.
ICONSET="$TEMP/QuietMount.iconset"
mkdir -p "$ICONSET"
for SIZE in 16 32 128 256 512; do
  /usr/bin/sips -z "$SIZE" "$SIZE" QuietMount.png --out "$ICONSET/icon_${SIZE}x${SIZE}.png" >/dev/null
  DOUBLE=$((SIZE * 2))
  /usr/bin/sips -z "$DOUBLE" "$DOUBLE" QuietMount.png --out "$ICONSET/icon_${SIZE}x${SIZE}@2x.png" >/dev/null
done
/usr/bin/iconutil -c icns "$ICONSET" -o "$BUNDLE/Contents/Resources/QuietMount.icns"
/usr/bin/plutil -lint "$BUNDLE/Contents/Info.plist"
# Native arm64 by default. For Intel, run ARCH=x86_64 bash Build.command.
ARCH="${ARCH:-arm64}"
case "$ARCH" in arm64|x86_64) ;; *) echo "Unsupported architecture: $ARCH"; exit 1;; esac
# Run offline tests on the host Mac before compiling the app.
# These fixtures never contact GitHub or the local network.
echo "Testing version comparison and reconnect policy…"
/usr/bin/xcrun --sdk macosx clang -std=c11 -Wall -Wextra -Werror -O2 \
  QMPolicy.c Tests/PolicyTests.c -o "$TEMP/PolicyTests"
"$TEMP/PolicyTests"
echo "Testing GitHub release parsing…"
/usr/bin/xcrun --sdk macosx clang -std=c11 -Wall -Wextra -Os \
  -c QMPolicy.c -o "$TEMP/QMPolicy-host.o"
/usr/bin/xcrun --sdk macosx clang -mmacosx-version-min=13.0 \
  -fobjc-arc -Wall -Wextra -O2 -framework Foundation \
  QMUpdate.m Tests/UpdateTests.m "$TEMP/QMPolicy-host.o" -o "$TEMP/UpdateTests"
"$TEMP/UpdateTests"
echo "Testing SMB share listing parser and address validation…"
/usr/bin/xcrun --sdk macosx clang -mmacosx-version-min=13.0 \
  -fobjc-arc -Wall -Wextra -O2 -framework Foundation \
  QMShareListing.m Tests/ShareListingTests.m -o "$TEMP/ShareListingTests"
"$TEMP/ShareListingTests"
/usr/bin/xcrun --sdk macosx clang -arch "$ARCH" -std=c11 -mmacosx-version-min=13.0 \
  -Wall -Wextra -Os -c QMPolicy.c -o "$TEMP/QMPolicy-app.o"
/usr/bin/xcrun --sdk macosx clang -arch "$ARCH" -mmacosx-version-min=13.0 \
  -fobjc-arc -fblocks -Wall -Wextra -Os -Wl,-dead_strip \
  -framework AppKit -framework Foundation -framework NetFS -framework ServiceManagement -framework Network \
  QuietMount.m QMShareListing.m QMUpdate.m "$TEMP/QMPolicy-app.o" -o "$BUNDLE/Contents/MacOS/QuietMount"
/usr/bin/lipo -verify_arch "$ARCH" "$BUNDLE/Contents/MacOS/QuietMount"
/usr/bin/codesign --force --sign - "$BUNDLE"
/usr/bin/codesign --verify --strict --verbose=2 "$BUNDLE"
/bin/mv "$BUNDLE" "$APP"
echo "QuietMount.app ($ARCH) is ready. Copy it to Applications and open it."
/usr/bin/open -R "$APP"
