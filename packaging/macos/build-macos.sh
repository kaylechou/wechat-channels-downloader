#!/usr/bin/env bash
# Build WCD for macOS: Go core + Qt .app + macdeployqt + pinned FFmpeg.
# Unsigned / not notarized (same policy as the Pro tool): first launch
# needs right-click -> Open; quarantine can be cleared with
#   xattr -cr /Applications/微信视频号下载助手.app
#
# Prerequisites: Go 1.23+, Qt 6 with macdeployqt, CMake, Python 3.
# Usage: ./build-macos.sh <version> [arm64|amd64] [--skip-ffmpeg-dev]
# FFmpeg 9.1 for both Mac arches is pinned in components.lock.json
# (amd64 evermeet.cx, arm64 Martin Riedl; see packaging/COMPONENTS.md)
# and fetched fail-closed by hash. The Mac zips carry no LICENSE, so
# the GPLv3 text in packaging/macos/FFmpeg-LICENSE-GPLv3.txt is copied
# to Contents/MacOS/ffmpeg/LICENSE. --skip-ffmpeg-dev produces a
# clearly-marked dev bundle without ffmpeg that must not be released.
# Deployment target is macOS 12.0 (Qt 6.8 floor; arm64 FFmpeg minos
# is 12.0, amd64 FFmpeg minos is 10.13).
set -euo pipefail

VERSION="${1:?usage: build-macos.sh <version> [arm64|amd64]}"
# Version ends up in file names: strict semver only.
case "$VERSION" in
  *[!0-9A-Za-z.-]*|.*|*..*|*-) echo "invalid version: $VERSION" >&2; exit 1 ;;
esac
case "$VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "invalid version: $VERSION" >&2; exit 1 ;;
esac
ARCH="${2:-$(uname -m)}"
case "$ARCH" in arm64|aarch64) ARCH=arm64 ;; x86_64|amd64) ARCH=amd64 ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;; esac
SKIP_FFMPEG_DEV=0
[ "${3:-}" = "--skip-ffmpeg-dev" ] && SKIP_FFMPEG_DEV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIST="$ROOT/dist"
APP="$DIST/微信视频号下载助手.app"
MACOS_DIR="$APP/Contents/MacOS"
export MACOSX_DEPLOYMENT_TARGET=12.0
# Fresh bundle every build: merging over a previous arch's bundle
# could leave a wrong-arch ffmpeg/core behind.
rm -rf "$APP"
mkdir -p "$DIST" "$MACOS_DIR"

# 1) Go core -> Contents/MacOS/wcd
BUILD_ID="$VERSION+$(date -u +%Y%m%d%H%M%S)"
(cd "$ROOT/core" && GOOS=darwin GOARCH="$ARCH" CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w -X wcd/internal/api.Version=$VERSION -X wcd/internal/api.BuildID=$BUILD_ID" -o "$MACOS_DIR/wcd" ./cmd/wcd)
# Version-injection guard when the built core can run on this host
# (0.1.2 package reported 0.1.0 on device).
case "$(uname -m)" in
  arm64|aarch64) HOST_ARCH=arm64 ;; x86_64) HOST_ARCH=amd64 ;; *) HOST_ARCH="" ;;
esac
if [ "$HOST_ARCH" = "$ARCH" ]; then
  CORE_VERSION="$("$MACOS_DIR/wcd" version | awk '{print $1}')"
  [ "$CORE_VERSION" = "$VERSION" ] || {
    echo "core version mismatch: built $CORE_VERSION, expected $VERSION" >&2; exit 1; }
fi

# 2) Qt UI -> .app (CMake MACOSX_BUNDLE), then macdeployqt embeds the
#    Qt frameworks + platform plugin inside the bundle.
BUILD="$DIST/qt-build-macos-$ARCH"
# Xcode 26 SDK removed the AGL framework; Qt 6.8's WrapOpenGL config
# still links "-framework AGL", so linking fails with
# "ld: framework 'AGL' not found" (CI run 53161939310). When the
# active SDK has no AGL, drop that one link flag from the Qt config
# (the app uses no AGL symbols; QtGui's own runtime dependency is
# resolved by dyld from the OS, not by this link flag).
if [ -n "${QTDIR:-}" ]; then
  WRAP_GL="$QTDIR/lib/cmake/Qt6Gui/WrapOpenGLConfig.cmake"
  SDKROOT="$(xcrun --show-sdk-path 2>/dev/null || true)"
  if [ -f "$WRAP_GL" ] && grep -q "framework AGL" "$WRAP_GL" && \
     [ -n "$SDKROOT" ] && \
     [ ! -d "$SDKROOT/System/Library/Frameworks/AGL.framework" ]; then
    echo "SDK has no AGL framework: dropping -framework AGL from $WRAP_GL"
    sed -i '' 's/-framework AGL//g' "$WRAP_GL"
  fi
fi
cmake -S "$ROOT/app" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=12.0 \
  -DWCD_VERSION="$VERSION" \
  ${QTDIR:+-DCMAKE_PREFIX_PATH="$QTDIR"} \
  -DCMAKE_OSX_ARCHITECTURES="$([ "$ARCH" = arm64 ] && echo arm64 || echo x86_64)"
cmake --build "$BUILD" --config Release
BUILT_APP="$(find "$BUILD" -maxdepth 3 -name '*.app' | head -1)"
[ -n "$BUILT_APP" ] || { echo "Qt .app not produced" >&2; exit 1; }
# Merge built bundle over our staging bundle (keep core already placed).
cp -R "$BUILT_APP/Contents/." "$APP/Contents/"
# CMake names the executable WeChatChannelsDownloader; keep that canonical.
MACDEPLOYQT="${QTDIR:+$QTDIR/bin/}macdeployqt"
"$MACDEPLOYQT" "$APP" -always-overwrite

# 3) Pinned FFmpeg (hash-verified, fail-closed on mismatch).
if [ "$SKIP_FFMPEG_DEV" = 1 ]; then
  echo "WARNING: --skip-ffmpeg-dev: bundle has NO ffmpeg, dev only, do not release" >&2
  mkdir -p "$MACOS_DIR/ffmpeg"
  echo "dev bundle without ffmpeg" > "$MACOS_DIR/ffmpeg/README-DEV.txt"
  echo '[]' > "$MACOS_DIR/components-provenance.json"
else
  python3 "$ROOT/tools/fetch_components.py" --platform darwin --arch "$ARCH" \
    --staging "$MACOS_DIR"
fi
# GPL随包: Mac FFmpeg zips contain only the binary, no LICENSE.
cp "$ROOT/packaging/macos/FFmpeg-LICENSE-GPLv3.txt" "$MACOS_DIR/ffmpeg/LICENSE"

# 4) Rules.
mkdir -p "$MACOS_DIR/rules"
cp "$ROOT/rules/channels-rules.json" "$MACOS_DIR/rules/"
# Licence / third-party notices ship with the app (FFmpeg GPL text is
# ffmpeg/LICENSE, copied above from packaging/macos/).
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/THIRD_PARTY_NOTICES.md" "$MACOS_DIR/"

# 5) Architecture assertions: every shipped executable must be exactly
#    the target arch (amd64 = x86_64). A wrong-arch ffmpeg/core/UI
#    fails the build here, never ships silently.
WANT_ARCH="$([ "$ARCH" = arm64 ] && echo arm64 || echo x86_64)"
assert_arch() {
  got="$(lipo -archs "$1")"
  [ "$got" = "$WANT_ARCH" ] || {
    echo "arch mismatch: $1 is '$got', expected '$WANT_ARCH'" >&2; exit 1; }
  echo "arch OK: $1 ($got)"
}
assert_arch "$MACOS_DIR/wcd"
assert_arch "$MACOS_DIR/WeChatChannelsDownloader"
if [ "$SKIP_FFMPEG_DEV" = 0 ]; then
  assert_arch "$MACOS_DIR/ffmpeg/ffmpeg"
  assert_arch "$MACOS_DIR/ffmpeg/ffprobe"
fi

# 6) Verify + ad-hoc sign (unsigned distribution; ad-hoc keeps Gatekeeper
#    behaviour predictable for right-click-open, it is not Developer ID).
if [ "$SKIP_FFMPEG_DEV" = 0 ]; then
  python3 "$ROOT/tools/verify_staging.py" --platform darwin --staging "$APP" \
    > "$DIST/stage-macos-$ARCH.sha256"
fi
codesign --force --deep --sign - "$APP" || \
  echo "WARNING: ad-hoc codesign failed; bundle is unsigned" >&2

# 7) Zip with ditto (preserves bundle structure/symlinks).
OUT="$DIST/WCD-$VERSION-macos-$ARCH.zip"
rm -f "$OUT"
ditto -c -k --keepParent "$APP" "$OUT"
echo "Done: $OUT"
echo "Uninstall: run the in-app cleanup first (restore proxy/trust), then"
echo "drag the .app to Trash and optionally delete ~/.wcd."
