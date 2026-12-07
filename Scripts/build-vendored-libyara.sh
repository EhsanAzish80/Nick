#!/bin/bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=4.6.0
COMMIT=6d47342e825e59f5d8f20874d0778332bcec83a6
SOURCE_SHA=085e4ff1e5d487b9ebe056042c1afe075b0806b44fe7a37335dfe126e3bf06af
BUILD_ROOT=${BUILD_ROOT:-"/private/tmp/NickLibYARA-${VERSION}"}
VENDOR="$ROOT/Nick/Core/YARAEngine/Vendor"
mkdir -p "$BUILD_ROOT"
ARCHIVE="$BUILD_ROOT/source.tar.gz"
if [[ ! -f "$ARCHIVE" ]]; then
  curl --fail --location --proto '=https' --tlsv1.2 --max-time 180 \
    "https://api.github.com/repos/VirusTotal/yara/tarball/$COMMIT" -o "$ARCHIVE"
fi
echo "$SOURCE_SHA  $ARCHIVE" | shasum -a 256 -c -
[[ ! -e "$BUILD_ROOT/source" ]] || { echo 'Use a fresh build directory.' >&2; exit 1; }
mkdir "$BUILD_ROOT/source"
tar -xf "$ARCHIVE" --strip-components=1 -C "$BUILD_ROOT/source"
(cd "$BUILD_ROOT/source" && ./bootstrap.sh) > "$BUILD_ROOT/bootstrap.log" 2>&1
SDK=$(xcrun --sdk macosx --show-sdk-path)
CLANG=$(xcrun --find clang)
for ARCH in arm64 x86_64; do
  mkdir "$BUILD_ROOT/$ARCH"
  (
    cd "$BUILD_ROOT/$ARCH"
    export MACOSX_DEPLOYMENT_TARGET=14.0
    CC="$CLANG -arch $ARCH" CFLAGS='-O2 -g -mmacosx-version-min=14.0' \
      CPPFLAGS="-isysroot $SDK" LDFLAGS="-arch $ARCH -isysroot $SDK -mmacosx-version-min=14.0" \
      "$BUILD_ROOT/source/configure" --build=aarch64-apple-darwin \
      --host="$ARCH-apple-darwin" --disable-shared --enable-static \
      --disable-proc-scan --without-crypto --enable-macho
    make -j4 libyara.la
  ) > "$BUILD_ROOT/$ARCH.log" 2>&1
done
lipo -create "$BUILD_ROOT/arm64/.libs/libyara.a" \
  "$BUILD_ROOT/x86_64/.libs/libyara.a" -output "$BUILD_ROOT/libyara-universal.a"
ARCHITECTURES=$(lipo -archs "$BUILD_ROOT/libyara-universal.a")
python3 - "$ARCHITECTURES" <<'PY'
import sys
assert set(sys.argv[1].split()) == {'arm64', 'x86_64'}, 'Unexpected universal architectures'
PY
cp "$BUILD_ROOT/libyara-universal.a" "$VENDOR/libyara-universal.a"
python3 - "$BUILD_ROOT/source/libyara/include" "$VENDOR/include" <<'PY'
from pathlib import Path
import shutil, sys
source, destination = map(Path, sys.argv[1:])
shutil.rmtree(destination)
destination.mkdir()
shutil.copytree(source / 'yara', destination / 'yara')
shutil.copy2(source / 'yara.h', destination / 'yara.h')
PY
cp "$BUILD_ROOT/source/COPYING" "$VENDOR/LICENSE"
LIB_SHA=$(shasum -a 256 "$VENDOR/libyara-universal.a" | awk '{print $1}')
cat > "$VENDOR/YARA_VERSION.txt" <<EOF
v$VERSION, built $(date -u +%Y-%m-%d)
Source: https://github.com/VirusTotal/yara/releases/tag/v$VERSION
Source commit: $COMMIT (upstream verified signature)
Source archive SHA-256: $SOURCE_SHA
Universal library SHA-256: $LIB_SHA
Architectures: arm64, x86_64
Minimum macOS: 14.0
Configuration: static, process scanning disabled, Mach-O enabled, CommonCrypto hashes, no OpenSSL
Rebuild: BUILD_ROOT=<fresh-directory> Scripts/build-vendored-libyara.sh
EOF
echo "Built pinned libyara $VERSION for arm64 and x86_64."
