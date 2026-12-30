#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")" && pwd)
NDK=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}
if [ -z "$NDK" ]; then
    echo "set ANDROID_NDK_HOME or ANDROID_NDK_ROOT" >&2
    exit 1
fi
BIN=$(echo "$NDK"/toolchains/llvm/prebuilt/*/bin)
CLANG=$BIN/aarch64-linux-android31-clang
OUT=${1:-$ROOT/../../../../build/cve_2026_99235/W61821T}
mkdir -p "$(dirname "$OUT")"
"$CLANG" --target=aarch64-linux-android31 -O2 -fPIE -pie \
    -Wl,-z,max-page-size=16384 \
    -o "$OUT" "$ROOT/W61821T_plant.c"
chmod 755 "$OUT"
