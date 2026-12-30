#!/bin/sh
set -eu
cd "$(dirname "$0")"
NDK=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}
if [ -z "$NDK" ]; then
    echo "set ANDROID_NDK_HOME or ANDROID_NDK_ROOT" >&2
    exit 1
fi
BIN=$(echo "$NDK"/toolchains/llvm/prebuilt/*/bin)
RELEASE=${1:-6.18.21-android17-5-g805aa6adea19-abogki576585092-4k}
OUT_DIR=${2:-.}
mkdir -p "$OUT_DIR"
CFLAGS="--target=aarch64-linux-android31 -ffreestanding -fno-pic -fno-pie -fno-common -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -O2 -mcmodel=large -mstrict-align -mno-outline-atomics -mbranch-protection=standard -fsanitize=kcfi -fsanitize-cfi-icall-experimental-normalize-integers -DVERMAGIC_RELEASE=\"$RELEASE\""
$BIN/clang $CFLAGS -c guard_cleanup.c -o "$OUT_DIR/guard_cleanup.o"
$BIN/clang $CFLAGS -c guard_cleanup.S -o "$OUT_DIR/guard_cleanup_asm.o"
$BIN/ld.lld -r --build-id=none -o "$OUT_DIR/guard_cleanup.ko" \
    "$OUT_DIR/guard_cleanup.o" "$OUT_DIR/guard_cleanup_asm.o"
