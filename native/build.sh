#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ZPanxcz build script. Requires Android NDK r26+ (clang, musttail support).
#
#   NDK=/path/to/android-ndk ./build.sh          # build all ABIs + package module
#   NDK=/path/to/android-ndk ./build.sh arm64    # single ABI
#   HOST_ONLY=1 ./build.sh test                  # run the policy test with host g++
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NATIVE="$ROOT/native"
MODULE="$ROOT/module"
OUT="$ROOT/out"

run_host_test() {
    local cxx="${CXX:-g++}"
    mkdir -p "$OUT/host"
    "$cxx" -std=c++20 -O2 -Wall -Wextra -Werror=return-type \
        -I"$NATIVE/include" \
        "$NATIVE/tests/policy_test.cpp" "$NATIVE/src/common/policy.cpp" \
        -o "$OUT/host/policy_test"
    "$OUT/host/policy_test"
}

MODE="${1:-all}"
if [[ "$MODE" == "test" ]]; then
    run_host_test
    exit 0
fi

: "${NDK:?Set NDK to the Android NDK root (r26+)}"
TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"
[[ -f "$TOOLCHAIN" ]] || { echo "NDK toolchain not found: $TOOLCHAIN" >&2; exit 1; }

# ABI dir name -> android abi + payload subdir.
# Only 64-bit ABIs are supported by the current payload/injector.
declare -A ABIS=(
    [arm64]="arm64-v8a"
    [x86_64]="x86_64"
)

build_one() {
    local name="$1" abi="${ABIS[$1]}"
    local bdir="$OUT/build-$name"
    cmake -S "$NATIVE" -B "$bdir" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
        -DANDROID_ABI="$abi" \
        -DANDROID_PLATFORM=android-29 \
        -DANDROID_STL=c++_static \
        -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build "$bdir" --target zpanxczd zpanxcz_payload

    install -D -m 0755 "$bdir/zpanxczd" "$MODULE/bin/$name/zpanxczd"
    install -D -m 0644 "$bdir/libzpanxcz_payload.so" "$MODULE/payload/$name/libzpanxcz.so"

    # Sanity: the payload must have no DT_NEEDED and only relative relocs.
    local so="$MODULE/payload/$name/libzpanxcz.so"
    local readelf_bin=""
    if command -v readelf >/dev/null 2>&1; then
        readelf_bin=readelf
    elif [[ -n "${NDK:-}" ]]; then
        readelf_bin="$(ls "$NDK"/toolchains/llvm/prebuilt/*/bin/llvm-readelf 2>/dev/null | head -1)"
    fi
    if [[ -n "$readelf_bin" ]]; then
        if "$readelf_bin" -d "$so" | grep -q '(NEEDED)'; then
            echo "ERROR: payload for $name has DT_NEEDED imports" >&2
            "$readelf_bin" -d "$so" | grep NEEDED >&2 || true
            exit 1
        fi
        if "$readelf_bin" -r "$so" | grep -qE 'JUMP_SLOT|GLOB_DAT'; then
            echo "ERROR: payload for $name has dynamic symbol relocations" >&2
            exit 1
        fi
    fi
}

if [[ "$MODE" == "all" ]]; then
    for a in arm64 x86_64; do build_one "$a"; done
elif [[ -n "${ABIS[$MODE]:-}" ]]; then
    build_one "$MODE"
else
    echo "usage: $0 [all|arm64|x86_64|test]  (32-bit ABIs are not supported yet)" >&2
    exit 2
fi

if command -v zip >/dev/null 2>&1 && [[ "$MODE" == "all" ]]; then
    (cd "$MODULE" && zip -qr -9 "$OUT/zpanxcz.zip" . -x '*.placeholder')
    echo "packaged $OUT/zpanxcz.zip"
fi
