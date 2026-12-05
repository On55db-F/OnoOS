#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Builds the host-side fuzz targets (tests/fuzz) with libFuzzer, ASan and
# UBSan, and runs each one for a while. The kernel and ntdll sources are
# compiled unchanged for the host; tests/fuzz/host_stubs.c stands in for
# the pool, locks and user-memory copies.
#   tools/fuzz-host.sh [seconds-per-target] [build-dir]   (0 seconds: build only)
# Needs clang and the compiler-rt fuzzer runtime (Ubuntu: libclang-rt-18-dev).
# A crash leaves its input in BUILD/crash-* and the script fails; replay it
# with BUILD/<target> BUILD/crash-<id>.

set -euo pipefail
cd "$(dirname "$0")/.."
SECONDS_PER_TARGET="${1:-60}"
OUT="${2:-build-fuzz}"
CC="${CC:-clang-18}"
command -v "$CC" >/dev/null || CC=clang
mkdir -p "$OUT"

# x86-64 only: unaligned SIDs and ACLs inside descriptors are accepted on
# purpose (as Windows does) and are harmless on this CPU, so the alignment
# check of UBSan is off.
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-sanitize=function,alignment"
COMMON="-g -O1 -fno-omit-frame-pointer $SAN -Iinclude -Ikernel/include -I$OUT/include"
# The OnoOS sources: freestanding, kernel headers, no host libc headers.
KFLAGS="$COMMON -ffreestanding -nostdlibinc -fno-builtin -fsanitize=fuzzer-no-link -Wno-unused-parameter"

mkdir -p "$OUT/include/onoos"
[ -f "$OUT/include/onoos/version.h" ] || sed -e 's/@PROJECT_VERSION@/0.0.0/g' \
    -e 's/@PROJECT_VERSION_[A-Z]*@/0/g' include/onoos/version.h.in > "$OUT/include/onoos/version.h"

build() {   # target sources...
    local target="$1"; shift
    local objs=()
    for src in "$@"; do
        local obj="$OUT/$(echo "$src" | tr '/' '_').o"
        "$CC" $KFLAGS -c "$src" -o "$obj"
        objs+=("$obj")
    done
    "$CC" $SAN -fsanitize=fuzzer "${objs[@]}" -o "$OUT/$target"
}

build fuzz_security tests/fuzz/fuzz_security.c tests/fuzz/host_stubs.c \
    kernel/se/access.c kernel/se/sd.c dll/ntdll/rtlsec.c
build fuzz_rtlsec tests/fuzz/fuzz_rtlsec.c tests/fuzz/host_stubs.c \
    kernel/se/access.c kernel/se/sd.c dll/ntdll/rtlsec.c

if [ "$SECONDS_PER_TARGET" = 0 ]; then echo "fuzz-host: built in $OUT"; exit 0; fi

status=0
for target in fuzz_security fuzz_rtlsec; do
    mkdir -p "$OUT/corpus-$target"
    echo "fuzz-host: running $target for ${SECONDS_PER_TARGET}s"
    if ! (cd "$OUT" && ASAN_OPTIONS=detect_leaks=1:abort_on_error=0 \
          "./$target" -max_total_time="$SECONDS_PER_TARGET" -max_len=4096 -timeout=10 \
          -print_final_stats=1 "corpus-$target" 2>&1 | tail -25); then
        status=1
    fi
    if ls "$OUT"/crash-* "$OUT"/leak-* "$OUT"/timeout-* >/dev/null 2>&1; then status=1; fi
done
[ "$status" -eq 0 ] && echo "fuzz-host: PASS (no crash, leak or failed check)" || echo "fuzz-host: FAIL" >&2
exit "$status"
