#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Builds the host-side fuzz targets (tests/fuzz) with libFuzzer, ASan and
# UBSan, and runs each one for a while. The kernel and ntdll sources are
# compiled unchanged for the host; tests/fuzz/host_stubs.c stands in for
# the pool, locks and user-memory copies.
#   tools/fuzz-host.sh [seconds-per-target] [build-dir]   (0 seconds: build only)
#   tools/fuzz-host.sh replay [build-dir]   run every input of the corpus once
#   tools/fuzz-host.sh merge [build-dir]    add the new coverage found by earlier
#                                           runs to the corpus (minimised)
# The corpus kept in the repository (tests/fuzz/corpus/<target>: valid inputs
# and the edge cases the fuzzers found) is replayed before every run, so a
# change to the security structures or Rtl* is checked against all of them
# at once; CI does the same.
# Needs clang and the compiler-rt fuzzer runtime (Ubuntu: libclang-rt-18-dev).
# A crash leaves its input in BUILD/crash-* and the script fails; replay it
# with BUILD/<target> BUILD/crash-<id>.

set -euo pipefail
cd "$(dirname "$0")/.."
SECONDS_PER_TARGET="${1:-60}"
OUT="${2:-build-fuzz}"
ROOT="$(pwd)"   # seed corpora in tests/fuzz/corpus/<target> are read, never written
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

SE_SOURCES="kernel/se/access.c kernel/se/sd.c kernel/se/condexpr.c kernel/se/claims.c dll/ntdll/rtlsec.c"
build fuzz_security tests/fuzz/fuzz_security.c tests/fuzz/host_stubs.c $SE_SOURCES
build fuzz_rtlsec tests/fuzz/fuzz_rtlsec.c tests/fuzz/host_stubs.c $SE_SOURCES
# Conditional expressions, token security attributes, resource attributes.
build fuzz_condexpr tests/fuzz/fuzz_condexpr.c tests/fuzz/host_stubs.c $SE_SOURCES

# Image signature verifier, with the real crypto provider.
"$CC" $COMMON -fsanitize=fuzzer-no-link -Wno-unused-parameter -c tools/common/crenv_host.c -o "$OUT/crenv_host.o"
build_crypto() {   # target sources...
    local target="$1"; shift
    local objs=("$OUT/crenv_host.o")
    for src in "$@"; do
        local obj="$OUT/$(echo "$src" | tr '/' '_').o"
        "$CC" $KFLAGS -DONOOS_CRYPTO_SIGNING -DMLD_CONFIG_FILE='"onoos_mldsa_config.h"' \
            -DMLK_CONFIG_FILE='"onoos_mlkem_config.h"' -Ilib/crypto -Ithird_party/mldsa-native/mldsa \
            -Ithird_party/mlkem-native/mlkem -Ithird_party/monocypher/src -c "$src" -o "$obj"
        objs+=("$obj")
    done
    "$CC" $SAN -fsanitize=fuzzer "${objs[@]}" -o "$OUT/$target"
}
build_crypto fuzz_imgsig tests/fuzz/fuzz_imgsig.c kernel/rtl/imgverify.c lib/crypto/crcore.c \
    lib/crypto/crpk.c lib/crypto/craes.c lib/crypto/crhbs.c lib/crypto/crmeasure.c lib/crypto/crhash.c lib/crypto/craead.c lib/crypto/mldsa.c lib/crypto/mlkem.c \
    lib/crypto/sha2.c lib/crypto/ed25519.c third_party/monocypher/src/monocypher.c
# Encrypted volume header parser and unlock (key file and recovery slots).
build_crypto fuzz_volhdr tests/fuzz/fuzz_volhdr.c kernel/crypto/crvol.c lib/crypto/crcore.c \
    lib/crypto/crpk.c lib/crypto/craes.c lib/crypto/crhbs.c lib/crypto/crmeasure.c lib/crypto/crhash.c lib/crypto/craead.c lib/crypto/mldsa.c lib/crypto/mlkem.c \
    lib/crypto/sha2.c lib/crypto/ed25519.c third_party/monocypher/src/monocypher.c
# Hash-based signature verifiers (HSS/LMS, XMSS).
build_crypto fuzz_hbs tests/fuzz/fuzz_hbs.c lib/crypto/crcore.c lib/crypto/crpk.c lib/crypto/craes.c \
    lib/crypto/crhbs.c lib/crypto/crmeasure.c lib/crypto/crhash.c lib/crypto/craead.c lib/crypto/mldsa.c lib/crypto/mlkem.c lib/crypto/sha2.c lib/crypto/ed25519.c \
    third_party/monocypher/src/monocypher.c
# TLS 1.3 (OnoTLS): ClientHello/ServerHello, record layer, DER parsers.
build_crypto fuzz_tls tests/fuzz/fuzz_tls.c lib/tls/tls13.c lib/tls/tlsder.c lib/crypto/crcore.c lib/crypto/crpk.c \
    lib/crypto/craes.c lib/crypto/crhbs.c lib/crypto/crhash.c lib/crypto/craead.c lib/crypto/mldsa.c lib/crypto/mlkem.c \
    lib/crypto/sha2.c lib/crypto/ed25519.c third_party/monocypher/src/monocypher.c

if [ "$SECONDS_PER_TARGET" = 0 ]; then echo "fuzz-host: built in $OUT"; exit 0; fi

TARGETS="fuzz_security fuzz_rtlsec fuzz_condexpr fuzz_imgsig fuzz_volhdr fuzz_hbs fuzz_tls"
CORPUS="$PWD/tests/fuzz/corpus"
export ASAN_OPTIONS=detect_leaks=1:abort_on_error=0

# Every input of the repository corpus, once (also the first step of a run).
replay() {
    local failed=0
    for target in $TARGETS; do
        mkdir -p "$CORPUS/$target"
        local n; n=$(find "$CORPUS/$target" -type f | wc -l)
        echo "fuzz-host: replaying $n inputs of $target"
        if ! (cd "$OUT" && "./$target" -runs=0 -max_len=4096 -timeout=10 "$CORPUS/$target" > "replay-$target.log" 2>&1); then
            tail -40 "$OUT/replay-$target.log"
            failed=1
        fi
    done
    return "$failed"
}

if [ "$SECONDS_PER_TARGET" = replay ]; then
    replay && echo "fuzz-host: replay PASS" && exit 0
    echo "fuzz-host: replay FAIL" >&2; exit 1
fi
if [ "$SECONDS_PER_TARGET" = merge ]; then
    for target in $TARGETS; do
        mkdir -p "$CORPUS/$target" "$OUT/corpus-$target"
        (cd "$OUT" && "./$target" -merge=1 -max_len=4096 -timeout=10 "$CORPUS/$target" "corpus-$target" 2>&1 | tail -3)
    done
    echo "fuzz-host: corpus now $(find "$CORPUS" -type f | wc -l) files, $(du -sh "$CORPUS" | cut -f1)"
    exit 0
fi

status=0
replay || status=1
for target in $TARGETS; do
    mkdir -p "$OUT/corpus-$target"
    echo "fuzz-host: running $target for ${SECONDS_PER_TARGET}s"
    if ! (cd "$OUT" && ASAN_OPTIONS=detect_leaks=1:abort_on_error=0 \
          "./$target" -max_total_time="$SECONDS_PER_TARGET" -max_len=4096 -timeout=10 \
          -print_final_stats=1 "corpus-$target" "$CORPUS/$target" 2>&1 | tail -25); then
        status=1
    fi
    if ls "$OUT"/crash-* "$OUT"/leak-* "$OUT"/timeout-* >/dev/null 2>&1; then status=1; fi
done
[ "$status" -eq 0 ] && echo "fuzz-host: PASS (no crash, leak or failed check)" || echo "fuzz-host: FAIL" >&2
exit "$status"
