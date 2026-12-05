#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Host test of the crypto provider (lib/crypto + third_party): the same
# known-answer tests the kernel runs at boot, plus sign/verify and KEM round
# trips with fresh keys, built with ASan and UBSan.
#   tools/crypto-test.sh [build-dir]

set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-build-crypto-test}"
CC="${CC:-clang-18}"
command -v "$CC" >/dev/null || CC=clang
mkdir -p "$OUT"

"$CC" -g -O1 -std=c11 -Wall -Wextra -Wno-unused-parameter \
    -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
    -DONOOS_CRYPTO_SIGNING \
    -DMLD_CONFIG_FILE='"onoos_mldsa_config.h"' -DMLK_CONFIG_FILE='"onoos_mlkem_config.h"' \
    -Iinclude -Ikernel/include -Ilib/crypto \
    -Ithird_party/mldsa-native/mldsa -Ithird_party/mlkem-native/mlkem -Ithird_party/monocypher/src \
    -o "$OUT/crypto_test" \
    tests/crypto/crypto_test.c lib/crypto/crcore.c lib/crypto/crpk.c lib/crypto/craes.c lib/crypto/crhbs.c lib/crypto/crmeasure.c lib/crypto/crhash.c lib/crypto/craead.c kernel/crypto/crvol.c \
    lib/crypto/crtest.c lib/crypto/mldsa.c lib/crypto/mlkem.c lib/crypto/sha2.c lib/crypto/ed25519.c \
    third_party/monocypher/src/monocypher.c tools/common/crenv_host.c
"$OUT/crypto_test"
