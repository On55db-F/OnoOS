#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Host test of OnoTLS (lib/tls, docs/TLS.md), built with ASan and UBSan:
#   1. loopback: OnoTLS client against OnoTLS server, every policy and
#      failure case (tests/tls/tls_test.c);
#   2. interop with independent TLS 1.3 implementations, in both directions
#      where possible:
#        - OpenSSL (openssl s_server / s_client): X25519, Ed25519 certificate,
#          AES-256-GCM and ChaCha20-Poly1305;
#        - Go crypto/tls (Go 1.24+): X25519MLKEM768 only, Ed25519 certificate;
#        - Node.js with OpenSSL 3.5+: X25519MLKEM768 only, ML-DSA-65 certificate.
#      A peer that is not installed is skipped with a note (set
#      TLS_TEST_REQUIRE_ALL=1 to make that a failure).
#   tools/tls-test.sh [build-dir]

set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$(mkdir -p "${1:-build-tls-test}" && cd "${1:-build-tls-test}" && pwd)"
CC="${CC:-clang-18}"
command -v "$CC" >/dev/null || CC=clang
SRC="$(pwd)"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}"

"$CC" -g -O1 -std=c11 -Wall -Wextra -Wno-unused-parameter \
    -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
    -DONOOS_CRYPTO_SIGNING \
    -DMLD_CONFIG_FILE='"onoos_mldsa_config.h"' -DMLK_CONFIG_FILE='"onoos_mlkem_config.h"' \
    -Iinclude -Ikernel/include -Ilib/crypto \
    -Ithird_party/mldsa-native/mldsa -Ithird_party/mlkem-native/mlkem -Ithird_party/monocypher/src \
    -o "$OUT/tls_test" \
    tests/tls/tls_test.c lib/tls/tls13.c lib/tls/tlsder.c \
    lib/crypto/crcore.c lib/crypto/crpk.c lib/crypto/craes.c lib/crypto/crhbs.c lib/crypto/crhash.c \
    lib/crypto/craead.c lib/crypto/mldsa.c lib/crypto/mlkem.c lib/crypto/sha2.c lib/crypto/ed25519.c \
    third_party/monocypher/src/monocypher.c tools/common/crenv_host.c

T="$OUT/tls_test"
W="$(mktemp -d)"
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    rm -rf "$W"
}
trap cleanup EXIT
cd "$W"
failures=0
ok()   { echo "tls-test: ok      $*"; }
bad()  { echo "tls-test: FAIL    $*" >&2; failures=$((failures + 1)); }
skip() {
    echo "tls-test: skipped $*"
    if [ -n "${TLS_TEST_REQUIRE_ALL:-}" ]; then failures=$((failures + 1)); fi
}
port=$((20000 + RANDOM % 20000))
next_port() { port=$((port + 1)); }

ED_SEED=$(printf '%064x' 7)
DSA_SEED=$(printf '%064x' 9)
"$T" keygen ed25519 "$ED_SEED" ed
"$T" keygen mldsa65 "$DSA_SEED" dsa
"$T" mkcert mldsa65 "$DSA_SEED" dsa

# Ed25519 certificate made by OpenSSL (not by us) from the same key.
have_openssl=
if command -v openssl >/dev/null; then
    openssl pkey -inform DER -in ed.pk8 -out ed.pem 2>/dev/null &&
        openssl req -x509 -new -key ed.pem -subj /CN=onoos.test -days 2 -out ed-cert.pem 2>/dev/null &&
        openssl x509 -in ed-cert.pem -outform DER -out ed-cert.der && have_openssl=1
fi

# --- 1. loopback ------------------------------------------------------------
if [ -n "$have_openssl" ]; then
    "$T" loopback ed-cert.der "$ED_SEED" || failures=$((failures + 1))
else
    "$T" loopback || failures=$((failures + 1))
fi

# --- 2. interop -------------------------------------------------------------
# expect_out FILE TEXT DESCRIPTION
expect_out() {
    if grep -aqF -- "$2" "$1"; then ok "$3"; else bad "$3"; sed 's/^/    | /' "$1" | head -20 >&2; fi
}

if [ -n "$have_openssl" ]; then
    for suite in TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
        next_port
        openssl s_server -accept "$port" -cert ed-cert.pem -key ed.pem -tls1_3 -ciphersuites "$suite" \
            -www -naccept 1 > srv.log 2>&1 &
        pids+=($!)
        timeout 60 "$T" client 127.0.0.1 "$port" ed-cert.der --classical --sni onoos.test > cli.log 2>&1 || true
        wait "${pids[-1]}" 2>/dev/null || true
        expect_out cli.log "New, TLSv1.3, Cipher is $suite" "OnoTLS client -> openssl s_server ($suite, X25519, Ed25519 certificate)"
    done
    # The default policy (hybrid only) must not fall back to X25519.
    next_port
    openssl s_server -accept "$port" -cert ed-cert.pem -key ed.pem -tls1_3 -www -naccept 1 > srv.log 2>&1 &
    pids+=($!)
    timeout 60 "$T" client 127.0.0.1 "$port" ed-cert.der > cli.log 2>&1 || true
    wait "${pids[-1]}" 2>/dev/null || true
    expect_out cli.log "handshake failed" "OnoTLS client refuses a server without ML-KEM unless X25519 is allowed"
    next_port
    "$T" server "$port" ed25519 "$ED_SEED" --cert ed-cert.der --classical > srv.log 2>&1 &
    pids+=($!)
    echo "hello from openssl" | timeout 60 openssl s_client -connect "127.0.0.1:$port" -tls1_3 \
        -CAfile ed-cert.pem -servername onoos.test -ign_eof > cli.log 2>&1 || true
    wait "${pids[-1]}" 2>/dev/null || true
    if grep -aq "Verification: OK" cli.log && grep -aq "echo 19: hello from openssl" cli.log; then
        ok "openssl s_client -> OnoTLS server (X25519, Ed25519 certificate verified by OpenSSL)"
    else
        bad "openssl s_client -> OnoTLS server"; sed 's/^/    | /' cli.log srv.log | head -30 >&2
    fi
else
    skip "OpenSSL interop (no openssl command)"
fi

if command -v go >/dev/null && [ -n "$have_openssl" ] &&
    (cd "$SRC/tests/tls/interop" && GOFLAGS= go build -o "$W/gotls" gotls.go) 2>gobuild.log; then
    next_port
    ./gotls server "127.0.0.1:$port" ed-cert.pem ed.pem > srv.log 2>&1 &
    pids+=($!)
    timeout 60 "$T" client 127.0.0.1 "$port" ed-cert.der --send $'hello from OnoTLS\n' > cli.log 2>&1 || true
    wait "${pids[-1]}" 2>/dev/null || true
    if grep -aq "group 0x11EC" cli.log && grep -aq 'got "hello from OnoTLS' srv.log; then
        ok "OnoTLS client -> Go server (X25519MLKEM768 only)"
    else
        bad "OnoTLS client -> Go server"; sed 's/^/    | /' cli.log srv.log | head -30 >&2
    fi
    next_port
    "$T" server "$port" ed25519 "$ED_SEED" --cert ed-cert.der > srv.log 2>&1 &
    pids+=($!)
    timeout 60 ./gotls client "127.0.0.1:$port" ed.spki > cli.log 2>&1 || true
    wait "${pids[-1]}" 2>/dev/null || true
    expect_out cli.log 'got "echo 14: hello from Go' "Go client -> OnoTLS server (X25519MLKEM768 only)"
else
    skip "Go interop (needs Go 1.24+ and openssl)"
fi

if command -v node >/dev/null &&
    node -e 'const [a,b]=process.versions.openssl.split(".").map(Number); process.exit(a>3||(a==3&&b>=5)?0:1)'; then
    next_port
    node "$SRC/tests/tls/interop/nodetls.js" server "$port" dsa.der dsa.pk8 > srv.log 2>&1 &
    pids+=($!)
    timeout 60 "$T" client 127.0.0.1 "$port" dsa.der --send $'hello from OnoTLS\n' > cli.log 2>&1 || true
    wait "${pids[-1]}" 2>/dev/null || true
    if grep -aq "group 0x11EC, signature 0x0905" cli.log && grep -aq 'got "hello from OnoTLS' srv.log; then
        ok "OnoTLS client -> OpenSSL $(node -p process.versions.openssl) server (X25519MLKEM768, ML-DSA-65 certificate)"
    else
        bad "OnoTLS client -> Node/OpenSSL 3.5 server"; sed 's/^/    | /' cli.log srv.log | head -30 >&2
    fi
    next_port
    "$T" server "$port" mldsa65 "$DSA_SEED" --cert dsa.der > srv.log 2>&1 &
    pids+=($!)
    timeout 60 node "$SRC/tests/tls/interop/nodetls.js" client "$port" dsa.spki > cli.log 2>&1 || true
    wait "${pids[-1]}" 2>/dev/null || true
    expect_out cli.log 'got "echo 23: hello from OpenSSL 3.5' \
        "OpenSSL 3.5 client -> OnoTLS server (X25519MLKEM768, ML-DSA-65 CertificateVerify)"
else
    skip "ML-DSA-65 interop (needs Node.js built with OpenSSL 3.5+)"
fi

if [ "$failures" -eq 0 ]; then
    echo "tls-test: PASS"
else
    echo "tls-test: FAIL ($failures)" >&2
    exit 1
fi
