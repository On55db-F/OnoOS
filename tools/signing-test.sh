#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Code integrity boot test (CI): the loader must refuse a kernel whose
# signature is missing, forged, or from another key. For each case, builds
# an ISO from the build tree with that kernel and checks that the loader
# stops with its refusal message instead of starting it.
#   tools/signing-test.sh BUILD_DIR [timeout-seconds]

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

BUILD="$(cd "${1:?usage: $0 BUILD_DIR [timeout-seconds]}" && pwd)"
TIMEOUT="${2:-90}"
QEMU="${QEMU:-qemu-system-x86_64}"
ONOSIGN="$BUILD/host/onosign"
REFUSED="refusing to start it"
find_ovmf

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

kernel="$BUILD/kernel/ONOKRNL.EXE"
"$ONOSIGN" verify --pub "$BUILD"/signing/*.pub --usage kernel "$kernel" >/dev/null

# 1. Unsigned: certificate table removed (the image as linked).
python3 - "$kernel" "$work/unsigned.exe" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
pe = struct.unpack_from('<I', d, 0x3C)[0]
sec = pe + 24 + 112 + 4 * 8
off, size = struct.unpack_from('<II', d, sec)
struct.pack_into('<II', d, sec, 0, 0)
open(sys.argv[2], 'wb').write(d[:off])
PY
# 2. Tampered: one byte of code changed after signing.
python3 - "$kernel" "$work/tampered.exe" <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read())
d[0x1000 + 0x40] ^= 0x01
open(sys.argv[2], 'wb').write(d)
PY
# 3. Signed with a key the loader does not trust.
"$ONOSIGN" keygen "$work/other.key" "$work/other.pub"
"$ONOSIGN" sign --key "$work/other.key" --usage kernel "$work/unsigned.exe" "$work/foreign.exe"
cases="unsigned tampered foreign"
# Classical-only signature by the trusted signer (the post-quantum half is
# missing): must be refused too. Needs the build's own secret key, so only in
# test-signing builds.
if [ -f "$BUILD/signing/test-signing.key" ]; then
    "$ONOSIGN" sign --key "$BUILD/signing/test-signing.key" --usage kernel --only ed25519 \
        "$work/unsigned.exe" "$work/classical.exe"
    "$ONOSIGN" sign --key "$BUILD/signing/test-signing.key" --usage kernel --only ml-dsa-65 \
        "$work/unsigned.exe" "$work/pqonly.exe"
    cases="$cases classical pqonly"
fi

status=0
for case in $cases; do
    iso="$work/$case.iso"
    "$here/mkiso.sh" --loader "$BUILD/boot/BOOTX64.EFI" --kernel "$work/$case.exe" \
        --warning "$here/iso/WARNING.txt" --version test --work "$work/iso-$case" --output "$iso" >/dev/null 2>&1
    log="$work/$case.log"
    : > "$log"
    cp "$OVMF_VARS" "$work/vars.fd"
    mapfile -t args < <(qemu_base_args "$iso" "$work/vars.fd")
    "$QEMU" "${args[@]}" -display none -serial "file:$log" 2>/dev/null &
    pid=$!
    seen=0
    for _ in $(seq 1 "$TIMEOUT"); do
        if grep -aq "$REFUSED" "$log"; then seen=1; break; fi
        if grep -aq "OnoOS kernel\|ke: \|STOP" "$log"; then break; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    reason="$(tr -d '\r' < "$log" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' | grep -a -m1 'signature:' | sed 's/^ *signature: //' || true)"
    if [ "$seen" -eq 1 ]; then
        echo "signing-test: $case kernel refused by the loader (${reason})"
    else
        echo "signing-test: FAIL: the loader did not refuse the $case kernel" >&2
        tr -d '\r' < "$log" | tail -20 >&2
        status=1
    fi
done
[ "$status" -eq 0 ] && echo "signing-test: PASS"
exit "$status"
