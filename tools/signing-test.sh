#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Code integrity boot test (CI): the boot shim must refuse a boot loader,
# and the loader a kernel, whose signature is missing, forged, from another
# key, for another usage, or missing its classical or post-quantum half. For
# each case, builds an ISO from the build tree with that image and checks
# that the boot stops with the refusal message instead of starting it.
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
loader="$BUILD/boot/ONOLDR.EFI"
shim="$BUILD/boot/BOOTX64.EFI"
"$ONOSIGN" verify --pub "$BUILD"/signing/*.pub --usage kernel "$kernel" >/dev/null
"$ONOSIGN" verify --pub "$BUILD"/signing/*.pub --usage bootloader "$loader" >/dev/null

# Certificate table removed (the image as linked).
strip_sig() {
    python3 - "$1" "$2" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
pe = struct.unpack_from('<I', d, 0x3C)[0]
sec = pe + 24 + 112 + 4 * 8
off, size = struct.unpack_from('<II', d, sec)
struct.pack_into('<II', d, sec, 0, 0)
open(sys.argv[2], 'wb').write(d[:off])
PY
}
# One byte of the first section changed after signing.
tamper() {
    python3 - "$1" "$2" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
pe = struct.unpack_from('<I', d, 0x3C)[0]
opt = struct.unpack_from('<H', d, pe + 20)[0]
raw = struct.unpack_from('<I', d, pe + 24 + opt + 20)[0]  # PointerToRawData
d[raw + 0x40] ^= 0x01
open(sys.argv[2], 'wb').write(d)
PY
}

"$ONOSIGN" keygen "$work/other.key" "$work/other.pub"
own_key=""
[ -f "$BUILD/signing/test-signing.key" ] && own_key="$BUILD/signing/test-signing.key"

# Each case: name, kernel image, loader image. Exactly one of them is bad.
cases=()
add_case() { cases+=("$1|$2|$3"); }

# Kernel cases (checked by the loader).
strip_sig "$kernel" "$work/k-unsigned.exe";  add_case kernel-unsigned "$work/k-unsigned.exe" "$loader"
tamper "$kernel" "$work/k-tampered.exe";     add_case kernel-tampered "$work/k-tampered.exe" "$loader"
"$ONOSIGN" sign --key "$work/other.key" --usage kernel "$work/k-unsigned.exe" "$work/k-foreign.exe"
add_case kernel-foreign "$work/k-foreign.exe" "$loader"
# Loader cases (checked by the shim).
strip_sig "$loader" "$work/l-unsigned.efi";  add_case loader-unsigned "$kernel" "$work/l-unsigned.efi"
tamper "$loader" "$work/l-tampered.efi";     add_case loader-tampered "$kernel" "$work/l-tampered.efi"
"$ONOSIGN" sign --key "$work/other.key" --usage bootloader "$work/l-unsigned.efi" "$work/l-foreign.efi"
add_case loader-foreign "$kernel" "$work/l-foreign.efi"
# Cases that need the build's own secret key (test-signing builds only):
# a signature by the trusted signer with the classical or post-quantum half
# missing, and a loader signed for the wrong usage (kernel).
if [ -n "$own_key" ]; then
    "$ONOSIGN" sign --key "$own_key" --usage kernel --only ed25519 "$work/k-unsigned.exe" "$work/k-classical.exe"
    "$ONOSIGN" sign --key "$own_key" --usage kernel --only ml-dsa-65 "$work/k-unsigned.exe" "$work/k-pqonly.exe"
    "$ONOSIGN" sign --key "$own_key" --usage bootloader --only ed25519 "$work/l-unsigned.efi" "$work/l-classical.efi"
    "$ONOSIGN" sign --key "$own_key" --usage kernel "$work/l-unsigned.efi" "$work/l-wrongusage.efi"
    add_case kernel-classical "$work/k-classical.exe" "$loader"
    add_case kernel-pqonly "$work/k-pqonly.exe" "$loader"
    add_case loader-classical "$kernel" "$work/l-classical.efi"
    add_case loader-wrongusage "$kernel" "$work/l-wrongusage.efi"
fi

status=0
for entry in "${cases[@]}"; do
    IFS='|' read -r case k l <<< "$entry"
    iso="$work/$case.iso"
    "$here/mkiso.sh" --shim "$shim" --loader "$l" --kernel "$k" \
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
        echo "signing-test: $case refused (${reason})"
    else
        echo "signing-test: FAIL: $case was not refused" >&2
        tr -d '\r' < "$log" | tail -20 >&2
        status=1
    fi
done
[ "$status" -eq 0 ] && echo "signing-test: PASS (${#cases[@]} cases)"
exit "$status"
