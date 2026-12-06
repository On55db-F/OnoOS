#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# UEFI Secure Boot test (CI). Enrolls a throw-away platform key, KEK and db
# certificate into a copy of the OVMF variable store, Authenticode-signs the
# OnoOS boot shim with the db key, and boots OVMF with Secure Boot enforced:
#   1. signed shim + signed loader      -> shim reports "Secure Boot: on",
#                                          the system boots
#   2. unsigned shim                    -> the firmware refuses to start it
#   3. signed shim + tampered loader    -> the shim refuses the loader
# The shim itself carries the ONOSIGv2 (Ed25519 + ML-DSA-65) check of the
# loader, so the firmware only needs to know a classical db certificate.
#   tools/secureboot-test.sh BUILD_DIR [timeout-seconds]
# Needs: sbsign (sbsigntool), virt-fw-vars (pip virt-firmware), openssl and
# an OVMF build with Secure Boot + SMM (OVMF_CODE_4M.secboot.fd).

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

BUILD="$(cd "${1:?usage: $0 BUILD_DIR [timeout-seconds]}" && pwd)"
TIMEOUT="${2:-240}"
QEMU="${QEMU:-qemu-system-x86_64}"

for tool in sbsign virt-fw-vars openssl "$QEMU"; do
    command -v "$tool" >/dev/null || { echo "secureboot-test: missing tool: $tool" >&2; exit 1; }
done

SB_CODE="${OVMF_SECBOOT_CODE:-}"
SB_VARS="${OVMF_SECBOOT_VARS:-}"
for d in /usr/share/OVMF /usr/share/ovmf /usr/share/edk2/ovmf /usr/share/edk2/x64; do
    [ -z "$SB_CODE" ] && [ -f "$d/OVMF_CODE_4M.secboot.fd" ] && SB_CODE="$d/OVMF_CODE_4M.secboot.fd"
    [ -z "$SB_CODE" ] && [ -f "$d/OVMF_CODE.secboot.fd" ] && SB_CODE="$d/OVMF_CODE.secboot.fd"
    [ -z "$SB_VARS" ] && [ -f "$d/OVMF_VARS_4M.fd" ] && SB_VARS="$d/OVMF_VARS_4M.fd"
    [ -z "$SB_VARS" ] && [ -f "$d/OVMF_VARS.fd" ] && SB_VARS="$d/OVMF_VARS.fd"
done
if [ -z "$SB_CODE" ] || [ -z "$SB_VARS" ]; then
    echo "secureboot-test: no Secure Boot OVMF build found (set OVMF_SECBOOT_CODE/OVMF_SECBOOT_VARS)" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Throw-away key hierarchy. Never used outside this test.
owner="4f4e4f4f-0000-4000-8000-5345435552ee"
for k in pk kek db; do
    openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 30 \
        -subj "/CN=OnoOS secure boot test ${k}/" \
        -keyout "$work/$k.key" -out "$work/$k.crt" >/dev/null 2>&1
done
virt-fw-vars --input "$SB_VARS" --output "$work/vars-enrolled.fd" \
    --set-pk "$owner" "$work/pk.crt" --add-kek "$owner" "$work/kek.crt" \
    --add-db "$owner" "$work/db.crt" --no-microsoft --sb >/dev/null 2>&1

shim="$BUILD/boot/BOOTX64.EFI"
loader="$BUILD/boot/ONOLDR.EFI"
sbsign --key "$work/db.key" --cert "$work/db.crt" --output "$work/shim-signed.efi" "$shim" >/dev/null 2>&1

python3 - "$loader" "$work/loader-tampered.efi" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
pe = struct.unpack_from('<I', d, 0x3C)[0]
opt = struct.unpack_from('<H', d, pe + 20)[0]
raw = struct.unpack_from('<I', d, pe + 24 + opt + 20)[0]
d[raw + 0x40] ^= 0x01
open(sys.argv[2], 'wb').write(d)
PY

# name | shim | loader | text that must appear | text that must not appear
cases=(
    "signed|$work/shim-signed.efi|$loader|boot complete|refusing"
    "unsigned-shim|$shim|$loader|Access Denied|OnoOS boot shim"
    "tampered-loader|$work/shim-signed.efi|$work/loader-tampered.efi|refusing to start it|OnoOS loader"
)

status=0
for entry in "${cases[@]}"; do
    IFS='|' read -r name s l want never <<< "$entry"
    iso="$work/$name.iso"
    "$here/mkiso.sh" --shim "$s" --loader "$l" --kernel "$BUILD/kernel/ONOKRNL.EXE" \
        --system-file "$BUILD/dll/ntdll/NTDLL.DLL" --system-file "$BUILD/programs/onoinit/ONOINIT.EXE" \
        --system-file "$BUILD/programs/onolsa/ONOLSA.EXE" \
        --warning "$here/iso/WARNING.txt" --version test --work "$work/iso-$name" --output "$iso" >/dev/null 2>&1
    cp "$work/vars-enrolled.fd" "$work/vars-$name.fd"
    log="$work/$name.log"
    : > "$log"
    "$QEMU" -machine q35,smm=on,accel=tcg -cpu max -m 512M -smp 1 \
        -global driver=cfi.pflash01,property=secure,value=on \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$SB_CODE" \
        -drive "if=pflash,format=raw,unit=1,file=$work/vars-$name.fd" \
        -drive "file=$iso,media=cdrom,if=none,id=cd0,readonly=on" \
        -device ide-cd,drive=cd0,bootindex=0 \
        -no-reboot -net none -display none -serial "file:$log" 2>/dev/null &
    pid=$!
    seen=0
    for _ in $(seq 1 "$TIMEOUT"); do
        if grep -aq "$want" "$log"; then seen=1; break; fi
        if grep -aq "STOP" "$log"; then break; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    sleep 1
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    clean="$(tr -d '\r' < "$log" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g')"
    if [ "$seen" -eq 1 ] && ! grep -aq "$never" <<< "$clean"; then
        if [ "$name" = signed ] && ! grep -aq "Secure Boot: on" <<< "$clean"; then
            echo "secureboot-test: FAIL: $name: the shim did not see Secure Boot enforced" >&2
            status=1; continue
        fi
        echo "secureboot-test: ok   $name ($want)"
    else
        echo "secureboot-test: FAIL: $name: expected '$want' without '$never'" >&2
        tail -20 <<< "$clean" >&2
        status=1
    fi
done
[ "$status" -eq 0 ] && echo "secureboot-test: PASS"
exit "$status"
