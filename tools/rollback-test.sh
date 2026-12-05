#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Measured boot and anti-rollback test (CI), docs/MEASURED-BOOT.md. Takes the
# EFI system partition of the ISO, makes a "newer release" copy whose loader,
# kernel and driver are re-signed with security version 5, and boots raw
# copies of it with ONE persistent UEFI variable store:
#   new       SVN 5 boots, the minimums go up to 5 (UEFI variable)
#   old       the original SVN 1 release is refused by the shim (loader)
#   oldkernel SVN 5 loader with an SVN 1 kernel: the loader refuses the kernel
#   fresh     the SVN 1 release on a machine that never saw SVN 5 still boots
# It also checks that the kernel prints the measurement log and that the boot
# fingerprint changes when the kernel changes.
#   tools/rollback-test.sh BUILD_DIR [timeout-seconds]

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

BUILD="$(cd "${1:?usage: $0 BUILD_DIR [timeout-seconds]}" && pwd)"
TIMEOUT="${2:-180}"
QEMU="${QEMU:-qemu-system-x86_64}"
ISO="$(ls "$BUILD"/onoos-*-x86_64-vm-test-only.iso | head -1)"
ONOSIGN="$BUILD/host/onosign"
KEY="$BUILD/signing/test-signing.key"
[ -f "$KEY" ] || { echo "rollback-test: needs a test-signing build ($KEY)" >&2; exit 1; }
find_ovmf
export MTOOLS_SKIP_CHECK=1

work="$(mktemp -d)"
qemu_pid=
cleanup() {
    [ -n "$qemu_pid" ] && { kill "$qemu_pid" 2>/dev/null || true; wait "$qemu_pid" 2>/dev/null || true; }
    rm -rf "$work"
}
trap cleanup EXIT

xorriso -osirrox on -indev "$ISO" -extract /efiboot.img "$work/old.img" >/dev/null 2>&1
chmod u+w "$work/old.img"

# resign IMAGE PATH-IN-ESP USAGE SVN
resign() {
    mcopy -o -i "$1" "::$2" "$work/file"
    "$ONOSIGN" sign --key "$KEY" --usage "$3" --svn "$4" "$work/file" "$work/file.signed" >/dev/null
    mcopy -o -i "$1" "$work/file.signed" "::$2"
}
cp "$work/old.img" "$work/new.img"
resign "$work/new.img" /EFI/ONOOS/ONOLDR.EFI bootloader 5
resign "$work/new.img" /ONOOS/SYSTEM/ONOKRNL.EXE kernel 5
resign "$work/new.img" /ONOOS/SYSTEM/DRIVERS/ONOTEST.SYS driver 5
cp "$work/new.img" "$work/oldkernel.img"
mcopy -o -i "$work/old.img" ::/ONOOS/SYSTEM/ONOKRNL.EXE "$work/kernel1"
mcopy -o -i "$work/oldkernel.img" "$work/kernel1" ::/ONOOS/SYSTEM/ONOKRNL.EXE

cp "$OVMF_VARS" "$work/vars.fd"          # the machine
cp "$OVMF_VARS" "$work/vars-fresh.fd"    # another machine

accel=tcg; [ -w /dev/kvm ] && accel=kvm
failures=0
LAST_LOG=

# run NAME IMAGE VARS
run() {
    local name="$1" log="$work/$1.log"
    cp "$2" "$work/disk-$name.img"
    : > "$log"
    "$QEMU" -machine "q35,accel=$accel" -cpu max -m 1G -display none -serial "file:$log" -no-reboot -net none \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
        -drive "if=pflash,format=raw,unit=1,file=$3" \
        -drive "file=$work/disk-$name.img,format=raw,if=none,id=hd0" -device ide-hd,drive=hd0,bus=ide.0,bootindex=0 &
    qemu_pid=$!
    for _ in $(seq 1 "$TIMEOUT"); do
        grep -aq "OnoOS: boot complete\|\*\*\* OnoOS STOP\|anti-rollback: refusing" "$log" && break
        kill -0 "$qemu_pid" 2>/dev/null || break
        sleep 1
    done
    sleep 1
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
    qemu_pid=
    tr -d '\r' < "$log" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' > "$log.txt"
    LAST_LOG="$log.txt"
    [ -n "${ROLLBACK_TEST_LOGS:-}" ] && cp "$log.txt" "$ROLLBACK_TEST_LOGS/rollback-test-$name-serial.log"
    return 0
}
expect() {
    if grep -aqF -- "$1" "$LAST_LOG"; then echo "rollback-test: ok      $1"
    else echo "rollback-test: MISSING $1" >&2; failures=$((failures + 1)); fi
}
refute() {
    if grep -aqF -- "$1" "$LAST_LOG"; then echo "rollback-test: UNEXPECTED $1" >&2; failures=$((failures + 1))
    else echo "rollback-test: ok      (no \"$1\")"; fi
}
fingerprint() { grep -ao 'fingerprint [0-9A-F-]*' "$LAST_LOG" | tail -1; }

run fresh "$work/old.img" "$work/vars-fresh.fd"
expect "measure: boot chain measured"
expect "kernel SVN 1, driver SVN minimum 1"
expect "OnoOS: boot complete"
fp_old="$(fingerprint)"

run new "$work/new.img" "$work/vars.fd"
expect "kernel SVN 5, driver SVN minimum 5"
expect "svn 5  ONOTEST.SYS"
expect "OnoOS: boot complete"
fp_new="$(fingerprint)"
if [ -n "$fp_old" ] && [ "$fp_old" != "$fp_new" ]; then
    echo "rollback-test: ok      fingerprint changed with the release ($fp_old -> $fp_new)"
else
    echo "rollback-test: MISSING different fingerprints ($fp_old / $fp_new)" >&2; failures=$((failures + 1))
fi

run old "$work/old.img" "$work/vars.fd"
expect "anti-rollback: refusing an older, possibly vulnerable boot loader"
refute "OnoOS: boot complete"

run oldkernel "$work/oldkernel.img" "$work/vars.fd"
expect "anti-rollback: refusing an older, possibly vulnerable kernel"
refute "OnoOS: boot complete"

# The variable never goes down: the newer release still boots afterwards.
run new-again "$work/new.img" "$work/vars.fd"
expect "OnoOS: boot complete"

if [ "$failures" -ne 0 ]; then
    echo "rollback-test: FAIL ($failures)" >&2
    exit 1
fi
echo "rollback-test: PASS"
