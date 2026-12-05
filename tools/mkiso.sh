#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Builds the OnoOS UEFI boot ISO (VM / test only).
#
# Layout:
#   ISO 9660 + Joliet, El Torito UEFI boot entry -> efiboot.img (FAT ESP)
#   efiboot.img:  EFI/BOOT/BOOTX64.EFI (boot shim), EFI/ONOOS/ONOLDR.EFI (signed loader), EFI/BOOT/BOOTIA32.EFI (notice only), ONOOS/SYSTEM/ONOKRNL.EXE,
#                 ONOOS/SYSTEM/<each --system-file> (NTDLL.DLL, ONOINIT.EXE, ...),
#                 ONOOS/SYSTEM/DRIVERS/<each --driver> (signed .sys images), WARNING.txt
#   ISO root:     WARNING.txt, efiboot.img
# The image is also a hybrid GPT disk, so it can be attached as a disk.
#
# Requires: mtools, dosfstools (mkfs.fat), xorriso.
# Honours SOURCE_DATE_EPOCH for reproducible timestamps.

set -euo pipefail

usage() {
    echo "usage: $0 --shim BOOTX64.EFI --loader ONOLDR.EFI [--ia32-notice BOOTIA32.EFI] --kernel ONOKRNL.EXE [--system-file FILE]... [--driver FILE.SYS]... --warning WARNING.txt" \
         "--version X.Y.Z --work DIR --output FILE.iso" >&2
    exit 2
}

SHIM= LOADER= IA32= KERNEL= WARNING= VERSION= WORK= OUTPUT=
SYSTEM_FILES=()
DRIVERS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --shim)    SHIM=$2; shift 2 ;;
        --loader)  LOADER=$2; shift 2 ;;
        --ia32-notice) IA32=$2; shift 2 ;;
        --kernel)  KERNEL=$2; shift 2 ;;
        --system-file) SYSTEM_FILES+=("$2"); shift 2 ;;
        --driver)  DRIVERS+=("$2"); shift 2 ;;
        --warning) WARNING=$2; shift 2 ;;
        --version) VERSION=$2; shift 2 ;;
        --work)    WORK=$2; shift 2 ;;
        --output)  OUTPUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$SHIM" ] && [ -n "$LOADER" ] && [ -n "$KERNEL" ] && [ -n "$WARNING" ] && [ -n "$VERSION" ] &&
    [ -n "$WORK" ] && [ -n "$OUTPUT" ] || usage

for tool in mformat mmd mcopy mkfs.fat xorriso; do
    command -v "$tool" >/dev/null || { echo "mkiso: missing tool: $tool" >&2; exit 1; }
done

: "${SOURCE_DATE_EPOCH:=$(git -C "$(dirname "$0")" log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH
export MTOOLS_SKIP_CHECK=1

rm -rf "$WORK"
mkdir -p "$WORK/root"
ESP="$WORK/root/efiboot.img"

# FAT ESP image: size = payload + 1 MiB of slack, at least 4 MiB.
payload_bytes=$(( $(stat -c %s "$SHIM") + $(stat -c %s "$LOADER") + ${IA32:+$(stat -c %s "$IA32") +} $(stat -c %s "$KERNEL") + $(stat -c %s "$WARNING") ))
for f in "${SYSTEM_FILES[@]}" "${DRIVERS[@]}"; do
    payload_bytes=$(( payload_bytes + $(stat -c %s "$f") ))
done
payload_kib=$(( payload_bytes / 1024 ))
esp_kib=$(( payload_kib + 1024 ))
[ "$esp_kib" -lt 4096 ] && esp_kib=4096

truncate -s "${esp_kib}K" "$ESP"
mkfs.fat -F 12 -n "ONOOS_ESP" -i 4F4E4F4F --invariant "$ESP" >/dev/null
mmd   -i "$ESP" ::/EFI ::/EFI/BOOT ::/EFI/ONOOS ::/ONOOS ::/ONOOS/SYSTEM
# The firmware starts the shim; the shim verifies the ONOSIGv2 (Ed25519 +
# ML-DSA-65) signature of the loader before running it (docs/SECURE-BOOT.md).
mcopy -i "$ESP" -m "$SHIM"    ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$ESP" -m "$LOADER"  ::/EFI/ONOOS/ONOLDR.EFI
if [ -n "$IA32" ]; then
    mcopy -i "$ESP" -m "$IA32" ::/EFI/BOOT/BOOTIA32.EFI
fi
mcopy -i "$ESP" -m "$KERNEL"  ::/ONOOS/SYSTEM/ONOKRNL.EXE
for f in "${SYSTEM_FILES[@]}"; do
    # 8.3-friendly upper-case names, as the loader and kernel look them up.
    mcopy -i "$ESP" -m "$f" "::/ONOOS/SYSTEM/$(basename "$f" | tr '[:lower:]' '[:upper:]')"
done
if [ "${#DRIVERS[@]}" -gt 0 ]; then
    mmd -i "$ESP" ::/ONOOS/SYSTEM/DRIVERS
    for f in "${DRIVERS[@]}"; do
        mcopy -i "$ESP" -m "$f" "::/ONOOS/SYSTEM/DRIVERS/$(basename "$f" | tr '[:lower:]' '[:upper:]')"
    done
fi
mcopy -i "$ESP" -m "$WARNING" ::/WARNING.TXT

cp "$WARNING" "$WORK/root/WARNING.txt"
touch -d "@$SOURCE_DATE_EPOCH" "$WORK/root/WARNING.txt" "$ESP"

volid="ONOOS_$(echo "$VERSION" | tr '.-' '__')"
rm -f "$OUTPUT"
xorriso -as mkisofs \
    -quiet \
    -o "$OUTPUT" \
    -V "$volid" \
    -publisher "OnoOS project (VM / test only, no warranty)" \
    -R -J \
    -e efiboot.img -no-emul-boot \
    -isohybrid-gpt-basdat \
    "$WORK/root"

echo "mkiso: wrote $OUTPUT ($(stat -c %s "$OUTPUT") bytes)"
