#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# CET test: boots the ISO in Bochs, whose CPU emulation implements CET
# (shadow stacks and indirect branch tracking, since Bochs 2.6.11) and which
# boots UEFI through OVMF since Bochs 3.1. QEMU's TCG emulator, used by the
# other boot tests, has no CET at all, and CI runners give no CET hardware.
#
# Passes when the boot completes with CET on and the CET self-tests saw the
# processor raise #CP: an indirect jump without ENDBR64 in the kernel, a
# user-mode return to an overwritten return address; and onoinit (linked
# with /CETCOMPAT) ran its whole test suite on a shadow stack.
#
#   tools/cet-test.sh ISO [timeout-seconds]
#
# BOCHS (default: bochs) is a Bochs >= 3.1 built with --enable-x86-64
# --enable-cet --enable-avx --enable-evex (tools/build-bochs.sh);
# BXSHARE its share directory (OVMF image). BOCHS_CPU (default tigerlake)
# picks a CPU model with CET.

set -euo pipefail

ISO="${1:?usage: $0 ISO [timeout-seconds]}"
TIMEOUT="${2:-1800}"
BOCHS="${BOCHS:-bochs}"
LOG="${SERIAL_LOG:-${ISO%.iso}-cet-serial.log}"
CPU="${BOCHS_CPU:-tigerlake}"
MARKER="OnoOS: boot complete"
REQUIRED=(
    "ke: CET on: kernel indirect branch tracking on, user shadow stacks for CET-compatible programs"
    "[ OK ] cet: every IDT handler and the SYSCALL entry start with ENDBR64"
    "[ OK ] cet: an indirect jump to code without ENDBR64 raises #CP"
    "[ OK ] cet: user CALL/RET on a shadow stack: the return address is pushed on it and the return matches"
    "[ OK ] cet: a user shadow stack page cannot be written by ordinary stores"
    "[ OK ] cet: a user return to an overwritten return address raises #CP"
    "ps: ONOINIT.EXE: CET shadow stack"
    "onoinit: user mode is working"
)

if [ -z "${BXSHARE:-}" ]; then
    BXSHARE="$(dirname "$(command -v "$BOCHS")")/../share/bochs"
fi
OVMF=""
for f in RELEASEX64_OVMF.fd OVMF-pure-efi.fd OVMF.fd; do
    OVMF="$(find "$BXSHARE" -name "$f" -print -quit 2>/dev/null || true)"
    [ -n "$OVMF" ] && break
done
if [ -z "$OVMF" ]; then
    echo "cet-test: no OVMF image under $BXSHARE (Bochs 3.1 ships one; set BXSHARE)" >&2
    exit 1
fi
# The firmware ends at 4 GiB.
OVMF_SIZE=$(stat -c %s "$OVMF")
OVMF_ADDRESS=$(printf '0x%x' $(( 0x100000000 - OVMF_SIZE )))
VGABIOS="$(find "$BXSHARE" -name 'VGABIOS-lgpl-latest.bin' -print -quit 2>/dev/null || true)"
vga_line=""
if [ -n "$VGABIOS" ]; then vga_line="vgaromimage: file=\"$VGABIOS\""; fi

work="$(mktemp -d)"
cat > "$work/bochsrc" <<EOF
megs: ${BOCHS_MEGS:-512}
cpu: model=$CPU, count=1, ips=200000000, reset_on_triple_fault=0, ignore_bad_msrs=1
romimage: file="$OVMF", address=$OVMF_ADDRESS
$vga_line
fw_cfg: enabled=1
pci: enabled=1, chipset=i440fx, slot1=pcivga
ata0: enabled=1, ioaddr1=0x1f0, ioaddr2=0x3f0, irq=14
ata0-master: type=cdrom, path="$ISO", status=inserted
boot: cdrom
com1: enabled=1, mode=file, dev="$LOG"
clock: sync=none, time0=local
display_library: nogui
log: "$work/bochs.log"
panic: action=fatal
error: action=report
info: action=ignore
debug: action=ignore
EOF
: > "$LOG"
echo "cet-test: $("$BOCHS" --help 2>&1 | head -1 || true); CPU model $CPU; firmware $OVMF at $OVMF_ADDRESS"

"$BOCHS" -q -f "$work/bochsrc" > "$work/bochs.out" 2>&1 < /dev/null &
bochs_pid=$!
cleanup() { kill "$bochs_pid" 2>/dev/null || true; wait "$bochs_pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

start=$SECONDS
result=1
while [ $((SECONDS - start)) -lt "$TIMEOUT" ]; do
    if grep -q "$MARKER" "$LOG"; then result=0; break; fi
    if grep -q "\*\*\* OnoOS STOP" "$LOG"; then sleep 2; break; fi
    if ! kill -0 "$bochs_pid" 2>/dev/null; then break; fi
    sleep 2
done
elapsed=$((SECONDS - start))

echo "----- serial log ($LOG) -----"
tr -d '\r' < "$LOG" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'
echo "-----------------------------"
if [ "$result" -ne 0 ]; then
    echo "----- Bochs output -----"
    tail -n 40 "$work/bochs.out" || true
    tail -n 60 "$work/bochs.log" 2>/dev/null || true
    echo "------------------------"
    echo "cet-test: FAIL (no \"$MARKER\" after ${elapsed}s)" >&2
    exit 1
fi
clean="$(tr -d '\r' < "$LOG" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g')"
missing=0
for line in "${REQUIRED[@]}"; do
    if ! grep -qF -- "$line" <<<"$clean"; then
        echo "cet-test: FAIL (missing: \"$line\")" >&2
        missing=1
    fi
done
[ "$missing" -eq 0 ] || exit 1
echo "cet-test: PASS (CET enforced under Bochs, boot complete in ${elapsed}s)"
