#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# System call fuzzing under QEMU + OVMF: boots the fuzzing ISO (target
# fuzz-iso: the regular ISO plus ONOFUZZ.EXE), on which the kernel runs
# onofuzz several times after onoinit. Fails on a kernel STOP, a hang
# (no "fuzz: all rounds done" within the time limit), any "onofuzz: BUG"
# finding, or kernel pool left behind by the rounds above a small margin.
#   tools/syscall-fuzz.sh FUZZ-ISO [timeout-seconds]
# Environment: ONOOS_QEMU_SMP (processors, default 2), SERIAL_LOG,
# ONOOS_FUZZ_POOL_SLACK (bytes of pool growth tolerated, default 4096).

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

ISO="${1:?usage: $0 FUZZ-ISO [timeout-seconds]}"
TIMEOUT="${2:-600}"
QEMU="${QEMU:-qemu-system-x86_64}"
LOG="${SERIAL_LOG:-${ISO%.iso}-serial.log}"
SLACK="${ONOOS_FUZZ_POOL_SLACK:-4096}"
find_ovmf

work="$(mktemp -d)"
cp "$OVMF_VARS" "$work/vars.fd"
: > "$LOG"

mapfile -t args < <(qemu_base_args "$ISO" "$work/vars.fd")
"$QEMU" "${args[@]}" -display none -serial "file:$LOG" &
qemu_pid=$!
cleanup() { kill "$qemu_pid" 2>/dev/null || true; wait "$qemu_pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

result=1
reason="no \"fuzz: all rounds done\" within ${TIMEOUT}s (hang?)"
for _ in $(seq 1 "$TIMEOUT"); do
    if grep -q "fuzz: all rounds done" "$LOG"; then result=0; break; fi
    if grep -q "\*\*\* OnoOS STOP" "$LOG"; then reason="kernel STOP"; break; fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then reason="QEMU exited"; break; fi
    sleep 1
done
sleep 1

clean="$(tr -d '\r' < "$LOG" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g')"
echo "----- serial log (fuzzing part) -----"
printf '%s\n' "$clean" | grep -E "onofuzz|^fuzz:|STOP|ps: .*unhandled|^ke:.*(bug|BUG)" | head -400 || true
echo "-------------------------------------"

if [ "$result" -eq 0 ] && printf '%s\n' "$clean" | grep -q "onofuzz: BUG"; then
    result=1; reason="onofuzz reported findings"
fi
if [ "$result" -eq 0 ]; then
    delta="$(printf '%s\n' "$clean" | sed -n 's/^fuzz: kernel pool in use .*(\(-\{0,1\}[0-9]*\)).*/\1/p' | tail -1)"
    if [ -n "$delta" ] && [ "$delta" -gt "$SLACK" ]; then
        result=1; reason="kernel pool grew by $delta bytes over the rounds (leak?)"
    fi
fi
if [ "$result" -eq 0 ]; then
    echo "syscall-fuzz: PASS"
else
    echo "syscall-fuzz: FAIL ($reason); full log in $LOG" >&2
fi
exit "$result"
