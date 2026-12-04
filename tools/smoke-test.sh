#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Automated boot test: boots the ISO headless in QEMU + OVMF and waits for the
# kernel's "OnoOS: boot complete" marker on COM1, which the kernel prints once
# the first user-mode process (onoinit) has run and exited successfully. Fails
# on timeout, on a kernel STOP, or if onoinit's own marker is missing. The serial log is kept next to the ISO (or in $SERIAL_LOG).
#   tools/smoke-test.sh ISO [timeout-seconds]

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

ISO="${1:?usage: $0 ISO [timeout-seconds]}"
TIMEOUT="${2:-120}"
QEMU="${QEMU:-qemu-system-x86_64}"
LOG="${SERIAL_LOG:-${ISO%.iso}-serial.log}"
SCREENSHOT="${SCREENSHOT:-${ISO%.iso}-screen.ppm}"
MARKER="OnoOS: boot complete"
USER_MARKER="onoinit: user mode is working"
find_ovmf

work="$(mktemp -d)"
cp "$OVMF_VARS" "$work/vars.fd"
: > "$LOG"

mapfile -t args < <(qemu_base_args "$ISO" "$work/vars.fd")
"$QEMU" "${args[@]}" -display none -serial "file:$LOG" \
    -monitor "unix:$work/monitor.sock,server,nowait" &
qemu_pid=$!
cleanup() { kill "$qemu_pid" 2>/dev/null || true; wait "$qemu_pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

result=1
for _ in $(seq 1 "$TIMEOUT"); do
    if grep -q "$MARKER" "$LOG"; then result=0; break; fi
    if grep -q "\*\*\* OnoOS STOP" "$LOG"; then break; fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then break; fi
    sleep 1
done

# Keep a screenshot of the framebuffer for the CI artifacts (best effort).
if kill -0 "$qemu_pid" 2>/dev/null && command -v python3 >/dev/null; then
    sleep 1
    python3 - "$work/monitor.sock" "$SCREENSHOT" <<'PY' || true
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(5)
time.sleep(0.3); s.recv(65536)
s.sendall(("screendump %s\n" % sys.argv[2]).encode()); time.sleep(1.5)
PY
fi

echo "----- serial log ($LOG) -----"
tr -d '\r' < "$LOG" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'
echo "-----------------------------"
if [ "$result" -eq 0 ] && ! grep -q "$USER_MARKER" "$LOG"; then
    echo "smoke-test: FAIL (kernel booted, but no \"$USER_MARKER\" from user mode)" >&2
    exit 1
fi
if [ "$result" -eq 0 ]; then
    echo "smoke-test: PASS (found \"$MARKER\")"
else
    echo "smoke-test: FAIL (no \"$MARKER\" within ${TIMEOUT}s)" >&2
fi
exit "$result"
