#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# User Account Control test: boots the ISO in QEMU + OVMF and answers
# onoinit's three secure prompts (docs/SECURITY.md "Consent prompts") on
# the PS/2 keyboard through the QEMU monitor, as a person would:
#   1. consent prompt   -> Y         : a full administrator token is issued
#   2. consent prompt   -> N         : refused
#   3. credential prompt -> OnoAdmin and its password : a full token is issued
# A key typed before a prompt shows must not answer it: the test types
# "n" before the first prompt appears, then "y" once it shows.
# The boot keyboard layout is French (AZERTY): keys are sent by position.
#   tools/uac-test.sh ISO [timeout-seconds]

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

ISO="${1:?usage: $0 ISO [timeout-seconds]}"
TIMEOUT="${2:-180}"
QEMU="${QEMU:-qemu-system-x86_64}"
find_ovmf

work="$(mktemp -d)"
log="$work/serial.log"
cp "$OVMF_VARS" "$work/vars.fd"
: > "$log"
mapfile -t args < <(qemu_base_args "$ISO" "$work/vars.fd")
"$QEMU" "${args[@]}" -display none -serial "file:$log" -monitor "unix:$work/monitor.sock,server,nowait" &
qemu_pid=$!
cleanup() { kill "$qemu_pid" 2>/dev/null || true; wait "$qemu_pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

# Watches the serial log and types the answers; exits 0 once onoinit is done.
python3 -I - "$work/monitor.sock" "$log" "$TIMEOUT" <<'PY'
import socket, sys, time

sock_path, log_path, timeout = sys.argv[1], sys.argv[2], float(sys.argv[3])
deadline = time.time() + timeout

def log():
    with open(log_path, "rb") as f:
        return f.read().decode("latin-1").replace("\r", "")

for _ in range(50):
    try:
        mon = socket.socket(socket.AF_UNIX); mon.connect(sock_path); break
    except OSError:
        time.sleep(0.2)
mon.settimeout(0.5)

# AZERTY by position: the QEMU key (US position) that types each character.
azerty = {"a": "q", "q": "a", "z": "w", "w": "z", "m": "semicolon", "-": "6", "\n": "ret"}

def type_text(text):
    for ch in text:
        mon.sendall(("sendkey %s\n" % azerty.get(ch, ch)).encode())
        time.sleep(0.08)
    try: mon.recv(65536)
    except OSError: pass

def wait_for(text, count):
    while time.time() < deadline:
        data = log()
        if "*** OnoOS STOP" in data:
            sys.exit("uac-test: kernel STOP")
        if data.count(text) >= count:
            return
        time.sleep(0.1)
    sys.exit("uac-test: timed out waiting for %r" % text)

prompt = "OnoOS secure prompt"
# Type-ahead: an "n" sent before the first prompt is thrown away.
wait_for("onolsa: credential store ready", 1)
type_text("n")
wait_for(prompt, 1); wait_for("denied in ", 1); type_text("y")
wait_for(prompt, 2); wait_for("onoinit: uac: consent prompt 1", 1)
wait_for("denied in ", 2); type_text("n")
wait_for(prompt, 3); wait_for("Administrator name: ", 1)
type_text("onoadmin\n"); wait_for("Password: ", 1); type_text("onoinit-test-only\n")
wait_for("onoinit: uac: credential prompt", 1)
PY

echo "----- serial log (UAC part) -----"
tr -d '\r' < "$log" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' | grep -a -A8 "secure prompt\|onoinit: uac" | head -80
echo "---------------------------------"

failures=0
expect() {
    if grep -aqF -- "$1" "$log"; then
        echo "uac-test: ok      $1"
    else
        echo "uac-test: MISSING $1" >&2
        failures=$((failures + 1))
    fi
}
expect "onoinit: uac: consent prompt 1: allowed, full administrator token of RID 1002 issued"
expect "onoinit: uac: consent prompt 2: refused, denied"
expect "onoinit: uac: credential prompt: allowed, full administrator token of RID 1002 issued"
if grep -aq "Password: \*\{17\}" "$log" && ! grep -aq "onoinit-test-only" <(grep -a "Password" "$log"); then
    echo "uac-test: ok      the password is shown as stars only"
else
    echo "uac-test: MISSING the password shown as 17 stars, never in clear" >&2
    failures=$((failures + 1))
fi
if [ "$failures" -eq 0 ]; then echo "uac-test: PASS"; else echo "uac-test: FAIL ($failures)" >&2; exit 1; fi
