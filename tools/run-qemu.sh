#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Boots an OnoOS ISO in QEMU with OVMF (UEFI). The serial console (COM1) is
# shown in this terminal; the framebuffer appears in the QEMU window.
#   tools/run-qemu.sh build/onoos-<version>-x86_64-vm-test-only.iso [extra QEMU args]
# Set ONOOS_QEMU_HEADLESS=1 for no window (serial only).

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

ISO="${1:?usage: $0 ISO [extra QEMU args]}"
shift
QEMU="${QEMU:-qemu-system-x86_64}"
find_ovmf

vars="$(mktemp --suffix=.fd)"
trap 'rm -f "$vars"' EXIT
cp "$OVMF_VARS" "$vars"

mapfile -t args < <(qemu_base_args "$ISO" "$vars")
if [ "${ONOOS_QEMU_HEADLESS:-0}" = "1" ]; then
    args+=(-display none)
fi

echo "Starting OnoOS in QEMU (firmware: $OVMF_CODE). Close the window or press Ctrl+A X to quit."
exec "$QEMU" "${args[@]}" -serial mon:stdio "$@"
