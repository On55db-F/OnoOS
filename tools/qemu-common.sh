# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Shared by run-qemu.sh and smoke-test.sh: finds QEMU and the OVMF firmware.
# OVMF_CODE / OVMF_VARS may be set in the environment to override the search.

find_ovmf() {
    local dirs="/usr/share/OVMF /usr/share/ovmf /usr/share/edk2/ovmf /usr/share/edk2/x64 /usr/share/qemu"
    if [ -z "${OVMF_CODE:-}" ]; then
        for d in $dirs; do
            for f in OVMF_CODE_4M.fd OVMF_CODE.fd edk2-x86_64-code.fd; do
                if [ -f "$d/$f" ]; then OVMF_CODE="$d/$f"; break 2; fi
            done
        done
    fi
    if [ -z "${OVMF_VARS:-}" ]; then
        for d in $dirs; do
            for f in OVMF_VARS_4M.fd OVMF_VARS.fd edk2-i386-vars.fd; do
                if [ -f "$d/$f" ]; then OVMF_VARS="$d/$f"; break 2; fi
            done
        done
    fi
    if [ -z "${OVMF_CODE:-}" ] || [ -z "${OVMF_VARS:-}" ]; then
        echo "OVMF firmware not found. Install the 'ovmf' package or set OVMF_CODE and OVMF_VARS." >&2
        exit 1
    fi
}

# Prints the QEMU arguments shared by interactive runs and the smoke test.
# ONOOS_QEMU_MACHINE (default q35; "pc" = i440FX + PIIX IDE, like a default
# VirtualBox VM), ONOOS_QEMU_CPU, ONOOS_QEMU_SMP and ONOOS_QEMU_MEMORY override the defaults.
# $1 = ISO, $2 = writable copy of the OVMF variable store.
qemu_base_args() {
    local accel="tcg"
    if [ -w /dev/kvm ]; then accel="kvm"; fi
    local cpu="max"
    [ "$accel" = "kvm" ] && cpu="host"
    cpu="${ONOOS_QEMU_CPU:-$cpu}"
    printf '%s\n' \
        -machine "q35,accel=$accel" \
        -cpu "$cpu" \
        -m "${ONOOS_QEMU_MEMORY:-512M}" \
        -smp "${ONOOS_QEMU_SMP:-2}" \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
        -drive "if=pflash,format=raw,unit=1,file=$2" \
        -drive "file=$1,media=cdrom,if=none,id=cd0,readonly=on" \
        -device "ide-cd,drive=cd0,bootindex=0" \
        -no-reboot \
        -net none
}
