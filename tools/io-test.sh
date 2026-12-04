#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Storage and keyboard boot test. Builds small test disks (MBR with FAT16 +
# FAT32, GPT with FAT32, long file names), then boots the ISO in QEMU + OVMF
# twice and checks the kernel's serial log:
#   1. q35: CD and disks on the AHCI controller, keys typed through the
#      QEMU monitor (PS/2 keyboard);
#   2. pc (i440fx): CD and disk on the PIIX IDE controller (the layout
#      VirtualBox uses by default for the optical drive).
#   tools/io-test.sh ISO [timeout-seconds]
# Needs: qemu-system-x86_64, OVMF, mtools, dosfstools, python3.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

ISO="${1:?usage: $0 ISO [timeout-seconds]}"
TIMEOUT="${2:-120}"
QEMU="${QEMU:-qemu-system-x86_64}"
LOGDIR="${IO_TEST_LOGS:-$(dirname "$ISO")}"
find_ovmf
export MTOOLS_SKIP_CHECK=1

work="$(mktemp -d)"
qemu_pid=
cleanup() {
    [ -n "$qemu_pid" ] && { kill "$qemu_pid" 2>/dev/null || true; wait "$qemu_pid" 2>/dev/null || true; }
    rm -rf "$work"
}
trap cleanup EXIT

# --- Test disks ------------------------------------------------------------

# make_fat IMAGE SIZE_MIB FAT_BITS LABEL TEXT
make_fat() {
    truncate -s "$2M" "$1"
    mkfs.fat -F "$3" -s 1 -n "$4" --invariant "$1" >/dev/null
    printf '%s\r\nsecond line\r\n' "$5" > "$work/onotest.txt"
    mcopy -i "$1" "$work/onotest.txt" ::/ONOTEST.TXT
}

# Writes a partition table: python3 -I - DISK SIZE_MIB (mbr|gpt) START:SIZE:TYPE ...
write_table() {
    python3 -I - "$@" <<'PY'
import struct, sys, uuid, zlib
disk, size_mib, kind = sys.argv[1], int(sys.argv[2]), sys.argv[3]
parts = [tuple(p.split(':')) for p in sys.argv[4:]]
sectors = size_mib * 2048
with open(disk, 'r+b') as f:
    if kind == 'mbr':
        mbr = bytearray(512)
        for i, (start, count, ptype) in enumerate(parts):
            mbr[446 + 16 * i:462 + 16 * i] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', int(ptype, 16),
                                                         b'\xfe\xff\xff', int(start), int(count))
        mbr[510:512] = b'\x55\xaa'
        f.seek(0); f.write(mbr)
    else:
        entries = bytearray(128 * 128)
        for i, (start, count, ptype) in enumerate(parts):
            entries[128 * i:128 * i + 56] = struct.pack('<16s16sQQQ', uuid.UUID(ptype).bytes_le,
                uuid.UUID(int=i + 1).bytes_le, int(start), int(start) + int(count) - 1, 0)
        def header(my, alt, ents):
            h = struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART', 0x10000, 92, 0, 0, my, alt, 34,
                            sectors - 34, uuid.UUID(int=0x4f4e4f).bytes_le,
                            ents, 128, 128, zlib.crc32(entries))
            h = h[:16] + struct.pack('<I', zlib.crc32(h)) + h[20:]
            return h + bytes(512 - len(h))
        pmbr = bytearray(512)
        pmbr[446:462] = struct.pack('<B3sB3sII', 0, b'\x00\x02\x00', 0xEE, b'\xff\xff\xff', 1,
                                    min(sectors - 1, 0xFFFFFFFF))
        pmbr[510:512] = b'\x55\xaa'
        f.seek(0); f.write(pmbr)
        f.seek(512); f.write(header(1, sectors - 1, 2))
        f.seek(1024); f.write(entries)
        f.seek((sectors - 33) * 512); f.write(entries)
        f.seek((sectors - 1) * 512); f.write(header(sectors - 1, 1, sectors - 33))
PY
}

# MBR disk: FAT16 primary partition + FAT32 partition with long names.
truncate -s 64M "$work/mbr.img"
make_fat "$work/p1.img" 16 16 MBR_FAT16 "mbr fat16 ok"
make_fat "$work/p2.img" 40 32 MBR_FAT32 "mbr fat32 ok"
mmd -i "$work/p2.img" "::/OnoOS test directory"
printf 'long file name ok\n' > "$work/lfn.txt"
mcopy -i "$work/p2.img" "$work/lfn.txt" "::/OnoOS test directory/A long file name, with spaces.txt"
dd if="$work/p1.img" of="$work/mbr.img" bs=512 seek=2048 conv=notrunc status=none
dd if="$work/p2.img" of="$work/mbr.img" bs=512 seek=34816 conv=notrunc status=none
write_table "$work/mbr.img" 64 mbr 2048:32768:06 34816:81920:0c

# GPT disk: one FAT32 "basic data" partition.
truncate -s 48M "$work/gpt.img"
make_fat "$work/g1.img" 40 32 GPT_FAT32 "gpt fat32 ok"
dd if="$work/g1.img" of="$work/gpt.img" bs=512 seek=2048 conv=notrunc status=none
write_table "$work/gpt.img" 48 gpt 2048:81920:EBD0A0A2-B9E5-4433-87C0-68B6B72699C7

# --- Boot runs -------------------------------------------------------------

failures=0

# run NAME MARKER-WAIT KEYS -- QEMU ARGS...
run() {
    local name="$1" keys="$2"; shift 3
    local log="$LOGDIR/io-test-$name-serial.log"
    cp "$OVMF_VARS" "$work/vars.fd"
    : > "$log"
    "$QEMU" "$@" -display none -serial "file:$log" -no-reboot -net none \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
        -drive "if=pflash,format=raw,unit=1,file=$work/vars.fd" \
        -monitor "unix:$work/mon-$name.sock,server,nowait" &
    qemu_pid=$!
    local ok=1
    for _ in $(seq 1 "$TIMEOUT"); do
        grep -q "Keyboard ready\|OnoOS: boot complete" "$log" && { ok=0; break; }
        grep -q "\*\*\* OnoOS STOP" "$log" && break
        kill -0 "$qemu_pid" 2>/dev/null || break
        sleep 1
    done
    if [ "$ok" -eq 0 ] && [ -n "$keys" ]; then
        sleep 1
        python3 -I - "$work/mon-$name.sock" $keys <<'PY' || true
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(2)
time.sleep(0.3)
try: s.recv(65536)
except OSError: pass
for k in sys.argv[2:]:
    s.sendall(("sendkey %s\n" % k).encode()); time.sleep(0.15)
time.sleep(1)
PY
        sleep 2
    fi
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
    qemu_pid=
    echo "----- $name serial log (I/O part) -----"
    tr -d '\r' < "$log" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' | sed -n '/io: starting/,$p'
    echo "---------------------------------------"
    LAST_LOG="$log"
}

expect() {
    if grep -qF -- "$1" "$LAST_LOG"; then
        echo "io-test: ok      $1"
    else
        echo "io-test: MISSING $1" >&2
        failures=$((failures + 1))
    fi
}

accel=tcg; [ -w /dev/kvm ] && accel=kvm

run q35-ahci "o n o ret" -- -machine "q35,accel=$accel" -cpu max -m 512M \
    -drive "file=$ISO,media=cdrom,if=none,id=cd0,readonly=on" -device ide-cd,drive=cd0,bus=ide.0,bootindex=0 \
    -drive "file=$work/mbr.img,format=raw,if=none,id=hd0" -device ide-hd,drive=hd0,bus=ide.1 \
    -drive "file=$work/gpt.img,format=raw,if=none,id=hd1" -device ide-hd,drive=hd1,bus=ide.2
expect "OnoOS: boot complete"
expect 'ahci: 00:1f.2'
expect 'io: boot volume is \Device\CdRom0\Partition1'
expect '[ OK ] fs: \SystemRoot\SYSTEM\ONOKRNL.EXE read from disk matches the loaded kernel'
expect 'Partition1\ONOTEST.TXT (27 bytes): mbr fat16 ok'
expect 'Partition2\ONOTEST.TXT (27 bytes): mbr fat32 ok'
expect 'Partition2\OnoOS test directory\A long file name, with spaces.txt (18 bytes): long file name ok'
expect 'Partition1\ONOTEST.TXT (27 bytes): gpt fat32 ok'
expect 'kbd: line: ono'

run pc-ide "" -- -machine "pc,accel=$accel" -cpu max -m 512M \
    -drive "file=$work/mbr.img,format=raw,if=none,id=hd0" -device ide-hd,drive=hd0,bus=ide.0,unit=0 \
    -drive "file=$ISO,media=cdrom,if=none,id=cd0,readonly=on" -device ide-cd,drive=cd0,bus=ide.1,unit=0,bootindex=0
expect "OnoOS: boot complete"
expect 'pciide: 00:01.1'
expect 'io: boot volume is \Device\CdRom0\Partition1'
expect '[ OK ] fs: \SystemRoot\SYSTEM\ONOKRNL.EXE read from disk matches the loaded kernel'
expect 'Partition2\OnoOS test directory\A long file name, with spaces.txt (18 bytes): long file name ok'

if [ "$failures" -eq 0 ]; then
    echo "io-test: PASS"
else
    echo "io-test: FAIL ($failures missing line(s))" >&2
    exit 1
fi
