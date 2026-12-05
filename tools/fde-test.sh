#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Disk encryption boot test (CI), docs/DISK-ENCRYPTION.md. Builds a disk
# with one ONOVOL partition (XTS-AES-256 over FAT32; passphrase, key file
# and recovery slots, made with onovol) and boots the ISO four times:
#   keyfile     a second disk ("USB stick") holds \ONOOS\KEYS\<id>.KEY
#   passphrase  typed at the loader prompt (QEMU monitor sendkey)
#   recovery    F2, then the recovery code
#   wrong       three wrong passphrases: the volume stays locked, the
#               system still boots
#   system      no ISO: the disk's EFI partition holds only shim + loader,
#               kernel and drivers are on an encrypted system volume
# In the unlocked cases the kernel mounts \Device\OnoVol1, reads a file and
# writes another; the script then checks on the image that the write went
# through the encryption layer (plaintext not on disk, readable after
# decryption with onovol).
#   tools/fde-test.sh BUILD_DIR [timeout-seconds]

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/qemu-common.sh"

BUILD="$(cd "${1:?usage: $0 BUILD_DIR [timeout-seconds]}" && pwd)"
TIMEOUT="${2:-240}"
QEMU="${QEMU:-qemu-system-x86_64}"
ONOVOL="$BUILD/host/onovol"
# The host tool is not part of the iso target: build it if needed.
[ -x "$ONOVOL" ] || cmake --build "$BUILD" --target onovol >/dev/null
ISO="$(ls "$BUILD"/onoos-*-x86_64-vm-test-only.iso | head -1)"
find_ovmf
export MTOOLS_SKIP_CHECK=1

work="$(mktemp -d)"
qemu_pid=
cleanup() {
    [ -n "$qemu_pid" ] && { kill "$qemu_pid" 2>/dev/null || true; wait "$qemu_pid" 2>/dev/null || true; }
    rm -rf "$work"
}
trap cleanup EXIT

# --- the encrypted disk --------------------------------------------------------
PASS="ono secret phrase"
truncate -s 40M "$work/fat.img"
mkfs.fat -F 32 -s 1 -n ONOVOL_FAT --invariant "$work/fat.img" >/dev/null
printf 'encrypted volume ok\r\n' > "$work/onotest.txt"
mcopy -i "$work/fat.img" "$work/onotest.txt" ::/ONOTEST.TXT
printf 'not yet written....\r\n' > "$work/onowrite.txt"
mcopy -i "$work/fat.img" "$work/onowrite.txt" ::/ONOWRITE.TXT
printf '%s\n' "$PASS" > "$work/pass.txt"
"$ONOVOL" keyfile "$work/usb.key"
# Argon2id at the minimum the format accepts (64 MiB, 1 pass): QEMU without
# KVM is slow, and the cost is not what this test is about.
"$ONOVOL" format "$work/vol.img" --data "$work/fat.img" --label "FDE TEST" --argon2 65536,1,1 \
    --passphrase-file "$work/pass.txt" --keyfile "$work/usb.key" \
    --recovery-code-out "$work/code.txt" >/dev/null 2>&1
volid="$("$ONOVOL" info "$work/vol.img" | awk '/volume id/ { print toupper($3) }')"
vol_sectors=$(( $(stat -c %s "$work/vol.img") / 512 ))
disk_mib=$(( vol_sectors / 2048 + 4 ))

make_disk() {
    truncate -s "${disk_mib}M" "$1"
    dd if="$work/vol.img" of="$1" bs=512 seek=2048 conv=notrunc status=none
    python3 -I - "$1" "$vol_sectors" <<'PY'
import struct, sys
mbr = bytearray(512)
# One partition, type 0xDA ("non-file-system data"): what is inside is an
# ONOVOL volume, recognised by its header, not by the type.
mbr[446:462] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0xDA, b'\xfe\xff\xff', 2048, int(sys.argv[2]))
mbr[510:512] = b'\x55\xaa'
with open(sys.argv[1], 'r+b') as f:
    f.seek(0); f.write(mbr)
PY
}

# "USB stick": a FAT disk with the key file.
truncate -s 16M "$work/usb.img"
mkfs.fat -F 16 -s 1 -n ONOKEYS --invariant "$work/usb.img" >/dev/null
mmd -i "$work/usb.img" ::/ONOOS ::/ONOOS/KEYS
mcopy -i "$work/usb.img" "$work/usb.key" "::/ONOOS/KEYS/$volid.KEY"

# --- boots -----------------------------------------------------------------
accel=tcg; [ -w /dev/kvm ] && accel=kvm
failures=0

# keys_for TEXT: QEMU sendkey names for lower-case letters, digits, space, '-'.
keys_for() {
    local t="$1" out="" c
    for ((i = 0; i < ${#t}; i++)); do
        c="${t:i:1}"
        case "$c" in
            ' ') out="$out spc" ;;
            '-') out="$out minus" ;;
            *) out="$out $(tr 'A-Z' 'a-z' <<< "$c")" ;;
        esac
    done
    echo "$out"
}

send_keys() {   # socket keys...
    python3 -I - "$@" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(2)
time.sleep(0.3)
try: s.recv(65536)
except OSError: pass
for k in sys.argv[2:]:
    s.sendall(("sendkey %s\n" % k).encode()); time.sleep(0.12)
time.sleep(0.5)
PY
}

LAST_LOG=
# run NAME KEYS-AFTER-PROMPT [extra qemu args...]
run() {
    local name="$1" keys="$2"; shift 2
    local log="$work/$name.log" disk="$work/disk-$name.img"
    make_disk "$disk"
    cp "$OVMF_VARS" "$work/vars-$name.fd"
    : > "$log"
    "$QEMU" -machine "q35,accel=$accel" -cpu max -m 1G -display none -serial "file:$log" -no-reboot -net none \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
        -drive "if=pflash,format=raw,unit=1,file=$work/vars-$name.fd" \
        -drive "file=$ISO,media=cdrom,if=none,id=cd0,readonly=on" -device ide-cd,drive=cd0,bus=ide.0,bootindex=0 \
        -drive "file=$disk,format=raw,if=none,id=hd0" -device ide-hd,drive=hd0,bus=ide.1 \
        -monitor "unix:$work/mon-$name.sock,server,nowait" "$@" &
    qemu_pid=$!
    # KEYS are typed at every new passphrase prompt (one attempt each).
    local sent=0 prompts
    for _ in $(seq 1 "$TIMEOUT"); do
        prompts=$(grep -ac "Passphrase (F2" "$log" || true)
        if [ -n "$keys" ] && [ "$prompts" -gt "$sent" ]; then
            sleep 1
            send_keys "$work/mon-$name.sock" $keys
            sent=$prompts
        fi
        grep -aq "OnoOS: boot complete\|\*\*\* OnoOS STOP" "$log" && break
        kill -0 "$qemu_pid" 2>/dev/null || break
        sleep 1
    done
    sleep 1
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
    qemu_pid=
    tr -d '\r' < "$log" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' > "$log.txt"
    LAST_LOG="$log.txt"
    [ -n "${FDE_TEST_LOGS:-}" ] && cp "$log.txt" "$FDE_TEST_LOGS/fde-test-$name-serial.log"
    LAST_DISK="$disk"
}

expect() {
    if grep -aqF -- "$1" "$LAST_LOG"; then
        echo "fde-test: ok      $1"
    else
        echo "fde-test: MISSING $1" >&2
        failures=$((failures + 1))
    fi
}

# The image after boot: plaintext of the written file not on disk, and the
# volume still decrypts to a FAT holding it.
check_written() {
    local name="$1"
    dd if="$LAST_DISK" of="$work/after-$name.img" bs=512 skip=2048 count="$vol_sectors" status=none
    if grep -aq "encrypted write ok" "$LAST_DISK"; then
        echo "fde-test: MISSING $name: written plaintext found on the disk" >&2
        failures=$((failures + 1)); return
    fi
    "$ONOVOL" unlock "$work/after-$name.img" --keyfile "$work/usb.key" --decrypt-to "$work/plain-$name.img" >/dev/null
    if mtype -i "$work/plain-$name.img" ::/ONOWRITE.TXT | grep -q "encrypted write ok"; then
        echo "fde-test: ok      $name: ONOWRITE.TXT written through XTS-AES-256 (ciphertext on disk)"
    else
        echo "fde-test: MISSING $name: ONOWRITE.TXT not updated" >&2
        failures=$((failures + 1))
    fi
}

run keyfile "" -drive "file=$work/usb.img,format=raw,if=none,id=usb0" -device ide-hd,drive=usb0,bus=ide.2
expect "unlocked with the key file"
expect 'encrypted volume "FDE TEST" unlocked as \Device\OnoVol1'
expect '\Device\OnoVol1\ONOTEST.TXT (21 bytes): encrypted volume ok'
expect '\Device\OnoVol1\ONOWRITE.TXT: write ok'
expect "OnoOS: boot complete"
check_written keyfile

run passphrase "$(keys_for "$PASS") ret"
expect "unlocked"
expect '\Device\OnoVol1\ONOTEST.TXT (21 bytes): encrypted volume ok'
expect "OnoOS: boot complete"

code="$(tr -d '\n' < "$work/code.txt")"
run recovery "f2 $(keys_for "$code") ret"
expect "Recovery code:"
expect '\Device\OnoVol1\ONOTEST.TXT (21 bytes): encrypted volume ok'
expect "OnoOS: boot complete"

w="$(keys_for "wrong") ret"
run wrong "$w"
expect "wrong passphrase, key file or recovery key"
expect "left locked"
expect "encrypted volume, locked (no key from the loader)"
expect "OnoOS: boot complete"
if grep -aq 'OnoVol1' "$LAST_LOG"; then
    echo "fde-test: MISSING wrong: the volume must stay locked" >&2
    failures=$((failures + 1))
fi

# --- encrypted SYSTEM volume ------------------------------------------------
# The EFI system partition keeps only the signed shim and loader; the kernel,
# the boot files and the drivers are inside an ONOVOL partition. The loader
# unlocks it (passphrase, after showing the boot fingerprint), reads the
# kernel through the firmware's FAT driver on the decrypted view, and records
# the kernel's security version in the volume header.
xorriso -osirrox on -indev "$ISO" -extract /efiboot.img "$work/sys-esp.img" >/dev/null 2>&1
chmod u+w "$work/sys-esp.img"
mkdir -p "$work/sysfiles"
mcopy -s -i "$work/sys-esp.img" ::/ONOOS/SYSTEM "$work/sysfiles/"
mdeltree -i "$work/sys-esp.img" ::/ONOOS/SYSTEM
truncate -s 40M "$work/sysfat.img"
mkfs.fat -F 32 -s 1 -n ONOSYSTEM --invariant "$work/sysfat.img" >/dev/null
mmd -i "$work/sysfat.img" ::/ONOOS
mcopy -s -i "$work/sysfat.img" "$work/sysfiles/SYSTEM" ::/ONOOS/
# The sandbox boot test (ONOSBTST.EXE) probes \WARNING.TXT at the volume root
# to check that it is refused, as on the ISO.
xorriso -osirrox on -indev "$ISO" -extract /WARNING.txt "$work/warning.txt" >/dev/null 2>&1 ||
    printf 'VM/test build\r\n' > "$work/warning.txt"
mcopy -i "$work/sysfat.img" "$work/warning.txt" ::/WARNING.TXT
"$ONOVOL" format "$work/sysvol.img" --data "$work/sysfat.img" --label "ONOOS SYSTEM" --argon2 65536,1,1 \
    --passphrase-file "$work/pass.txt" >/dev/null 2>&1
esp_sectors=$(( $(stat -c %s "$work/sys-esp.img") / 512 ))
sys_sectors=$(( $(stat -c %s "$work/sysvol.img") / 512 ))
sys_start=$(( 2048 + (esp_sectors + 2047) / 2048 * 2048 ))
truncate -s $(( (sys_start + sys_sectors) / 2048 + 2 ))M "$work/sysdisk.img"
dd if="$work/sys-esp.img" of="$work/sysdisk.img" bs=512 seek=2048 conv=notrunc status=none
dd if="$work/sysvol.img" of="$work/sysdisk.img" bs=512 seek="$sys_start" conv=notrunc status=none
python3 -I - "$work/sysdisk.img" "$esp_sectors" "$sys_start" "$sys_sectors" <<'PY'
import struct, sys
mbr = bytearray(512)
esp, start, size = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
mbr[446:462] = struct.pack('<B3sB3sII', 0x80, b'\xfe\xff\xff', 0xEF, b'\xfe\xff\xff', 2048, esp)
mbr[462:478] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0xDA, b'\xfe\xff\xff', start, size)
mbr[510:512] = b'\x55\xaa'
with open(sys.argv[1], 'r+b') as f:
    f.seek(0); f.write(mbr)
PY
log="$work/system.log"
cp "$OVMF_VARS" "$work/vars-system.fd"
: > "$log"
"$QEMU" -machine "q35,accel=$accel" -cpu max -m 1G -display none -serial "file:$log" -no-reboot -net none \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,unit=1,file=$work/vars-system.fd" \
    -drive "file=$work/sysdisk.img,format=raw,if=none,id=hd0" -device ide-hd,drive=hd0,bus=ide.0,bootindex=0 \
    -monitor "unix:$work/mon-system.sock,server,nowait" &
qemu_pid=$!
sent=0
for _ in $(seq 1 "$TIMEOUT"); do
    if [ "$sent" = 0 ] && grep -aq "Passphrase (F2" "$log"; then
        sleep 1; send_keys "$work/mon-system.sock" $(keys_for "$PASS") ret; sent=1
    fi
    grep -aq "OnoOS: boot complete\|\*\*\* OnoOS STOP" "$log" && break
    kill -0 "$qemu_pid" 2>/dev/null || break
    sleep 1
done
sleep 1
kill "$qemu_pid" 2>/dev/null || true
wait "$qemu_pid" 2>/dev/null || true
qemu_pid=
tr -d '\r' < "$log" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' > "$log.txt"
LAST_LOG="$log.txt"
[ -n "${FDE_TEST_LOGS:-}" ] && cp "$log.txt" "$FDE_TEST_LOGS/fde-test-system-serial.log"
expect "Boot fingerprint: "
expect "system volume: the kernel will be loaded from it"
expect "system on an encrypted volume"
expect 'io: boot volume is \Device\OnoVol'
expect "svn 1  ONOTEST.SYS"
expect "OnoOS: boot complete"
dd if="$work/sysdisk.img" of="$work/sysvol-after.img" bs=512 skip="$sys_start" count="$sys_sectors" status=none
if "$ONOVOL" info "$work/sysvol-after.img" | grep -q "minimum SVN  loader 0, kernel 1, driver 1"; then
    echo "fde-test: ok      system volume header records the kernel's security version"
else
    echo "fde-test: MISSING anti-rollback minimum in the system volume header" >&2
    "$ONOVOL" info "$work/sysvol-after.img" >&2 || true
    failures=$((failures + 1))
fi
if grep -aq "ONOKRNL" "$work/sysvol-after.img"; then
    echo "fde-test: MISSING system files are visible in plaintext on the disk" >&2
    failures=$((failures + 1))
else
    echo "fde-test: ok      no system file name in plaintext on the disk"
fi

if [ "$failures" -eq 0 ]; then
    echo "fde-test: PASS"
else
    echo "fde-test: FAIL ($failures)" >&2
    exit 1
fi
