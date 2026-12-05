<!--
SPDX-FileCopyrightText: 2026 OnoOS contributors
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Disk encryption without a TPM

OnoOS encrypts volumes with XTS-AES-256 and unlocks them in the loader,
before the kernel starts. There is no TPM involved: OnoOS does not depend on
one, and a TPM that releases the key to whatever boots (the "transparent"
mode of other systems) protects mostly against an attacker who does not
bother to wait for the machine to boot. Instead the key comes from something
the user **knows** (a passphrase), **has** (a key file on a USB stick), or
**both**, and a **recovery code** covers the day either is lost.

Code: format `include/onoos/volcrypt.h`, library `kernel/crypto/crvol.c`,
loader `boot/uefi/volunlock.c`, kernel layer `kernel/io/volcrypt.c`, host
tool `tools/onovol`. Algorithms: [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md). Boot
chain: [SECURE-BOOT.md](SECURE-BOOT.md).

## Where is the key, then?

Nowhere on the disk in usable form. The data is encrypted under a random
512-bit **master key** (two AES-256 keys for XTS). The volume header holds
up to six **key slots**; each one is the master key wrapped (AES-256 key
wrap, RFC 3394) under a key-encryption key that only one credential can
rebuild:

| Slot | Key-encryption key | Typical use |
| --- | --- | --- |
| passphrase | Argon2id(passphrase, salt), 256 MiB, 4 passes by default (RFC 9106) | everyday unlock |
| key file | HKDF-SHA-512(SHA-512(file), salt) | USB stick, server unattended boot |
| passphrase + key file | Argon2id with the key file as the RFC 9106 secret input | two factors: stealing the stick or watching the passphrase is not enough |
| recovery | X25519MLKEM1024 decapsulation, then HKDF-SHA-512 | forgotten passphrase, lost stick |

Changing a passphrase rewrites one slot; the data is never re-encrypted.
Removing a slot wipes it (the tool refuses to remove the last one).

### The recovery code, and why ML-KEM

`onovol format ... --recovery-code-out FILE` draws 256 random bits and
prints them as a code of 9 groups of 6 characters (Crockford base 32, with a
10-bit check that catches typos):

```
8S279B-2QG5ZS-6VMQ36-7YDG1H-SDZPQD-P3J90Z-R6D5BS-VHCMSJ-VBQ0ZC
```

The code is the seed of a **hybrid X25519 + ML-KEM-1024 key pair**. The slot
holds a ciphertext encapsulated to the public key; typing the code rebuilds
the secret key, which decapsulates the shared secret that unwraps the master
key. Case and O/0, I/L/1 confusions are forgiven at the prompt.

Using a key encapsulation instead of "Argon2id of the code" buys one thing
that matters: **the recovery slot can be created from the public key
alone**. An administrator can run `onovol recovery-keygen` once, keep the
code in a safe, and hand out only the public key: every machine can then add
a recovery slot for it (`--recovery-public`), including when a user changes
their passphrase or the volume is re-keyed, without the administrator being
there and without the secret ever touching those machines (escrow). ML-KEM-
1024 (category 5, matching AES-256) protects those slots against "store now,
decrypt later" by a future quantum computer; X25519 keeps them safe if
ML-KEM were ever broken. Both must be broken to open the slot.

## The volume format (ONOVOL v1)

```
offset 0        header copy 0 (32 KiB): 256-byte header, 6 slots of 4 KiB,
                HMAC-SHA-512 over everything before it (last 64 bytes)
offset 32 KiB   header copy 1 (identical backup)
offset 1 MiB    data: XTS-AES-256, one data unit per sector (512 or 4096
                bytes), tweak = sector index from the start of the data
```

- Every algorithm is named by an `ONO_ALG_*` id in the header (cipher, MAC,
  KDF hash, each slot's KDF and wrap): a later version can switch any of
  them (crypto agility) and an old loader refuses what it does not know.
- The header MAC key is derived from the master key, so changing a slot, an
  Argon2id parameter, the data offset or the label without the master key is
  detected at unlock (`CRVOL_HEADER_TAMPERED`). A damaged primary copy falls
  back to the backup; if both are modified, the volume is refused.
- The Argon2id cost read from a header is bounded (64 MiB to 2 GiB, at most
  64 passes and 8 lanes) before anything is allocated: a hostile disk cannot
  make the loader exhaust memory.
- Volumes are recognised by their header, not by the partition type (the
  test disk uses MBR type 0xDA, "non-file-system data").

## Boot flow

1. The shim verifies the loader (SECURE-BOOT.md); the loader verifies the
   kernel. A loader that would leak keys cannot be substituted.
2. The loader connects every controller, then reads the first 64 KiB of every
   disk and partition the firmware exposes. For each ONOVOL volume:
   - it looks for `\ONOOS\KEYS\<volume id>.KEY` on every FAT volume the
     firmware can read (a USB stick); a matching key file slot unlocks it;
   - otherwise it asks for the passphrase (three attempts, one more second
     each; with the key file present, two-factor slots are tried as well).
     **F2** switches to the recovery code, **Esc** leaves the volume locked.
3. The unlocked master keys go to the kernel in the loader block
   (`LB_VOLUME_KEY`, version 3). Passphrases, key file digests and recovery
   secret keys are wiped in the loader as soon as they have been used.
4. The kernel copies the keys and wipes the loader's copy, checks each one
   against the header MAC of its volume, and stacks a `\Device\OnoVolN`
   device on the partition: reads are decrypted, writes encrypted through a
   bounce buffer (the caller's buffer keeps its plaintext). The raw master
   key is wiped once the XTS key schedule exists in non-paged pool; keys that
   matched no volume are wiped too. The encrypted partition itself is never
   mounted.

A volume left locked does not stop the boot; the system just does not see
it.

## Encrypted system volume

The EFI system partition must stay readable by the firmware, so it holds only
the signed shim and loader (`\EFI\BOOT\BOOTX64.EFI`, `\EFI\ONOOS\ONOLDR.EFI`).
Everything else (kernel, boot files, drivers, user-mode programs) can live in
an ONOVOL partition:

1. Before asking for anything, the loader prints the **boot fingerprint**
   (MEASURED-BOOT.md): if it is not the one the user knows, the boot chain is
   not the expected one and the passphrase should not be typed.
2. After unlocking, the loader publishes a read-only, decrypting
   `EFI_BLOCK_IO_PROTOCOL` on a new handle (sector `n` of the view = data
   sector `n` decrypted with XTS-AES-256) and lets the firmware connect its
   FAT driver to it. If that file system holds `\ONOOS\SYSTEM\ONOKRNL.EXE`,
   the kernel and every boot file are read from it (and verified as usual);
   the ESP's own `\ONOOS\SYSTEM` is then ignored, so a file planted there
   has no effect. Writes through the view are refused.
3. The loader block carries `LB_BOOT_SYSTEM_VOLUME` and the volume id; the
   kernel stacks `\Device\OnoVolN` as for any volume and picks it as the
   boot volume because its `ONOKRNL.EXE` matches the loaded kernel.
4. The volume header also stores the anti-rollback minimum security versions
   (`MinLoaderSvn`, `MinKernelSvn`, `MinDriverSvn`, covered by the header
   MAC): the loader raises them after a successful boot of a newer release
   and re-seals both header copies. A disk moved to another machine keeps
   its rollback protection.

Installing a system this way is done with host tools for now (see
`tools/fde-test.sh`, case `system`); an installer is future work.

## Using onovol

```sh
onovol keyfile /media/usb/ONOOS/KEYS/new.key          # 64 random bytes
onovol format part.img --data fat.img --label DATA \
       --passphrase-prompt --keyfile usb.key --recovery-code-out code.txt
onovol info part.img
onovol unlock part.img --passphrase-prompt --decrypt-to plain.img
onovol add-slot part.img --keyfile usb.key --new-passphrase-prompt
onovol add-slot part.img --keyfile usb.key --new-recovery-public escrow.pub
onovol remove-slot part.img 0 --recovery-code-prompt
onovol recovery-keygen escrow-code.txt escrow.pub    # administrator, once
```

The key file must then be copied to `\ONOOS\KEYS\<volume id>.KEY` (the id is
printed by `onovol info`) on the stick. `format` warns when no recovery slot
was requested.

## Side channels and limits

- AES runs on AES-NI, or without it on the constant-time bit-sliced
  implementation (no table lookups that leak through the cache; about 10x
  slower, enough for a system disk on old processors). Argon2id, HKDF, HMAC and ML-KEM are constant time with
  respect to secrets; MAC tags are compared in constant time.
- XTS gives confidentiality, not integrity, for the data: like every
  sector-level disk encryption without extra space, an attacker who can
  write the disk can replace a sector with an older version of the same
  sector, or corrupt it (to random-looking plaintext). File-level
  authenticated encryption on top is a separate project.
- Keys are in RAM while the volume is in use (cold-boot and DMA attacks);
  IOMMU (DMA protection) and wiping on shutdown/suspend are on the roadmap.
- An attacker who modifies the loader can capture the passphrase: that is
  what Secure Boot (mandatory in releases) and the signed shim prevent.

## Tests

| Test | What it checks |
| --- | --- |
| `tools/crypto-test.sh` | every slot type, wrong credentials, two-factor without the file, recovery code typed with typos/case changes, tampered primary (backup used) and both copies (refused), hostile Argon2id cost, slot removal, XTS round trip |
| `tools/fuzz-host.sh` (`fuzz_volhdr`) | header parser and unlock on mutated headers: a modified copy is never accepted, a wrong key never returned |
| `tools/fde-test.sh BUILD` | boots with the key file on a second disk, the passphrase typed at the prompt, the recovery code (F2), and three wrong passphrases (volume stays locked, boot continues); the kernel reads a file through `\Device\OnoVol1` and writes another, which is then found encrypted on the image and readable after `onovol unlock`; case `system`: no ISO, the ESP holds only shim + loader, the kernel and drivers are read from an encrypted system volume after the boot fingerprint and the passphrase, nothing of the system is visible in plaintext on the disk, the header records the kernel's security version |
