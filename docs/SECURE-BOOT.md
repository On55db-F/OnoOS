<!--
SPDX-FileCopyrightText: 2026 OnoOS contributors
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Secure boot: from the firmware to the last driver

OnoOS verifies every piece of code that runs before and in the kernel. The
chain starts in the UEFI firmware and ends at the last driver; each link is
checked by the one before it, and no link can be skipped.

```
UEFI firmware  --Authenticode (RSA/ECDSA, keys in db)-->           \EFI\BOOT\BOOTX64.EFI   (boot shim)
boot shim      --ONOSIGv2 Ed25519 + ML-DSA-65, usage bootloader--> \EFI\ONOOS\ONOLDR.EFI   (loader)
loader         --ONOSIGv2 Ed25519 + ML-DSA-65, usage kernel-->     \ONOOS\SYSTEM\ONOKRNL.EXE
kernel         --ONOSIGv2 Ed25519 + ML-DSA-65, usage driver-->     \ONOOS\SYSTEM\DRIVERS\*.SYS
```

The signature format, keys and trust list are described in
[CODE-INTEGRITY.md](CODE-INTEGRITY.md); the cryptography in
[CRYPTOGRAPHY.md](CRYPTOGRAPHY.md).

## Why a shim

UEFI firmware only knows classical signatures. Its `db` and `KEK` variables
hold X.509 certificates (RSA-2048 in practice, sometimes ECDSA), and no
shipping firmware verifies ML-DSA. OnoOS wants post-quantum signatures on
everything it controls, so the firmware check is kept as small as possible:

- The firmware checks one small, rarely changed image, the **shim**
  (`boot/uefi/shim.c`), with its usual Authenticode signature.
- The shim carries the OnoOS trust list (the same one the loader and kernel
  use) and the verifier (`kernel/rtl/imgverify.c`, SHA-512, Ed25519,
  ML-DSA-65). It checks the loader's hybrid signature, then maps and starts
  it.
- From there on, every check is hybrid. The firmware link stays classical
  (RSA) because the firmware offers nothing else: an attacker able to forge
  RSA signatures (a large quantum computer) could replace the shim itself,
  and no software above the firmware can prevent that. What the design
  guarantees is that this is the *only* classical link, that it is a small
  image that is easy to audit and rarely signed, and that the shim can
  verify ML-DSA (or LMS/XMSS) as soon as firmware can check the shim with
  them, with no change to the rest of the chain.

The shim does **not** use the firmware's `LoadImage` for the loader. Under
Secure Boot the firmware would refuse an image without a db signature, and
asking it to make an exception (the "security protocol override" approach)
has been the source of several bypasses in other shims. Instead the shim:

1. reads `\EFI\ONOOS\ONOLDR.EFI` once into memory;
2. verifies that buffer (`RtlImageSignatureVerify`, usage `bootloader`):
   every key of the signer must match, the classical and post-quantum halves
   are both required, and a signature made for the kernel or a driver is
   refused;
3. maps the **same buffer** with its own PE loader (strict bounds checks on
   headers, sections and relocation blocks; only `DIR64` relocations); the
   file is never read twice, so there is no window to swap it;
4. jumps to the loader with the shim's own image handle, so the loader sees
   the same boot device and command line.

## Policy

The shim reads the firmware variables `SecureBoot` and `SetupMode`:

| Firmware state | Shim signed for the firmware (release) | Unsigned shim (test build) |
| --- | --- | --- |
| Secure Boot enforced | boots; prints "Secure Boot: on" | cannot happen: the firmware refuses it |
| Secure Boot off or setup mode | **refuses to start** | boots with a warning |

The behaviour is the CMake option `ONOOS_REQUIRE_SECURE_BOOT`. It is `ON` by
default as soon as the shim is signed for the firmware
(`ONOOS_SECURE_BOOT_KEY` / `ONOOS_SECURE_BOOT_CERT`), so a release can never
be started on a machine whose Secure Boot was switched off. Test builds for
virtual machines (the ISOs CI publishes) leave it off and say so on screen.

Whatever the firmware state, the shim, loader and kernel checks are always
on: there is no switch, boot option or registry value that disables them.

## Building a Secure Boot release

```sh
# 1. OnoOS signing key (hybrid Ed25519 + ML-DSA-65), outside the tree:
build/host/onosign keygen /secure/onoos-release.key /secure/onoos-release.pub

# 2. UEFI db key and certificate (RSA-2048, what firmware accepts):
openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -subj "/CN=OnoOS Secure Boot db/" \
    -keyout /secure/onoos-db.key -out /secure/onoos-db.crt

# 3. Build: the shim is Authenticode-signed with sbsign after linking.
cmake -S . -B build -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-x86_64-onoos.cmake \
      -DONOOS_SIGNING_KEY=/secure/onoos-release.key \
      -DONOOS_SECURE_BOOT_KEY=/secure/onoos-db.key \
      -DONOOS_SECURE_BOOT_CERT=/secure/onoos-db.crt
cmake --build build --target iso
```

Keys never go into the repository (`tools/check-no-secrets.sh` enforces it).
The users then enroll `onoos-db.crt` in their firmware's `db` (firmware setup
menu, "custom keys" / "enroll from file"; for virtual machines,
`virt-fw-vars --add-db`). Microsoft's third-party UEFI CA is not used: it
would make the chain depend on a key OnoOS does not control, and its signing
service requires review of every shim build.

## Revocation and updates

- **Shim**: revoked through the firmware's `dbx` (hash of the old shim) or by
  replacing the db certificate. Because it changes rarely, this is rare.
- **Loader, kernel, drivers**: signed with the OnoOS key only; a new version
  needs no firmware change. Known bad signed images go in the block list
  (`CiBlockedImages`, kernel/ci/ci.c); a compromised signer is removed from
  the trust list in the next shim/loader/kernel build.
- **Algorithms**: every signature record carries its algorithm id
  (`include/onoos/cryptalg.h`). Ids for LMS and XMSS (stateful hash-based
  signatures, SP 800-208, for firmware and the shim's own updates) are
  reserved.

## Tests

| Test | What it checks |
| --- | --- |
| `tools/signing-test.sh BUILD` | the shim refuses an unsigned, modified, foreign, classical-only or wrong-usage (kernel) loader; the loader refuses the same for the kernel (10 cases) |
| `tools/secureboot-test.sh BUILD` | OVMF with Secure Boot enforced and throw-away PK/KEK/db enrolled: the signed shim boots the system and sees Secure Boot on; an unsigned shim is refused by the firmware ("Access Denied"); a tampered loader is refused by the signed shim |
| `crtest.c`, `CiRunSelfTests` | known-answer tests of every algorithm and of the verifier at each boot |

Both scripts run in CI. `secureboot-test.sh` needs `sbsigntool`, `openssl`,
`virt-firmware` (`pip install virt-firmware`) and an OVMF build with Secure
Boot and SMM (`OVMF_CODE_4M.secboot.fd`, Debian/Ubuntu package `ovmf`).

## Measured boot and anti-rollback

The shim measures the Secure Boot state and the loader into a measurement
log and refuses a loader whose security version is below the stored minimum;
the loader does the same for the kernel. See [MEASURED-BOOT.md](MEASURED-BOOT.md).
Disk encryption unlock, including an encrypted system volume, is done by the
loader: [DISK-ENCRYPTION.md](DISK-ENCRYPTION.md).

## Not done yet

- Signing firmware-grade keys with LMS/XMSS (verification exists in the
  provider; a stateful signing key store does not).
