# Code integrity: mandatory signatures for the kernel and drivers

OnoOS runs no kernel-mode code that is not signed by a key it trusts. The UEFI
loader checks the kernel (`ONOKRNL.EXE`) before it starts it, and the kernel
checks every driver image (`.sys`) before any byte of it becomes executable.
This document describes the policy, the signature format, the build and the
signing workflow.

## Why

Kernel code has full control of the machine. Rootkits, ransomware that disables
protections, and "bring your own vulnerable driver" attacks all start by
getting their code (or a buggy signed driver) into the kernel. Requiring a
signature on every kernel-mode image, with a block list for signed but
vulnerable drivers, closes that door. The cost is one SHA-256 and one SHA-512
pass, one Ed25519 and one ML-DSA-65 verification per image at load time (about
a millisecond for a typical driver on real hardware), and nothing at all
afterwards.

Since 2026-12-05 every signature is **hybrid**: a classical Ed25519 signature
*and* a post-quantum ML-DSA-65 signature (FIPS 204), both required. A
quantum computer able to forge Ed25519 still cannot forge ML-DSA, and a
future weakness found in ML-DSA (a young algorithm) still leaves Ed25519.
The format is crypto-agile (algorithm identifiers, [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md)),
so moving to ML-DSA-87, SLH-DSA or another algorithm needs no format change.

## Provenance (clean room)

Written from public specifications only:

- SHA-256 / SHA-512: NIST FIPS 180-4. The round constants were generated from
  their definition (fractional parts of roots of primes), not copied.
- Ed25519: IETF RFC 8032. Curve constants were computed from their definitions
  in section 5.1. The RFC 8032 test vectors (section 7.1) pass, and signatures
  made by `onosign` verify with OpenSSL.
- PE/COFF layout and the attribute certificate table (`WIN_CERTIFICATE`):
  the public Microsoft "PE Format" specification; the GUID-tagged certificate
  type (`WIN_CERT_TYPE_EFI_GUID`) is from the public UEFI specification.

No code was taken from any other implementation for these parts. ML-DSA
(FIPS 204) is the vendored mldsa-native library (third-party, MIT option,
[LICENSING.md](LICENSING.md#6-third-party-material)), used through the OnoOS
crypto provider ([CRYPTOGRAPHY.md](CRYPTOGRAPHY.md)).

## Policy

Fixed at build time. There is no boot option, registry value or command that
turns enforcement off: an attacker who can change the boot configuration cannot
use that to load an unsigned driver.

| Image | Checked by | Required usage | Refused when |
|---|---|---|---|
| `ONOLDR.EFI` (loader) | boot shim `BOOTX64.EFI` (`boot/uefi/shim.c`), itself checked by the firmware under Secure Boot | `bootloader` | unsigned, modified, untrusted signer, wrong usage, classical or post-quantum half missing |
| `ONOKRNL.EXE` | UEFI loader (`boot/uefi/osloader.c`) | `kernel` | unsigned, modified, untrusted signer, wrong usage, classical or post-quantum half missing |
| `*.sys` drivers | kernel (`kernel/mm/sysload.c`, `kernel/ci/ci.c`) | `driver` | the same, plus the block list |

The kernel answers `STATUS_INVALID_IMAGE_HASH` (0xC0000428) for an unsigned,
modified or untrusted image, `STATUS_DRIVER_BLOCKED` (0xC000036C) for an image
on the block list, and `STATUS_INVALID_IMAGE_FORMAT` for a malformed one, as
documented for Windows.

A signature only counts for the usage it was made for, and only if the key is
allowed that usage too: a driver signature cannot be used to start a kernel,
and the kernel's signature does not make it a loadable driver.

### Driver loader hardening

`MmLoadSystemImage` (`kernel/mm/sysload.c`) also refuses any image that:

- is not x86-64 PE32+, native subsystem;
- is not built with `/DYNAMICBASE` and `/NXCOMPAT`;
- has a section that is both writable and executable (W^X);
- has any header, section, relocation or import range outside the file or
  the image (every offset is bounds-checked: the file is untrusted input);
- imports from anything other than the kernel (`ONOKRNL.EXE`; `ntoskrnl.exe`
  and `hal.dll` are accepted as aliases), or a routine the kernel does not
  export (`kernel/onokrnl.def`).

The file is read once into kernel memory; that same copy is verified and then
loaded, so the file cannot change between the check and the use. The image is
copied into fresh read-write, no-execute pages, relocated and linked, and only
then are code pages made read+execute (never writable), read-only data
read-only and the rest no-execute.

### Block list

`CiBlockedImages` in `kernel/ci/ci.c` lists the image digests
(`onosign digest FILE`) of drivers that must never load whatever their
signature: known-vulnerable or malicious drivers. It is empty today. The block
list is checked before the signature.

## Signature format (version 2, hybrid)

Defined in `include/onoos/imagesig.h` (LGPL, usable by third-party tools).
Version 1 (Ed25519 only) is no longer accepted.

A signed image carries, in its attribute certificate table (PE data directory
4), a `WIN_CERTIFICATE` entry of type `WIN_CERT_TYPE_EFI_GUID` (0x0EF1),
revision 0x0200, with GUID `{88ec88c3-a79a-452d-bcdb-e3339d0901b3}`, followed
by a 160-byte header and one record per signature. All integers little-endian.

Header:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `ONOSIGv2` |
| 8 | 2 | header size = 160 |
| 10 | 2 | version = 2 |
| 12 | 4 | usage bits: 1 = kernel, 2 = driver, 4 = boot loader |
| 16 | 2 | digest algorithm (`ONO_ALG_SHA2_512`, `ONO_ALG_SHA2_256` accepted) |
| 18 | 2 | number of records (1..8) |
| 20 | 4 | total size: header + records |
| 24 | 8 | signing time, seconds since 1970 (informational) |
| 32 | 32 | signer id (below) |
| 64 | 16 | algorithm of each record, 8 × 2 bytes, zero after the last |
| 80 | 16 | reserved, zero |
| 96 | 64 | image digest, zero padded |

Record (8-byte aligned, zero padded): algorithm (2), reserved (2), signature
size (4), key id (16: first 16 bytes of SHA-256(algorithm ‖ public key)), then
the signature. Every record signs the 160-byte header with the context string
`OnoOS image signature v2` (the FIPS 204 context for ML-DSA; for Ed25519,
which has none, the signed message is `len ‖ context ‖ header`).

**Signer.** A trusted signer is a *set* of public keys, by default Ed25519 +
ML-DSA-65; its id is SHA-256(`"OnoOS signer v2"` ‖ for each key: algorithm,
size, public key). The verifier finds the signer by id, then requires a valid
record for **every** key of the signer. The header lists the record
algorithms and is itself signed, so removing the post-quantum record (a
downgrade attack) breaks the format or the signatures. `onosign trust-header`
refuses a signer that is not hybrid. Records of algorithms the verifier does
not know are skipped (so a newer signer can add one), but never satisfy a key.

**Image digest**: SHA-512 (by default) of the file up to the certificate
table, leaving out the 4-byte `OptionalHeader.CheckSum` and the 8-byte
certificate table directory entry. The certificate table must be the last
thing in the file, 8-byte aligned, after the headers, so no unsigned bytes can
sit inside or after the image. The block list uses SHA-256 of the same bytes
(`onosign digest`).

**Fault hardening.** Only after every signature verifies is the signed digest
compared with the file (constant time); both conclusions are then checked a
second time, so one skipped instruction cannot turn a refusal into an
acceptance.

Other entries can share the table. Authenticode (PKCS#7) leaves the
certificate table out of its hash too, so an image can carry a vendor's
Authenticode signature and an OnoOS signature at the same time, and both stay
valid (needed for UEFI Secure Boot, see [SECURE-BOOT.md](SECURE-BOOT.md)). An
image may also carry several OnoOS entries (signer rollover): one valid entry
from a trusted signer is enough.

Ed25519 verification is strict RFC 8032 (no malleable `S`, canonical points);
ML-DSA comes from mldsa-native (third_party, see [LICENSING.md](LICENSING.md)).

## Keys and builds

`cmake/signing.cmake` builds the host tool `tools/onosign`, then:

- **Test-signing builds** (default, CI, developers): a throw-away signer
  (Ed25519 + ML-DSA-65 seeds) is generated once in `build/signing/`. The kernel and the loader trust only that
  key and say "TEST-SIGNING build" on screen at every boot. The test ISO ships a
  signed test driver (`ONOTEST.SYS`) and an unsigned copy (`ONOTESTU.SYS`) that
  the boot self-tests expect to be refused.
- **Official builds**: `-DONOOS_SIGNING_KEY=/path/outside/the/tree/onoos.key`.
  The kernel and the loader trust the matching public key, test-signing is off,
  and the test drivers are not shipped unsigned.
- `-DONOOS_EXTRA_TRUSTED_KEYS=a.pub;b.pub` adds more trusted public keys (for
  example a hardware vendor's driver key, or the next release key during a
  rollover).

**Never commit a secret key.** `.gitignore` excludes `*.key`, and CI runs
`tools/check-no-secrets.sh`, which fails if a private key is tracked. Keep the
official key offline (or in a hardware token / CI secret used only by the
release job), and publish only the `.pub` file, for example under `keys/`.

```sh
build/host/onosign keygen onoos-release.key onoos-release.pub   # once, offline (Ed25519 + ML-DSA-65)
build/host/onosign keygen --algs ed25519,ml-dsa-87 root.key root.pub   # stronger, for long-lived keys
build/host/onosign sign --key onoos-release.key --usage driver mydriver.sys
build/host/onosign verify --pub onoos-release.pub --usage driver mydriver.sys
build/host/onosign digest vulnerable.sys     # for the block list
```

## Third-party drivers

A hardware vendor's driver loads on OnoOS when it carries an OnoOS signature
from a key the system trusts. Two routes are planned:

1. **OnoOS-signed**: the vendor submits the driver; after review (and, later,
   automated checks such as fuzzing its IOCTL interface) it is signed with the
   OnoOS driver key. Nothing to install for the user.
2. **Vendor key**: a vendor's own `onosign` public key is added to the trust
   list of the build (`ONOOS_EXTRA_TRUSTED_KEYS`), scoped to the `driver` usage.

Windows drivers signed only with Microsoft Authenticode are **not** accepted
as such: trusting Microsoft's certificate chain would hand the decision of what
runs in the OnoOS kernel to a third party, and would need a PKCS#7/X.509 parser
in the kernel (a large attack surface). When the Windows driver model (WDM)
loader exists, such a driver can be counter-signed with an OnoOS signature after
review; its Authenticode signature stays valid next to it. The driver ABI is not
binary compatible with Windows yet (see `kernel/include/onoos/io.h`).

## Tests

- Boot self-tests (`CiRunSelfTests`, every boot): SHA-256 and Ed25519 known
  answers, malleable `S` refused, the kernel file's signature, the signed test
  driver loaded and mapped W^X, one changed bit detected, a forged signature,
  a forged Ed25519 and a forged ML-DSA signature (each checked on its own), a
  signature downgraded to one algorithm, a stripped signature, a blocked
  driver, a driver signature used for a kernel, and the unsigned driver
  refused through the real load path. The crypto provider's own known-answer
  tests run just before.
- `tools/signing-test.sh BUILD_DIR` (CI): builds ISOs with an unsigned, a
  modified, a foreign-signer, a classical-only and a post-quantum-only kernel,
  and checks that the loader refuses each one; the same for the loader, which
  the boot shim must refuse (also when it is signed for the kernel usage).
- `tools/secureboot-test.sh` (CI): the whole chain under OVMF with UEFI
  Secure Boot enforced (see [SECURE-BOOT.md](SECURE-BOOT.md)).
- `tests/fuzz/fuzz_imgsig.c` (CI, libFuzzer + ASan/UBSan): the verifier on
  arbitrary certificate tables, seeded with a valid hybrid signature
  (`tests/fuzz/corpus/fuzz_imgsig`).

Measured boot and anti-rollback (security version `SecurityVersion` in the
signature header, `onosign --svn`): see [MEASURED-BOOT.md](MEASURED-BOOT.md).

## Not done yet

- `NtLoadDriver` (needs the registry's service keys) with
  `SeLoadDriverPrivilege`; today drivers load only at boot from a fixed list
  (`kernel/io/ioload.c`).
- Driver unload, and a richer kernel export set for real drivers.
- User-mode code signing is deliberately not enforced: it would break running
  any Windows application, which is OnoOS's goal.
