<!--
SPDX-FileCopyrightText: 2026 OnoOS contributors
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Measured boot and anti-rollback without a TPM

OnoOS does not use a TPM (privacy: a TPM gives every machine a permanent,
manufacturer-certified identity, and remote attestation lets third parties
decide which systems a user may run). The two things a TPM is usually used
for at boot are done another way:

| Goal | With a TPM | In OnoOS |
| --- | --- | --- |
| Only trusted code runs | Measured boot + sealed secrets | **Enforced**: mandatory signatures on every stage (SECURE-BOOT.md, CODE-INTEGRITY.md) |
| Old, vulnerable signed code cannot be brought back | Monotonic counters, sealed policy | **Security version numbers** (SVN) in every signature, minimums in a boot-only UEFI variable *and* in the authenticated encrypted-volume header |
| The user can see what booted | PCR values, event log | **Measurement log** (SHA-512 chain, like a PCR) and a short **boot fingerprint** shown before the disk passphrase |
| Disk key released only to the right system | Key sealed to PCRs | The passphrase / key file / recovery code (DISK-ENCRYPTION.md); the fingerprint tells the user whether to type it |

What this cannot do without a TPM: prove to a *remote* party what booted
(attestation). That is deliberate.

## 1. The measurement log

[`include/onoos/measure.h`](../include/onoos/measure.h),
[`lib/crypto/crmeasure.c`](../lib/crypto/crmeasure.c).

Each component is hashed with SHA-512 **before** it runs and recorded as an
event (type, SVN, digest, description). Every event also extends a running
aggregate, exactly like a TPM PCR:

    Aggregate' = SHA-512(Aggregate || Type (32-bit little-endian) || Digest)

The aggregate starts at zero. Events that do not fit the 96-entry log are
still extended into the aggregate (`Dropped` counts them).

| Who | Measures |
| --- | --- |
| Boot shim (`boot/uefi/shim.c`) | Secure Boot state (`SecureBoot`, `SetupMode`); the loader `ONOLDR.EFI` (the digest the signature covers, with its SVN) |
| Loader (`boot/uefi/osloader.c`) | the encrypted system volume id, if any; the kernel (with its SVN); every boot file (`NTDLL.DLL`, `ONOINIT.EXE`, ...); the command line; the anti-rollback minimums in force |
| Kernel (`kernel/ke/measure.c`, `kernel/ci/ci.c`) | every driver it loads, with its SVN |

Hand-over: the shim publishes the log as a UEFI configuration table
(`ONOOS_MEASUREMENT_LOG_GUID`); the loader finds it there (or starts one when
it was started without the shim, e.g. in a test VM without Secure Boot),
extends it, and passes it to the kernel through the loader block (version 4,
`LB_BOOT_MEASURED`). The kernel copies it and prints it on the debug console:

    measure: boot chain measured: 7 events, fingerprint 32BA-160D-D8C8-2ABB, kernel SVN 1, driver SVN minimum 1

### The boot fingerprint

The first 8 bytes of the aggregate, as 4 groups of 4 hex digits. It changes
whenever any measured component, its version, the Secure Boot state, the
command line or the rollback policy changes, and stays the same from one
boot to the next otherwise.

When a passphrase is needed (encrypted volume), the loader prints
`Boot fingerprint: XXXX-XXXX-XXXX-XXXX` **before** the prompt. A user who
notes it once (after installing or updating) can see that the chain that asks
for the passphrase is the expected one. An evil-maid attacker who replaces a
component would have to keep its digest, i.e. break SHA-512 or the
signatures, which are checked anyway.

Limits, said plainly: without a TPM nothing stops the code that runs *after*
a stage from rewriting the log in memory; a malicious loader could print the
expected fingerprint. That is why integrity is enforced by signatures
(a malicious loader cannot be signed) and the fingerprint is a convenience
for the user, not a security boundary on its own.

## 2. Anti-rollback

Mandatory signatures stop *unsigned* code, but not an *old* signed release
with a known vulnerability. Every ONOSIGv2 signature therefore carries a
**security version number** (`SecurityVersion` in
[`include/onoos/imagesig.h`](../include/onoos/imagesig.h), formerly a
reserved zero field, so older images have SVN 0). It is covered by the
signatures. `onosign --svn N` sets it; the build uses the CMake cache
variable `ONOOS_SECURITY_VERSION` (default 1). **Raise it in a release that
fixes a security bug**, not in every release.

The boot chain keeps three minimums (`ONO_ROLLBACK_POLICY`): loader, kernel
and driver SVN. They are stored in two places, and the higher of the two wins:

1. the UEFI variable `OnoOSRollback` (vendor GUID = the measurement log GUID),
   non-volatile and **boot-services only**: after `ExitBootServices` the OS,
   and any malware in it, can neither read nor write it. A variable with the
   runtime-access attribute (planted from the OS) is ignored;
2. the authenticated header of the encrypted system volume (`MinLoaderSvn`,
   `MinKernelSvn`, `MinDriverSvn` in ONOVOL v1, covered by the header MAC):
   it travels with the disk, and resetting the firmware variables (or moving
   the disk to another machine) does not lower it.

Checks:

| Stage | Refuses | Message |
| --- | --- | --- |
| Shim | a loader with SVN < `MinLoaderSvn` | `anti-rollback: refusing an older, possibly vulnerable boot loader` |
| Loader | a kernel with SVN < `MinKernelSvn` (minimums from the variable and the system volume) | `anti-rollback: refusing an older, possibly vulnerable kernel` |
| Kernel | a driver signed with the OnoOS key whose SVN < `MinDriverSvn` (third-party trusted keys have their own versioning) | `STATUS_DRIVER_BLOCKED` |

After the checks pass, the shim raises `MinLoaderSvn` to the loader's SVN
and the loader raises `MinKernelSvn` and `MinDriverSvn` to the kernel's SVN,
in the variable and in both header copies of the system volume (re-sealed
with the master key). Minimums only ever go up.

Trade-off: raising at boot means that once a fixed release has booted, the
previous one cannot be booted any more, even to recover from a regression.
Recovery is a newer release (or the same one), never an older one.

What an attacker can still do: with Secure Boot **off** (or with a firmware
that runs another signed boot manager), code that runs before
`ExitBootServices` can delete the variable; the volume header copy still
holds the minimums for an encrypted system. Secure Boot with the user's own
keys is mandatory in releases (SECURE-BOOT.md).

## 3. Tests

| Test | What it checks |
| --- | --- |
| `tools/smoke-test.sh` | the kernel prints the measurement log (shim, loader, kernel, boot files, drivers) |
| `tools/rollback-test.sh BUILD` | one persistent UEFI variable store: a release re-signed with SVN 5 boots and raises the minimums; the original SVN 1 release is then refused by the shim; an SVN 5 loader with an SVN 1 kernel is refused by the loader; a machine that never saw SVN 5 still boots SVN 1; the fingerprint changes with the release |
| `tools/fde-test.sh BUILD` (case `system`) | the fingerprint is shown before the passphrase; the system volume header records the kernel's SVN |
| `tools/crypto-test.sh` | the log functions are built into the host tests |
