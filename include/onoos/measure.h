// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Measured boot without a TPM (docs/MEASURED-BOOT.md).
//
// Every component of the boot chain is hashed (SHA-512) BEFORE it runs and
// recorded in a measurement log: the boot shim measures the loader, the
// loader measures the kernel, the boot files, the command line, the Secure
// Boot state and the anti-rollback decision, the kernel measures every
// driver it loads. Each event also extends a running aggregate, like a TPM
// PCR:
//
//     Aggregate' = SHA-512(Aggregate || Type (LE32) || Digest)
//
// There is no TPM to keep the aggregate out of reach of later code, so the
// log is not proof for a remote party. It is a record for the user: the boot
// fingerprint (first bytes of the aggregate) is shown before the disk
// passphrase is asked and printed by the kernel, and changes whenever any
// component, its version or the command line changes. Integrity itself is
// enforced by mandatory signatures (secure boot) and anti-rollback.
//
// Hand-over: the shim publishes the log as a UEFI configuration table
// (ONOOS_MEASUREMENT_LOG_GUID); the loader extends it and passes it to the
// kernel through the loader block.

#ifndef ONOOS_MEASURE_H
#define ONOOS_MEASURE_H

#include <stdint.h>

// {4e2f5b6c-8a1d-4f3e-9b7a-2c6d0e1f3a59}, stored like an EFI_GUID.
#define ONOOS_MEASUREMENT_LOG_GUID_INIT \
    { 0x4e2f5b6c, 0x8a1d, 0x4f3e, { 0x9b, 0x7a, 0x2c, 0x6d, 0x0e, 0x1f, 0x3a, 0x59 } }

#define ONO_MEASURE_MAGIC        "ONOMLOG1"
#define ONO_MEASURE_VERSION      1
#define ONO_MEASURE_MAX_EVENTS   96
#define ONO_MEASURE_DESC_LENGTH  48

enum {
    ONO_MEASURE_LOADER = 1,        // ONOLDR.EFI (by the shim)
    ONO_MEASURE_KERNEL = 2,        // ONOKRNL.EXE
    ONO_MEASURE_BOOT_FILE = 3,     // NTDLL.DLL, ONOINIT.EXE, ...
    ONO_MEASURE_DRIVER = 4,        // a .sys loaded by the kernel
    ONO_MEASURE_COMMAND_LINE = 5,  // the kernel command line
    ONO_MEASURE_SECURE_BOOT = 6,   // firmware Secure Boot state (digest of the state byte)
    ONO_MEASURE_ROLLBACK = 7,      // minimum security versions in force (digest of the policy)
    ONO_MEASURE_SYSTEM_VOLUME = 8, // id of the encrypted volume the system was loaded from
};

typedef struct {
    uint32_t Type;                 // ONO_MEASURE_*
    uint32_t SecurityVersion;      // SVN of a signed image, 0 otherwise
    uint8_t  Digest[64];           // SHA-512 of the measured bytes
    char     Description[ONO_MEASURE_DESC_LENGTH];   // ASCII, NUL terminated (file name, ...)
} ONO_MEASUREMENT;

typedef struct {
    char     Magic[8];             // ONO_MEASURE_MAGIC
    uint16_t Version;              // ONO_MEASURE_VERSION
    uint16_t HashAlg;              // ONO_ALG_SHA2_512
    uint32_t Count;                // events used
    uint32_t Dropped;              // events that did not fit (still extended into Aggregate)
    uint32_t Reserved;
    uint8_t  Aggregate[64];        // running SHA-512 chain, starts at zero
    ONO_MEASUREMENT Events[ONO_MEASURE_MAX_EVENTS];
} ONO_MEASUREMENT_LOG;

_Static_assert(sizeof(ONO_MEASUREMENT) == 120, "ONO_MEASUREMENT layout");

// Anti-rollback policy: the lowest security version (SVN) the boot chain
// accepts for each kind of signed image. Stored (1) in a boot-services-only
// UEFI variable "OnoOSRollback" under ONOOS_MEASUREMENT_LOG_GUID, which the
// OS cannot write once ExitBootServices has run, and (2) in the
// authenticated header of the encrypted system volume (ONOVOL). The highest
// of the two wins; both only ever go up.
typedef struct {
    uint32_t Version;              // 1
    uint32_t MinLoaderSvn;
    uint32_t MinKernelSvn;
    uint32_t MinDriverSvn;
} ONO_ROLLBACK_POLICY;

#define ONO_ROLLBACK_VARIABLE L"OnoOSRollback"

#endif
