// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoOS image signatures (code integrity), format version 2: crypto-agile and
// hybrid (classical + post-quantum).
//
// A signed PE32+ image carries, in its attribute certificate table (data
// directory 4, "Certificate Table", as described by the public Microsoft
// "PE Format" specification), one WIN_CERTIFICATE entry of type
// WIN_CERT_TYPE_EFI_GUID whose GUID is ONOOS_IMAGE_SIGNATURE_GUID, followed
// by an ONOOS_IMAGE_SIGNATURE_HEADER and SignatureCount signature records.
// Other entries (for example an Authenticode PKCS#7 signature from another
// vendor, needed for UEFI Secure Boot) may sit next to it: both formats leave
// the certificate table out of the hashed bytes, so dual-signed images stay
// valid for both.
//
// The image digest (DigestAlg, SHA-512 by default) covers the file up to the
// certificate table, minus the OptionalHeader.CheckSum field and the
// certificate table data directory entry. The certificate table must be the
// last thing in the file and start on an 8-byte boundary.
//
// Every record signs the whole header (which holds the digest, the usage,
// the signer and the list of algorithms) with the context string
// ONOOS_IMAGE_SIGNATURE_CONTEXT. A signer is a SET of keys of different
// algorithms (by default Ed25519 + ML-DSA-65); the verifier requires a valid
// record for EVERY key of the signer, so an attacker must break both the
// classical and the post-quantum algorithm. Algorithms are named by the
// identifiers of <onoos/cryptalg.h>: a new algorithm needs no format change.
//
// All integers are little-endian. See docs/CODE-INTEGRITY.md. This header is
// LGPL so that third-party signing tools can use it.

#ifndef ONOOS_IMAGESIG_H
#define ONOOS_IMAGESIG_H

#include <stdint.h>

#define PE_DIR_SECURITY 4

#define WIN_CERT_REVISION_2_0           0x0200
#define WIN_CERT_TYPE_PKCS_SIGNED_DATA  0x0002    // Authenticode
#define WIN_CERT_TYPE_EFI_GUID          0x0EF1    // GUID-tagged data

typedef struct {
    uint32_t Length;            // whole entry, header included (entries are 8-byte aligned)
    uint16_t Revision;          // WIN_CERT_REVISION_2_0
    uint16_t CertificateType;   // WIN_CERT_TYPE_*
} WIN_CERTIFICATE_HEADER;

// {88ec88c3-a79a-452d-bcdb-e3339d0901b3}, stored like an EFI_GUID.
#define ONOOS_IMAGE_SIGNATURE_GUID_BYTES \
    0xc3, 0x88, 0xec, 0x88, 0x9a, 0xa7, 0x2d, 0x45, 0xbc, 0xdb, 0xe3, 0x33, 0x9d, 0x09, 0x01, 0xb3

#define ONOOS_IMAGE_SIGNATURE_MAGIC   "ONOSIGv2"   // 8 bytes, no terminator stored
#define ONOOS_IMAGE_SIGNATURE_VERSION 2
#define ONOOS_IMAGE_SIGNATURE_CONTEXT "OnoOS image signature v2"   // signature context, 24 bytes

#define ONOSIG_USAGE_KERNEL      0x00000001u   // ONOKRNL.EXE, checked by the boot loader
#define ONOSIG_USAGE_DRIVER      0x00000002u   // kernel-mode driver (.sys), checked by the kernel
#define ONOSIG_USAGE_BOOTLOADER  0x00000004u   // ONOLDR.EFI, checked by the boot shim
#define ONOSIG_USAGE_ALL         0x00000007u

#define ONOSIG_MAX_RECORDS 8                    // signatures per image

typedef struct {
    uint8_t  Magic[8];          // ONOOS_IMAGE_SIGNATURE_MAGIC
    uint16_t HeaderSize;        // sizeof(ONOOS_IMAGE_SIGNATURE_HEADER)
    uint16_t Version;           // ONOOS_IMAGE_SIGNATURE_VERSION
    uint32_t Usage;             // ONOSIG_USAGE_*
    uint16_t DigestAlg;         // ONO_ALG_SHA2_512 (ONO_ALG_SHA2_256 accepted)
    uint16_t SignatureCount;    // records that follow, 1..ONOSIG_MAX_RECORDS
    uint32_t TotalSize;         // header + all records (padded), = certificate data size
    uint64_t SigningTime;       // seconds since 1970-01-01 UTC, informational only
    uint8_t  SignerId[32];      // SHA-256 of the signer's key set (docs/CODE-INTEGRITY.md)
    uint16_t Algorithms[ONOSIG_MAX_RECORDS];   // algorithm of each record, in order; 0 after
    uint32_t SecurityVersion;   // anti-rollback: security version number (SVN) of this image,
                                // compared by the verifier with a stored minimum (docs/MEASURED-BOOT.md)
    uint8_t  Reserved[12];      // zero
    uint8_t  ImageDigest[64];   // DigestAlg output, zero padded
} ONOOS_IMAGE_SIGNATURE_HEADER;

// Followed by Signature[SignatureSize] and zero padding to 8 bytes.
typedef struct {
    uint16_t Algorithm;         // ONO_ALG_* signature algorithm, = Algorithms[i]
    uint16_t Reserved;          // zero
    uint32_t SignatureSize;     // must be the algorithm's signature size
    uint8_t  KeyId[16];         // first 16 bytes of SHA-256(alg || public key)
} ONOOS_IMAGE_SIGNATURE_RECORD;

_Static_assert(sizeof(ONOOS_IMAGE_SIGNATURE_HEADER) == 160, "ONOOS_IMAGE_SIGNATURE_HEADER layout");
_Static_assert(sizeof(ONOOS_IMAGE_SIGNATURE_RECORD) == 24, "ONOOS_IMAGE_SIGNATURE_RECORD layout");

#endif
