// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoOS image signatures (code integrity), format version 1.
//
// A signed PE32+ image carries, in its attribute certificate table (data
// directory 4, "Certificate Table", as described by the public Microsoft
// "PE Format" specification), one WIN_CERTIFICATE entry of type
// WIN_CERT_TYPE_EFI_GUID whose GUID is ONOOS_IMAGE_SIGNATURE_GUID, followed
// by an ONOOS_IMAGE_SIGNATURE. Other entries (for example an Authenticode
// PKCS#7 signature from another vendor) may sit next to it: both formats
// leave the certificate table out of the hashed bytes, so dual-signed images
// stay valid for both.
//
// The image digest is SHA-256 over the file up to the certificate table,
// minus the OptionalHeader.CheckSum field and the certificate table data
// directory entry. The certificate table must be the last thing in the file
// and start on an 8-byte boundary. Ed25519 (RFC 8032) signs the first
// ONOOS_IMAGE_SIGNATURE_SIGNED_SIZE bytes of ONOOS_IMAGE_SIGNATURE.
//
// See docs/CODE-INTEGRITY.md. This header is LGPL so that third-party
// signing tools can use it.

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

#define ONOOS_IMAGE_SIGNATURE_MAGIC "ONOSIGv1"   // 8 bytes, no terminator stored
#define ONOOS_IMAGE_SIGNATURE_VERSION 1

// What the signer allows the image to be used as. The verifier asks for one
// usage; the signature AND the key must both allow it.
#define ONOSIG_USAGE_KERNEL  0x00000001u   // ONOKRNL.EXE, checked by the boot loader
#define ONOSIG_USAGE_DRIVER  0x00000002u   // kernel-mode driver (.sys), checked by the kernel
#define ONOSIG_USAGE_ALL     0x00000003u

typedef struct {
    uint8_t  Magic[8];          // ONOOS_IMAGE_SIGNATURE_MAGIC
    uint32_t Version;           // ONOOS_IMAGE_SIGNATURE_VERSION
    uint32_t Usage;             // ONOSIG_USAGE_*
    uint8_t  KeyId[16];         // first 16 bytes of SHA-256(Ed25519 public key)
    uint8_t  ImageDigest[32];   // SHA-256 image digest (see above)
    uint64_t SigningTime;       // seconds since 1970-01-01 UTC, informational only
    uint8_t  Reserved[16];      // zero
    uint8_t  Signature[64];     // Ed25519 over the 88 bytes above
} ONOOS_IMAGE_SIGNATURE;

#define ONOOS_IMAGE_SIGNATURE_SIGNED_SIZE 88

// WIN_CERTIFICATE header + GUID + signature, already a multiple of 8.
#define ONOOS_IMAGE_SIGNATURE_ENTRY_SIZE \
    (sizeof(WIN_CERTIFICATE_HEADER) + 16 + sizeof(ONOOS_IMAGE_SIGNATURE))

_Static_assert(sizeof(ONOOS_IMAGE_SIGNATURE) == 152, "ONOOS_IMAGE_SIGNATURE layout");
_Static_assert(ONOOS_IMAGE_SIGNATURE_ENTRY_SIZE % 8 == 0, "certificate entries are 8-byte aligned");

#endif
