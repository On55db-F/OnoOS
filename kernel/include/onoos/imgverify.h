// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Image signature verification (format in <onoos/imagesig.h>). Shared by the
// kernel (drivers), the UEFI loader (kernel image) and tools/onosign, so it
// depends on nothing but <onoos/crypto.h>.

#ifndef ONOOS_IMGVERIFY_H
#define ONOOS_IMGVERIFY_H

#include <onoos/crypto.h>
#include <onoos/imagesig.h>

typedef enum {
    IMGSIG_OK = 0,
    IMGSIG_BAD_FORMAT,          // not a well-formed PE32+ file / certificate table
    IMGSIG_UNSIGNED,            // no OnoOS signature entry
    IMGSIG_UNTRUSTED_KEY,       // signed with a key that is not in the trust list
    IMGSIG_WRONG_USAGE,         // signature or key does not allow this usage
    IMGSIG_BAD_SIGNATURE,       // Ed25519 check failed
    IMGSIG_DIGEST_MISMATCH,     // the image was changed after signing
    IMGSIG_REVOKED,             // the image digest is on the block list
} IMGSIG_STATUS;

#define IMGSIG_KEY_TEST 0x1u    // test-signing key (development builds only)

typedef struct {
    const char *Name;
    uint8_t PublicKey[ED25519_PUBLIC_KEY_SIZE];
    uint32_t Usages;            // ONOSIG_USAGE_* this key may sign for
    uint32_t Flags;             // IMGSIG_KEY_*
} IMGSIG_TRUSTED_KEY;

typedef struct {
    uint8_t Digest[SHA256_DIGEST_SIZE];
    const IMGSIG_TRUSTED_KEY *Key;     // the key that verified (IMGSIG_OK only)
    uint64_t SigningTime;
} IMGSIG_RESULT;

// Layout of the file's certificate table and the image digest.
typedef struct {
    uint32_t ChecksumOffset;
    uint32_t SecurityDirOffset;   // file offset of DataDirectory[PE_DIR_SECURITY]
    uint32_t CertOffset;          // 0 when there is no certificate table
    uint32_t CertSize;
    uint64_t SignedLength;        // bytes before the certificate table
} IMGSIG_LAYOUT;

IMGSIG_STATUS RtlImageSignatureLayout(const void *File, uint64_t Size, IMGSIG_LAYOUT *Layout);
IMGSIG_STATUS RtlImageDigest(const void *File, uint64_t Size, uint8_t Digest[SHA256_DIGEST_SIZE]);

// Checks File against Keys for Usage. Revoked is a list of image digests
// that must never load, whatever their signature (may be NULL).
IMGSIG_STATUS RtlImageSignatureVerify(const void *File, uint64_t Size, uint32_t Usage,
                                      const IMGSIG_TRUSTED_KEY *Keys, uint32_t KeyCount,
                                      const uint8_t (*Revoked)[SHA256_DIGEST_SIZE], uint32_t RevokedCount,
                                      IMGSIG_RESULT *Result);

void RtlImageKeyId(const uint8_t PublicKey[ED25519_PUBLIC_KEY_SIZE], uint8_t KeyId[16]);
const char *RtlImageSignatureStatusText(IMGSIG_STATUS Status);

#endif
