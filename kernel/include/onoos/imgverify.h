// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Image signature verification (format in <onoos/imagesig.h>). Shared by the
// kernel (drivers), the UEFI loader (kernel image) and tools/onosign, so it
// depends on nothing but <onoos/crypto.h>.

#ifndef ONOOS_IMGVERIFY_H
#define ONOOS_IMGVERIFY_H

#include <onoos/cr.h>
#include <onoos/imagesig.h>

typedef enum {
    IMGSIG_OK = 0,
    IMGSIG_BAD_FORMAT,          // not a well-formed PE32+ file / certificate table / signature
    IMGSIG_UNSIGNED,            // no OnoOS signature entry
    IMGSIG_UNTRUSTED_KEY,       // signed by a signer that is not in the trust list
    IMGSIG_WRONG_USAGE,         // signature or signer does not allow this usage
    IMGSIG_INCOMPLETE,          // a key of the signer has no signature (e.g. classical only)
    IMGSIG_BAD_SIGNATURE,       // a signature check failed
    IMGSIG_DIGEST_MISMATCH,     // the image was changed after signing
    IMGSIG_REVOKED,             // the image digest is on the block list
} IMGSIG_STATUS;

#define IMGSIG_KEY_TEST 0x1u    // test-signing signer (development builds only)

typedef struct {
    uint16_t Algorithm;         // ONO_ALG_*
    uint16_t Size;              // public key bytes
    const uint8_t *PublicKey;
    uint8_t KeyId[16];          // first 16 bytes of SHA-256(alg LE16 || public key)
} IMGSIG_PUBLIC_KEY;

// A trusted signer: a set of keys, ALL of which must have signed.
typedef struct {
    const char *Name;
    uint32_t Usages;            // ONOSIG_USAGE_* this signer may sign for
    uint32_t Flags;             // IMGSIG_KEY_*
    uint8_t SignerId[32];       // RtlImageSignerId over Keys
    uint32_t KeyCount;
    const IMGSIG_PUBLIC_KEY *Keys;
} IMGSIG_TRUSTED_KEY;

typedef struct {
    uint8_t Digest[SHA256_DIGEST_SIZE];     // SHA-256 image digest (block list, logs)
    uint8_t Digest512[SHA512_DIGEST_SIZE];  // SHA-512 image digest
    const IMGSIG_TRUSTED_KEY *Key;          // the signer that verified (IMGSIG_OK only)
    uint64_t SigningTime;
    uint32_t SecurityVersion;               // SVN in the signed header (anti-rollback)
    uint32_t RecordCount;                   // records of the entry examined last
    uint16_t RecordAlgorithm[ONOSIG_MAX_RECORDS];
    uint64_t RecordOffset[ONOSIG_MAX_RECORDS];   // file offset of each record's signature bytes
} IMGSIG_RESULT;

typedef struct {
    uint32_t ChecksumOffset;
    uint32_t SecurityDirOffset;   // file offset of DataDirectory[PE_DIR_SECURITY]
    uint32_t CertOffset;          // 0 when there is no certificate table
    uint32_t CertSize;
    uint64_t SignedLength;        // bytes before the certificate table
} IMGSIG_LAYOUT;

IMGSIG_STATUS RtlImageSignatureLayout(const void *File, uint64_t Size, IMGSIG_LAYOUT *Layout);
// DigestAlg: ONO_ALG_SHA2_256 (32 bytes) or ONO_ALG_SHA2_512 (64 bytes).
IMGSIG_STATUS RtlImageDigest(const void *File, uint64_t Size, uint16_t DigestAlg, uint8_t *Digest);

IMGSIG_STATUS RtlImageSignatureVerify(const void *File, uint64_t Size, uint32_t Usage,
                                      const IMGSIG_TRUSTED_KEY *Signers, uint32_t SignerCount,
                                      const uint8_t (*Revoked)[SHA256_DIGEST_SIZE], uint32_t RevokedCount,
                                      IMGSIG_RESULT *Result);

void RtlImageKeyId(uint16_t Algorithm, const uint8_t *PublicKey, uint32_t Size, uint8_t KeyId[16]);
void RtlImageSignerId(const IMGSIG_PUBLIC_KEY *Keys, uint32_t KeyCount, uint8_t SignerId[32]);
const char *RtlImageSignatureStatusText(IMGSIG_STATUS Status);

#endif
