// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Cryptographic primitives used by code integrity: SHA-256 and SHA-512
// (FIPS 180-4) and Ed25519 signatures (RFC 8032). Written from the public
// specifications. The same sources are built into the kernel, the UEFI
// loader and the host signing tool (tools/onosign), so this header and the
// .c files use nothing but <stdint.h>/<stddef.h>/<stdbool.h>.
//
// Only verification is built into the kernel and the loader. Key generation
// and signing (ONOOS_CRYPTO_SIGNING) exist for the host tool.

#ifndef ONOOS_CRYPTO_H
#define ONOOS_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_SIZE 32
#define SHA384_DIGEST_SIZE 48
#define SHA512_DIGEST_SIZE 64

typedef struct {
    uint32_t State[8];
    uint64_t Length;          // bytes hashed so far
    uint8_t  Buffer[64];
    uint32_t Used;
} SHA256_CONTEXT;

typedef struct {
    uint64_t State[8];
    uint64_t Length;          // bytes hashed so far (2^64 bytes is plenty)
    uint8_t  Buffer[128];
    uint32_t Used;
} SHA512_CONTEXT;

void RtlSha256Init(SHA256_CONTEXT *Ctx);
void RtlSha256Update(SHA256_CONTEXT *Ctx, const void *Data, size_t Length);
void RtlSha256Final(SHA256_CONTEXT *Ctx, uint8_t Digest[SHA256_DIGEST_SIZE]);
void RtlSha256(const void *Data, size_t Length, uint8_t Digest[SHA256_DIGEST_SIZE]);

void RtlSha512Init(SHA512_CONTEXT *Ctx);
void RtlSha512Update(SHA512_CONTEXT *Ctx, const void *Data, size_t Length);
void RtlSha512Final(SHA512_CONTEXT *Ctx, uint8_t Digest[SHA512_DIGEST_SIZE]);
// SHA-384: Init, then RtlSha512Update, then RtlSha384Final.
void RtlSha384Init(SHA512_CONTEXT *Ctx);
void RtlSha384Final(SHA512_CONTEXT *Ctx, uint8_t Digest[SHA384_DIGEST_SIZE]);

#define ED25519_PUBLIC_KEY_SIZE 32
#define ED25519_SECRET_KEY_SIZE 32      // the RFC 8032 32-byte seed
#define ED25519_SIGNATURE_SIZE  64

// Strict RFC 8032 verification: rejects S >= L, a public key or R that is not
// a canonical point encoding, and checks [S]B = R + [k]A. Variable time (all
// inputs are public).
bool RtlEd25519Verify(const uint8_t PublicKey[ED25519_PUBLIC_KEY_SIZE], const void *Message,
                      size_t Length, const uint8_t Signature[ED25519_SIGNATURE_SIZE]);

// Constant-time byte comparison (true when equal).
bool RtlCryptoEqual(const void *A, const void *B, size_t Length);

#ifdef ONOOS_CRYPTO_SIGNING
void RtlEd25519PublicKey(const uint8_t Secret[ED25519_SECRET_KEY_SIZE], uint8_t PublicKey[ED25519_PUBLIC_KEY_SIZE]);
void RtlEd25519Sign(const uint8_t Secret[ED25519_SECRET_KEY_SIZE], const void *Message, size_t Length,
                    uint8_t Signature[ED25519_SIGNATURE_SIZE]);
#endif

#endif
