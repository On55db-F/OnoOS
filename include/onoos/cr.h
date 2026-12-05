// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoOS crypto provider (lib/crypto, docs/CRYPTOGRAPHY.md).
//
// One crypto-agile interface for the boot shim, the loader, the kernel and the
// host tools. Callers name algorithms with ONO_ALG_* identifiers
// (include/onoos/cryptalg.h) and never call an algorithm directly, so that a
// format or a policy can move from one algorithm to another without touching
// its callers.
//
// Implementations:
//   - ML-DSA (FIPS 204) and ML-KEM (FIPS 203): mldsa-native / mlkem-native
//     (PQ Code Package, Linux Foundation), portable C backend, vendored under
//     third_party/ (MIT option of Apache-2.0 OR ISC OR MIT);
//   - X25519, Argon2id, BLAKE2b, ChaCha20 (DRBG): Monocypher 4 (BSD-2-Clause
//     option of BSD-2-Clause OR CC0-1.0);
//   - SHA-2, Ed25519, HMAC, HKDF, AES-256 (AES-NI or bit-sliced software),
//     XTS, key wrap: OnoOS code written from the standards.
// Every secret-dependent path is constant time (no secret-dependent branch or
// memory index); AES never uses lookup tables.
//
// Each image that links this provider supplies the environment hooks below.

#ifndef ONOOS_CR_H
#define ONOOS_CR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <onoos/crypto.h>
#include <onoos/cryptalg.h>

typedef enum {
    CR_OK = 0,
    CR_NOT_SUPPORTED,        // unknown algorithm, or not available on this CPU
    CR_INVALID_PARAMETER,    // wrong key, signature or buffer length
    CR_NO_MEMORY,
    CR_NO_ENTROPY,           // the random generator could not be seeded
    CR_BAD_SIGNATURE,
    CR_DECRYPT_FAILED,       // integrity check of wrapped data failed
    CR_SELF_TEST_FAILED,
} CR_STATUS;

const char *CrStatusText(CR_STATUS Status);

// ---------------------------------------------------------------------------
// Environment hooks, implemented once per image (kernel: crypto/crenv.c,
// loader: boot/uefi/crenv.c, host tools: tools/common/crenv_host.c).
// ---------------------------------------------------------------------------

void *CrAllocate(size_t Size);                 // zeroed memory, or NULL
void CrFree(void *Block, size_t Size);         // wipes Size bytes, then frees
bool CrGetEntropy(void *Buffer, size_t Length);// raw seed material (not for direct use)
// Brackets any use of SSE/AES-NI registers in the provider. The kernel saves
// and restores the interrupted thread's vector registers; elsewhere a no-op.
typedef struct { uint8_t Area[512 + 16]; } CR_VECTOR_STATE;
// Serialises the random generator (kernel: spin lock; elsewhere a no-op).
void CrAcquireRandomLock(void);
void CrReleaseRandomLock(void);
void CrBeginVectorUse(CR_VECTOR_STATE *State);
void CrEndVectorUse(CR_VECTOR_STATE *State);

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

void CrZeroize(void *Buffer, size_t Length);   // never optimised away

typedef struct {
    ONO_CRYPT_ALG Alg;
    const char *Name;
    uint32_t PublicKeySize;      // signature / KEM public key
    uint32_t SecretKeySize;      // signature / KEM secret key, or symmetric key
    uint32_t OutputSize;         // signature, KEM ciphertext, hash/MAC output
    uint32_t SharedSecretSize;   // KEM only
} CR_ALG_INFO;

const CR_ALG_INFO *CrGetAlgorithmInfo(ONO_CRYPT_ALG Alg);   // NULL if not implemented

// ---------------------------------------------------------------------------
// Random numbers: ChaCha20 DRBG with fast key erasure, seeded and reseeded
// from CrGetEntropy. Thread safe in the kernel.
// ---------------------------------------------------------------------------

CR_STATUS CrRandomBytes(void *Buffer, size_t Length);

// ---------------------------------------------------------------------------
// Hash, MAC, KDF
// ---------------------------------------------------------------------------

CR_STATUS CrHash(ONO_CRYPT_ALG Alg, const void *Data, size_t Length, uint8_t *Digest, size_t DigestSize);
void CrHmacSha512(const void *Key, size_t KeyLength, const void *Data, size_t Length,
                  uint8_t Mac[SHA512_DIGEST_SIZE]);
// HKDF-SHA-512 (RFC 5869), extract + expand. OutLength <= 255 * 64.
CR_STATUS CrHkdfSha512(const void *Salt, size_t SaltLength, const void *Ikm, size_t IkmLength,
                       const void *Info, size_t InfoLength, void *Out, size_t OutLength);
// Argon2id (RFC 9106), version 0x13. MemoryKiB >= 8 * Lanes.
CR_STATUS CrArgon2id(const void *Password, size_t PasswordLength, const void *Salt, size_t SaltLength,
                     uint32_t MemoryKiB, uint32_t Iterations, uint32_t Lanes, void *Out, size_t OutLength);
// With the optional secret key K and associated data X of RFC 9106.
CR_STATUS CrArgon2idEx(const void *Password, size_t PasswordLength, const void *Salt, size_t SaltLength,
                       const void *Secret, size_t SecretLength, const void *Ad, size_t AdLength,
                       uint32_t MemoryKiB, uint32_t Iterations, uint32_t Lanes, void *Out, size_t OutLength);

// ---------------------------------------------------------------------------
// Signatures: Ed25519, ML-DSA-65, ML-DSA-87.
// Context is a domain-separation string (at most 255 bytes): FIPS 204 ctx for
// ML-DSA; for Ed25519, which has no context, the signed message is
// len(Context) || Context || Message.
// ---------------------------------------------------------------------------

CR_STATUS CrSignatureVerify(ONO_CRYPT_ALG Alg, const uint8_t *PublicKey, size_t PublicKeySize,
                            const void *Context, size_t ContextLength, const void *Message, size_t Length,
                            const uint8_t *Signature, size_t SignatureSize);

// Stateful hash-based signatures (lib/crypto/crhbs.c), also reachable through
// CrSignatureVerify with ONO_ALG_HSS_LMS_SHA256 and ONO_ALG_XMSS_SHA2_256.
// Their signature size depends on the parameter set in the public key.
#define CR_LMS_SHA256_M32_H5    5u      // RFC 8554 typecodes
#define CR_LMS_SHA256_M32_H10   6u
#define CR_LMS_SHA256_M32_H15   7u
#define CR_LMS_SHA256_M32_H20   8u
#define CR_LMS_SHA256_M32_H25   9u
#define CR_LMOTS_SHA256_N32_W1  1u
#define CR_LMOTS_SHA256_N32_W2  2u
#define CR_LMOTS_SHA256_N32_W4  3u
#define CR_LMOTS_SHA256_N32_W8  4u
#define CR_XMSS_SHA2_10_256     1u      // RFC 8391 OIDs
#define CR_XMSS_SHA2_16_256     2u
#define CR_XMSS_SHA2_20_256     3u
#define CR_LMS_PUBLIC_KEY_SIZE  56      // type, OTS type, I, T[1]
#define CR_HSS_PUBLIC_KEY_SIZE  60      // levels || LMS public key
#define CR_XMSS_PUBLIC_KEY_SIZE 68      // OID, root, SEED
#define CR_HBS_MAX_SIGNATURE_SIZE (128u * 1024u)

CR_STATUS CrHbsVerify(ONO_CRYPT_ALG Alg, const uint8_t *PublicKey, size_t PublicKeySize, const void *Context,
                      size_t ContextLength, const void *Message, size_t Length, const uint8_t *Signature,
                      size_t SignatureSize);
size_t CrHssSignatureSize(uint32_t Levels, const uint32_t *LmsTypes, const uint32_t *OtsTypes);   // 0 if invalid
size_t CrXmssSignatureSize(uint32_t Oid);

#ifdef ONOOS_CRYPTO_SIGNING
// Host-side stateful signers. A 32-byte master seed is the whole private key;
// the caller keeps the next unused Index and must NEVER sign twice with the
// same one (that reveals one-time key material). Heights up to 15 (HSS
// level) and 16 (XMSS): the trees are recomputed for each signature.
typedef struct {
    uint32_t Levels;
    uint32_t LmsTypes[8];
    uint32_t OtsTypes[8];
} CR_HSS_PARAMS;
CR_STATUS CrHssKeyPair(const CR_HSS_PARAMS *Params, const uint8_t Master[32], uint8_t PublicKey[CR_HSS_PUBLIC_KEY_SIZE]);
CR_STATUS CrHssSign(const CR_HSS_PARAMS *Params, const uint8_t Master[32], uint64_t Index, const void *Context,
                    size_t ContextLength, const void *Message, size_t Length, uint8_t *Signature,
                    size_t SignatureSize);
CR_STATUS CrLmsPublicKeyFromSeed(uint32_t LmsType, uint32_t OtsType, const uint8_t I[16], const uint8_t Seed[32],
                                 uint8_t PublicKey[CR_LMS_PUBLIC_KEY_SIZE]);
CR_STATUS CrXmssKeyPair(uint32_t Oid, const uint8_t Master[32], uint8_t PublicKey[CR_XMSS_PUBLIC_KEY_SIZE]);
CR_STATUS CrXmssSign(uint32_t Oid, const uint8_t Master[32], uint32_t Index, const void *Context,
                     size_t ContextLength, const void *Message, size_t Length, uint8_t *Signature,
                     size_t SignatureSize);
#endif

#ifdef ONOOS_CRYPTO_SIGNING
// Key pair from a 32-byte seed (the seed is the secret to store).
CR_STATUS CrSignatureKeyPairFromSeed(ONO_CRYPT_ALG Alg, const uint8_t Seed[32], uint8_t *PublicKey,
                                     size_t PublicKeySize, uint8_t *SecretKey, size_t SecretKeySize);
// Hedged signing (fresh randomness for ML-DSA, as FIPS 204 recommends), or
// the deterministic variant of FIPS 204 when Deterministic is set (used for
// bit-reproducible builds; Ed25519 is always deterministic).
CR_STATUS CrSignatureSign(ONO_CRYPT_ALG Alg, const uint8_t *SecretKey, size_t SecretKeySize,
                          const void *Context, size_t ContextLength, const void *Message, size_t Length,
                          bool Deterministic, uint8_t *Signature, size_t SignatureSize);
#endif

// ---------------------------------------------------------------------------
// Key encapsulation: ML-KEM-768, ML-KEM-1024, X25519MLKEM768 (hybrid, the TLS
// 1.3 / VPN default; shared secret = ML-KEM secret || X25519 secret, 64 bytes)
// and X25519MLKEM1024 (same construction, category 5, for keys that protect
// stored data for years, such as disk recovery keys).
// ---------------------------------------------------------------------------

CR_STATUS CrKemKeyPair(ONO_CRYPT_ALG Alg, uint8_t *PublicKey, size_t PublicKeySize,
                       uint8_t *SecretKey, size_t SecretKeySize);
// The same key pair every time from a 32-byte seed (HKDF-SHA-512 expands it
// to the FIPS 203 d || z and the X25519 secret): the seed is then the only
// secret to keep, e.g. a disk recovery code.
CR_STATUS CrKemKeyPairFromSeed(ONO_CRYPT_ALG Alg, const uint8_t Seed[32], uint8_t *PublicKey,
                               size_t PublicKeySize, uint8_t *SecretKey, size_t SecretKeySize);
CR_STATUS CrKemEncapsulate(ONO_CRYPT_ALG Alg, const uint8_t *PublicKey, size_t PublicKeySize,
                           uint8_t *Ciphertext, size_t CiphertextSize, uint8_t *SharedSecret, size_t SecretSize);
CR_STATUS CrKemDecapsulate(ONO_CRYPT_ALG Alg, const uint8_t *SecretKey, size_t SecretKeySize,
                           const uint8_t *Ciphertext, size_t CiphertextSize, uint8_t *SharedSecret,
                           size_t SecretSize);

// ---------------------------------------------------------------------------
// AES-256: AES-NI when the processor has it, otherwise a constant-time
// bit-sliced software implementation (no lookup table that could leak the
// key through the cache). Both give identical results.
// ---------------------------------------------------------------------------

typedef enum {
    CR_AES_AUTO = 0,        // AES-NI if available, else software
    CR_AES_HARDWARE = 1,    // AES-NI only (CR_NOT_SUPPORTED without it)
    CR_AES_SOFTWARE = 2,    // constant-time software (self-tests, comparison)
} CR_AES_IMPL;

bool CrAesHardwareAvailable(void);   // the processor has AES-NI

typedef struct {
    uint8_t Enc[15][16];
    uint8_t Dec[15][16];
    uint64_t Sliced[15][8];  // software: round keys in bit-sliced form
    uint32_t Impl;           // CR_AES_IMPL chosen by the set-key call
    uint8_t Pad[12];
} __attribute__((aligned(16))) CR_AES256_KEY;   // SSE memory operands need 16-byte alignment

typedef struct {
    CR_AES256_KEY Data;      // K1
    CR_AES256_KEY Tweak;     // K2
} CR_XTS_KEY;

CR_STATUS CrAes256SetKey(CR_AES256_KEY *Key, const uint8_t Raw[32]);
CR_STATUS CrAes256SetKeyEx(CR_AES256_KEY *Key, const uint8_t Raw[32], CR_AES_IMPL Impl);
CR_AES_IMPL CrAesKeyImplementation(const CR_AES256_KEY *Key);
// Blocks, for building modes (never use them as ECB on data).
CR_STATUS CrAes256EncryptBlock(const CR_AES256_KEY *Key, const uint8_t In[16], uint8_t Out[16]);
CR_STATUS CrAes256EncryptBlocks(const CR_AES256_KEY *Key, const void *In, void *Out, size_t Blocks);
CR_STATUS CrAes256DecryptBlock(const CR_AES256_KEY *Key, const uint8_t In[16], uint8_t Out[16]);
// XTS-AES-256 (IEEE 1619-2018). Raw = K1 || K2, 64 bytes; K1 == K2 refused.
CR_STATUS CrXtsSetKey(CR_XTS_KEY *Key, const uint8_t Raw[64]);
CR_STATUS CrXtsSetKeyEx(CR_XTS_KEY *Key, const uint8_t Raw[64], CR_AES_IMPL Impl);
// One data unit (sector): Length is a multiple of 16, at least 16. In and Out
// may be the same buffer. DataUnit is the 128-bit tweak's low 64 bits.
CR_STATUS CrXtsEncrypt(const CR_XTS_KEY *Key, uint64_t DataUnit, const void *In, void *Out, size_t Length);
CR_STATUS CrXtsDecrypt(const CR_XTS_KEY *Key, uint64_t DataUnit, const void *In, void *Out, size_t Length);
void CrXtsWipeKey(CR_XTS_KEY *Key);

// ---------------------------------------------------------------------------
// AEAD (lib/crypto/craead.c): ONO_ALG_AES_256_GCM, ONO_ALG_CHACHA20_POLY1305.
// 32-byte key, 12-byte nonce (never reuse one with the same key), 16-byte tag.
// Seal writes Length + 16 bytes (ciphertext || tag); Open takes them and
// writes InLength - 16 bytes only if the tag is right (CR_DECRYPT_FAILED
// otherwise). In and Out may be the same buffer.
// ---------------------------------------------------------------------------

#define CR_AEAD_TAG_SIZE 16
CR_STATUS CrAeadSeal(ONO_CRYPT_ALG Alg, const uint8_t *Key, size_t KeyLength, const uint8_t *Nonce,
                     size_t NonceLength, const void *Ad, size_t AdLength, const void *In, size_t Length, void *Out);
CR_STATUS CrAeadOpen(ONO_CRYPT_ALG Alg, const uint8_t *Key, size_t KeyLength, const uint8_t *Nonce,
                     size_t NonceLength, const void *Ad, size_t AdLength, const void *In, size_t InLength, void *Out);

// ---------------------------------------------------------------------------
// Incremental hashing, HMAC and HKDF for SHA-256 / SHA-384 / SHA-512
// (lib/crypto/crhash.c; TLS 1.3 transcript and key schedule).
// ---------------------------------------------------------------------------

typedef struct {
    ONO_CRYPT_ALG Alg;
    union {
        SHA256_CONTEXT S256;
        SHA512_CONTEXT S512;    // SHA-384 too
    } U;
} CR_HASH_CTX;

size_t CrHashSize(ONO_CRYPT_ALG Alg);   // 0 if not a supported hash
CR_STATUS CrHashInit(CR_HASH_CTX *Ctx, ONO_CRYPT_ALG Alg);
void CrHashUpdate(CR_HASH_CTX *Ctx, const void *Data, size_t Length);
void CrHashFinal(CR_HASH_CTX *Ctx, uint8_t *Digest);       // wipes the context
void CrHashPeek(const CR_HASH_CTX *Ctx, uint8_t *Digest);  // digest so far, context kept
CR_STATUS CrHmac(ONO_CRYPT_ALG Alg, const void *Key, size_t KeyLength, const void *Data, size_t Length,
                 uint8_t *Mac);
CR_STATUS CrHkdfExtract(ONO_CRYPT_ALG Alg, const void *Salt, size_t SaltLength, const void *Ikm, size_t IkmLength,
                        uint8_t *Prk);
CR_STATUS CrHkdfExpand(ONO_CRYPT_ALG Alg, const uint8_t *Prk, size_t PrkLength, const void *Info, size_t InfoLength,
                       void *Out, size_t OutLength);

// AES-256 key wrap (RFC 3394 / SP 800-38F KW). Wrapped is Length + 8 bytes.
CR_STATUS CrAesKeyWrap(const uint8_t Kek[32], const void *Key, size_t Length, uint8_t *Wrapped);
CR_STATUS CrAesKeyUnwrap(const uint8_t Kek[32], const uint8_t *Wrapped, size_t WrappedLength, void *Key);

// ---------------------------------------------------------------------------
// Measured boot (lib/crypto/crmeasure.c, include/onoos/measure.h)
// ---------------------------------------------------------------------------

#include <onoos/measure.h>
void CrMeasureInitialize(ONO_MEASUREMENT_LOG *Log);
bool CrMeasureValid(const ONO_MEASUREMENT_LOG *Log);
void CrMeasureExtend(ONO_MEASUREMENT_LOG *Log, uint32_t Type, uint32_t SecurityVersion, const void *Data,
                     size_t Length, const char *Description);
void CrMeasureExtendDigest(ONO_MEASUREMENT_LOG *Log, uint32_t Type, uint32_t SecurityVersion,
                           const uint8_t Digest[64], const char *Description);
void CrMeasureFingerprint(const ONO_MEASUREMENT_LOG *Log, char Out[20]);

// ---------------------------------------------------------------------------
// Known-answer tests of every algorithm (run at boot by the kernel and by the
// host test). Returns the name of the first failing test, or NULL.
// ---------------------------------------------------------------------------

const char *CrRunSelfTests(void (*Report)(bool Ok, const char *What));

#endif
