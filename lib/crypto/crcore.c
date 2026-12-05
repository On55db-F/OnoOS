// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Crypto provider core: algorithm table, zeroisation, aligned scratch memory
// for the vendored libraries, random generator, hashes, HMAC, HKDF, Argon2id.

#include <onoos/cr.h>

#include "monocypher.h"

const char *CrStatusText(CR_STATUS Status)
{
    switch (Status) {
    case CR_OK:                return "success";
    case CR_NOT_SUPPORTED:     return "algorithm not supported";
    case CR_INVALID_PARAMETER: return "invalid parameter";
    case CR_NO_MEMORY:         return "out of memory";
    case CR_NO_ENTROPY:        return "no entropy source";
    case CR_BAD_SIGNATURE:     return "invalid signature";
    case CR_DECRYPT_FAILED:    return "integrity check failed";
    case CR_SELF_TEST_FAILED:  return "self-test failed";
    }
    return "unknown";
}

void CrZeroize(void *Buffer, size_t Length)
{
    volatile uint8_t *P = Buffer;
    while (Length--)
        *P++ = 0;
    __asm__ volatile("" : : "r"(Buffer) : "memory");
}

static const CR_ALG_INFO Algorithms[] = {
    { ONO_ALG_SHA2_256, "SHA-256", 0, 0, 32, 0 },
    { ONO_ALG_SHA2_384, "SHA-384", 0, 0, 48, 0 },
    { ONO_ALG_SHA2_512, "SHA-512", 0, 0, 64, 0 },
    { ONO_ALG_BLAKE2B_512, "BLAKE2b-512", 0, 0, 64, 0 },
    { ONO_ALG_ED25519, "Ed25519", 32, 32, 64, 0 },
    { ONO_ALG_ML_DSA_65, "ML-DSA-65", ONO_ML_DSA_65_PUBLIC_KEY_SIZE, ONO_ML_DSA_65_SECRET_KEY_SIZE,
      ONO_ML_DSA_65_SIGNATURE_SIZE, 0 },
    { ONO_ALG_ML_DSA_87, "ML-DSA-87", ONO_ML_DSA_87_PUBLIC_KEY_SIZE, ONO_ML_DSA_87_SECRET_KEY_SIZE,
      ONO_ML_DSA_87_SIGNATURE_SIZE, 0 },
    { ONO_ALG_HSS_LMS_SHA256, "HSS/LMS-SHA256", CR_HSS_PUBLIC_KEY_SIZE, 32, 0, 0 },     // signature size varies
    { ONO_ALG_XMSS_SHA2_256, "XMSS-SHA2-256", CR_XMSS_PUBLIC_KEY_SIZE, 32, 0, 0 },
    { ONO_ALG_X25519, "X25519", 32, 32, 32, 32 },
    { ONO_ALG_ML_KEM_768, "ML-KEM-768", ONO_ML_KEM_768_PUBLIC_KEY_SIZE, ONO_ML_KEM_768_SECRET_KEY_SIZE,
      ONO_ML_KEM_768_CIPHERTEXT_SIZE, 32 },
    { ONO_ALG_ML_KEM_1024, "ML-KEM-1024", ONO_ML_KEM_1024_PUBLIC_KEY_SIZE, ONO_ML_KEM_1024_SECRET_KEY_SIZE,
      ONO_ML_KEM_1024_CIPHERTEXT_SIZE, 32 },
    { ONO_ALG_X25519_ML_KEM_768, "X25519MLKEM768", ONO_X25519_ML_KEM_768_PUBLIC_KEY_SIZE,
      ONO_ML_KEM_768_SECRET_KEY_SIZE + 32, ONO_X25519_ML_KEM_768_CIPHERTEXT_SIZE, 64 },
    { ONO_ALG_X25519_ML_KEM_1024, "X25519MLKEM1024", ONO_X25519_ML_KEM_1024_PUBLIC_KEY_SIZE,
      ONO_X25519_ML_KEM_1024_SECRET_KEY_SIZE, ONO_X25519_ML_KEM_1024_CIPHERTEXT_SIZE, 64 },
    { ONO_ALG_AES_256_XTS, "XTS-AES-256", 0, 64, 16, 0 },
    { ONO_ALG_AES_256_KW, "AES-256-KW", 0, 32, 8, 0 },
    { ONO_ALG_AES_256_GCM, "AES-256-GCM", 0, 32, 16, 0 },
    { ONO_ALG_CHACHA20_POLY1305, "ChaCha20-Poly1305", 0, 32, 16, 0 },
    { ONO_ALG_HKDF_SHA2_256, "HKDF-SHA-256", 0, 0, 0, 0 },
    { ONO_ALG_HMAC_SHA2_256, "HMAC-SHA-256", 0, 0, 32, 0 },
    { ONO_ALG_ARGON2ID, "Argon2id", 0, 0, 0, 0 },
    { ONO_ALG_HKDF_SHA2_512, "HKDF-SHA-512", 0, 0, 0, 0 },
    { ONO_ALG_HMAC_SHA2_512, "HMAC-SHA-512", 0, 0, 64, 0 },
};

const CR_ALG_INFO *CrGetAlgorithmInfo(ONO_CRYPT_ALG Alg)
{
    for (size_t i = 0; i < sizeof(Algorithms) / sizeof(Algorithms[0]); i++)
        if (Algorithms[i].Alg == Alg)
            return &Algorithms[i];
    return NULL;
}

// ---------------------------------------------------------------------------
// Scratch memory for mldsa-native / mlkem-native: 64-byte aligned (their
// structures carry alignas(32/64)), zeroed, wiped on free.
// ---------------------------------------------------------------------------

#define CR_ALIGN 64

void *CrPqAllocate(size_t Size);
void CrPqFree(void *Block, size_t Size);
int CrPqRandomBytes(uint8_t *Buffer, size_t Length);

void *CrPqAllocate(size_t Size)
{
    if (Size > ((size_t)1 << 30))
        return NULL;
    uint8_t *Raw = CrAllocate(Size + CR_ALIGN + sizeof(void *));
    if (!Raw)
        return NULL;
    uintptr_t Aligned = ((uintptr_t)Raw + sizeof(void *) + CR_ALIGN - 1) & ~(uintptr_t)(CR_ALIGN - 1);
    ((void **)Aligned)[-1] = Raw;
    return (void *)Aligned;
}

void CrPqFree(void *Block, size_t Size)
{
    if (!Block)
        return;
    uint8_t *Raw = ((void **)Block)[-1];
    CrZeroize(Block, Size);
    CrFree(Raw, Size + CR_ALIGN + sizeof(void *));
}

int CrPqRandomBytes(uint8_t *Buffer, size_t Length)
{
    return CrRandomBytes(Buffer, Length) == CR_OK ? 0 : -1;
}

// ---------------------------------------------------------------------------
// Random generator: ChaCha20 with fast key erasure (each request first
// replaces the key with fresh keystream, so a later compromise of the state
// reveals nothing about earlier outputs). Seeded from CrGetEntropy, mixed with
// BLAKE2b; reseeded after 1 MiB of output.
// ---------------------------------------------------------------------------

static struct {
    uint8_t Key[32];
    uint64_t Nonce;
    uint64_t Output;      // bytes since the last reseed
    bool Seeded;
} Drbg;

#define CR_RESEED_INTERVAL (1u << 20)

static bool Reseed(void)
{
    uint8_t Material[32 + 64];
    for (int i = 0; i < 32; i++)
        Material[i] = Drbg.Key[i];
    if (!CrGetEntropy(Material + 32, 64)) {
        CrZeroize(Material, sizeof(Material));
        return false;
    }
    crypto_blake2b(Drbg.Key, 32, Material, sizeof(Material));
    CrZeroize(Material, sizeof(Material));
    Drbg.Output = 0;
    Drbg.Seeded = true;
    return true;
}

CR_STATUS CrRandomBytes(void *Buffer, size_t Length)
{
    uint8_t *Out = Buffer;
    CR_STATUS Status = CR_OK;
    CrAcquireRandomLock();
    while (Length) {
        if ((!Drbg.Seeded || Drbg.Output >= CR_RESEED_INTERVAL) && !Reseed()) {
            Status = CR_NO_ENTROPY;
            break;
        }
        uint8_t Block[32 + 256];
        size_t Chunk = Length < 256 ? Length : 256;
        uint8_t Nonce[8];
        for (int i = 0; i < 8; i++)
            Nonce[i] = (uint8_t)(Drbg.Nonce >> (8 * i));
        Drbg.Nonce++;
        crypto_chacha20_djb(Block, NULL, 32 + Chunk, Drbg.Key, Nonce, 0);
        for (int i = 0; i < 32; i++)
            Drbg.Key[i] = Block[i];
        for (size_t i = 0; i < Chunk; i++)
            Out[i] = Block[32 + i];
        CrZeroize(Block, sizeof(Block));
        Out += Chunk;
        Length -= Chunk;
        Drbg.Output += Chunk;
    }
    CrReleaseRandomLock();
    if (Status != CR_OK)
        CrZeroize(Buffer, (size_t)(Out - (uint8_t *)Buffer));
    return Status;
}

// ---------------------------------------------------------------------------
// Hash, HMAC (RFC 2104), HKDF (RFC 5869)
// ---------------------------------------------------------------------------

CR_STATUS CrHash(ONO_CRYPT_ALG Alg, const void *Data, size_t Length, uint8_t *Digest, size_t DigestSize)
{
    switch (Alg) {
    case ONO_ALG_SHA2_256:
        if (DigestSize != SHA256_DIGEST_SIZE)
            return CR_INVALID_PARAMETER;
        RtlSha256(Data, Length, Digest);
        return CR_OK;
    case ONO_ALG_SHA2_512: {
        if (DigestSize != SHA512_DIGEST_SIZE)
            return CR_INVALID_PARAMETER;
        SHA512_CONTEXT Ctx;
        RtlSha512Init(&Ctx);
        RtlSha512Update(&Ctx, Data, Length);
        RtlSha512Final(&Ctx, Digest);
        CrZeroize(&Ctx, sizeof(Ctx));
        return CR_OK;
    }
    case ONO_ALG_SHA2_384: {
        if (DigestSize != SHA384_DIGEST_SIZE)
            return CR_INVALID_PARAMETER;
        SHA512_CONTEXT Ctx;
        RtlSha384Init(&Ctx);
        RtlSha512Update(&Ctx, Data, Length);
        RtlSha384Final(&Ctx, Digest);
        return CR_OK;
    }
    case ONO_ALG_BLAKE2B_512:
        if (DigestSize != 64)
            return CR_INVALID_PARAMETER;
        crypto_blake2b(Digest, 64, Data, Length);
        return CR_OK;
    default:
        return CR_NOT_SUPPORTED;
    }
}

void CrHmacSha512(const void *Key, size_t KeyLength, const void *Data, size_t Length,
                  uint8_t Mac[SHA512_DIGEST_SIZE])
{
    uint8_t K[128] = { 0 }, Pad[128], Inner[SHA512_DIGEST_SIZE];
    SHA512_CONTEXT Ctx;
    if (KeyLength > sizeof(K)) {
        RtlSha512Init(&Ctx);
        RtlSha512Update(&Ctx, Key, KeyLength);
        RtlSha512Final(&Ctx, K);
    } else {
        for (size_t i = 0; i < KeyLength; i++)
            K[i] = ((const uint8_t *)Key)[i];
    }
    for (int i = 0; i < 128; i++)
        Pad[i] = K[i] ^ 0x36;
    RtlSha512Init(&Ctx);
    RtlSha512Update(&Ctx, Pad, sizeof(Pad));
    RtlSha512Update(&Ctx, Data, Length);
    RtlSha512Final(&Ctx, Inner);
    for (int i = 0; i < 128; i++)
        Pad[i] = K[i] ^ 0x5C;
    RtlSha512Init(&Ctx);
    RtlSha512Update(&Ctx, Pad, sizeof(Pad));
    RtlSha512Update(&Ctx, Inner, sizeof(Inner));
    RtlSha512Final(&Ctx, Mac);
    CrZeroize(K, sizeof(K));
    CrZeroize(Pad, sizeof(Pad));
    CrZeroize(Inner, sizeof(Inner));
    CrZeroize(&Ctx, sizeof(Ctx));
}

CR_STATUS CrHkdfSha512(const void *Salt, size_t SaltLength, const void *Ikm, size_t IkmLength,
                       const void *Info, size_t InfoLength, void *Out, size_t OutLength)
{
    if (OutLength > 255 * SHA512_DIGEST_SIZE || InfoLength > 1024)
        return CR_INVALID_PARAMETER;
    static const uint8_t ZeroSalt[SHA512_DIGEST_SIZE];
    uint8_t Prk[SHA512_DIGEST_SIZE], T[SHA512_DIGEST_SIZE];
    if (!Salt || !SaltLength) {
        Salt = ZeroSalt;
        SaltLength = sizeof(ZeroSalt);
    }
    CrHmacSha512(Salt, SaltLength, Ikm, IkmLength, Prk);

    // T(i) = HMAC(PRK, T(i-1) || info || i)
    uint8_t *Msg = CrAllocate(SHA512_DIGEST_SIZE + InfoLength + 1);
    if (!Msg) {
        CrZeroize(Prk, sizeof(Prk));
        return CR_NO_MEMORY;
    }
    uint8_t *Dst = Out;
    size_t Prev = 0;
    for (uint32_t i = 1; OutLength; i++) {
        size_t N = 0;
        for (size_t j = 0; j < Prev; j++)
            Msg[N++] = T[j];
        for (size_t j = 0; j < InfoLength; j++)
            Msg[N++] = ((const uint8_t *)Info)[j];
        Msg[N++] = (uint8_t)i;
        CrHmacSha512(Prk, sizeof(Prk), Msg, N, T);
        size_t Take = OutLength < sizeof(T) ? OutLength : sizeof(T);
        for (size_t j = 0; j < Take; j++)
            Dst[j] = T[j];
        Dst += Take;
        OutLength -= Take;
        Prev = sizeof(T);
    }
    CrFree(Msg, SHA512_DIGEST_SIZE + InfoLength + 1);
    CrZeroize(Prk, sizeof(Prk));
    CrZeroize(T, sizeof(T));
    return CR_OK;
}

// ---------------------------------------------------------------------------
// Argon2id (RFC 9106) through Monocypher. The work area (MemoryKiB KiB) comes
// from CrAllocate and is wiped when freed.
// ---------------------------------------------------------------------------

CR_STATUS CrArgon2idEx(const void *Password, size_t PasswordLength, const void *Salt, size_t SaltLength,
                       const void *Secret, size_t SecretLength, const void *Ad, size_t AdLength,
                       uint32_t MemoryKiB, uint32_t Iterations, uint32_t Lanes, void *Out, size_t OutLength)
{
    if (!Lanes || Lanes > 64 || !Iterations || MemoryKiB < 8 * Lanes || MemoryKiB > (4u << 20) ||
        SaltLength < 8 || SaltLength > 0xFFFFFFFFu || PasswordLength > 0xFFFFFFFFu ||
        OutLength < 4 || OutLength > 1024)
        return CR_INVALID_PARAMETER;
    size_t WorkSize = (size_t)MemoryKiB * 1024;
    void *Work = CrAllocate(WorkSize);
    if (!Work)
        return CR_NO_MEMORY;
    crypto_argon2_config Config = {
        .algorithm = CRYPTO_ARGON2_ID, .nb_blocks = MemoryKiB, .nb_passes = Iterations, .nb_lanes = Lanes,
    };
    crypto_argon2_inputs Inputs = {
        .pass = Password, .salt = Salt, .pass_size = (uint32_t)PasswordLength, .salt_size = (uint32_t)SaltLength,
    };
    crypto_argon2_extras Extras = {
        .key = Secret, .ad = Ad, .key_size = (uint32_t)SecretLength, .ad_size = (uint32_t)AdLength,
    };
    crypto_argon2(Out, (uint32_t)OutLength, Work, Config, Inputs, Extras);
    CrFree(Work, WorkSize);
    return CR_OK;
}

CR_STATUS CrArgon2id(const void *Password, size_t PasswordLength, const void *Salt, size_t SaltLength,
                     uint32_t MemoryKiB, uint32_t Iterations, uint32_t Lanes, void *Out, size_t OutLength)
{
    return CrArgon2idEx(Password, PasswordLength, Salt, SaltLength, NULL, 0, NULL, 0, MemoryKiB, Iterations,
                        Lanes, Out, OutLength);
}
