// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Incremental hashing, HMAC (RFC 2104) and HKDF (RFC 5869) for SHA-256,
// SHA-384 and SHA-512: what TLS 1.3 needs (transcript hash, key schedule).

#include <onoos/cr.h>

size_t CrHashSize(ONO_CRYPT_ALG Alg)
{
    switch (Alg) {
    case ONO_ALG_SHA2_256: return SHA256_DIGEST_SIZE;
    case ONO_ALG_SHA2_384: return SHA384_DIGEST_SIZE;
    case ONO_ALG_SHA2_512: return SHA512_DIGEST_SIZE;
    default: return 0;
    }
}

static size_t BlockSize(ONO_CRYPT_ALG Alg)
{
    return Alg == ONO_ALG_SHA2_256 ? 64 : 128;
}

CR_STATUS CrHashInit(CR_HASH_CTX *Ctx, ONO_CRYPT_ALG Alg)
{
    Ctx->Alg = Alg;
    switch (Alg) {
    case ONO_ALG_SHA2_256: RtlSha256Init(&Ctx->U.S256); return CR_OK;
    case ONO_ALG_SHA2_384: RtlSha384Init(&Ctx->U.S512); return CR_OK;
    case ONO_ALG_SHA2_512: RtlSha512Init(&Ctx->U.S512); return CR_OK;
    default: return CR_NOT_SUPPORTED;
    }
}

void CrHashUpdate(CR_HASH_CTX *Ctx, const void *Data, size_t Length)
{
    if (Ctx->Alg == ONO_ALG_SHA2_256)
        RtlSha256Update(&Ctx->U.S256, Data, Length);
    else
        RtlSha512Update(&Ctx->U.S512, Data, Length);
}

void CrHashFinal(CR_HASH_CTX *Ctx, uint8_t *Digest)
{
    switch (Ctx->Alg) {
    case ONO_ALG_SHA2_256: RtlSha256Final(&Ctx->U.S256, Digest); break;
    case ONO_ALG_SHA2_384: RtlSha384Final(&Ctx->U.S512, Digest); break;
    default: RtlSha512Final(&Ctx->U.S512, Digest); break;
    }
    CrZeroize(Ctx, sizeof(*Ctx));
}

// Digest so far, the context staying usable (TLS transcript snapshots).
void CrHashPeek(const CR_HASH_CTX *Ctx, uint8_t *Digest)
{
    CR_HASH_CTX Copy = *Ctx;
    CrHashFinal(&Copy, Digest);
}

CR_STATUS CrHmac(ONO_CRYPT_ALG Alg, const void *Key, size_t KeyLength, const void *Data, size_t Length, uint8_t *Mac)
{
    size_t Hl = CrHashSize(Alg), Bl = BlockSize(Alg);
    if (!Hl)
        return CR_NOT_SUPPORTED;
    uint8_t K[128] = { 0 }, Pad[128], Inner[64];
    CR_HASH_CTX C;
    if (KeyLength > Bl) {
        CrHashInit(&C, Alg);
        CrHashUpdate(&C, Key, KeyLength);
        CrHashFinal(&C, K);
    } else {
        for (size_t i = 0; i < KeyLength; i++)
            K[i] = ((const uint8_t *)Key)[i];
    }
    for (size_t i = 0; i < Bl; i++)
        Pad[i] = K[i] ^ 0x36;
    CrHashInit(&C, Alg);
    CrHashUpdate(&C, Pad, Bl);
    CrHashUpdate(&C, Data, Length);
    CrHashFinal(&C, Inner);
    for (size_t i = 0; i < Bl; i++)
        Pad[i] = K[i] ^ 0x5C;
    CrHashInit(&C, Alg);
    CrHashUpdate(&C, Pad, Bl);
    CrHashUpdate(&C, Inner, Hl);
    CrHashFinal(&C, Mac);
    CrZeroize(K, sizeof(K));
    CrZeroize(Pad, sizeof(Pad));
    CrZeroize(Inner, sizeof(Inner));
    return CR_OK;
}

// PRK = HMAC(salt, IKM); an absent salt is HashLen zero bytes.
CR_STATUS CrHkdfExtract(ONO_CRYPT_ALG Alg, const void *Salt, size_t SaltLength, const void *Ikm, size_t IkmLength,
                        uint8_t *Prk)
{
    uint8_t Zero[64] = { 0 };
    size_t Hl = CrHashSize(Alg);
    if (!Hl)
        return CR_NOT_SUPPORTED;
    if (!Salt || !SaltLength) {
        Salt = Zero;
        SaltLength = Hl;
    }
    return CrHmac(Alg, Salt, SaltLength, Ikm, IkmLength, Prk);
}

CR_STATUS CrHkdfExpand(ONO_CRYPT_ALG Alg, const uint8_t *Prk, size_t PrkLength, const void *Info, size_t InfoLength,
                       void *Out, size_t OutLength)
{
    size_t Hl = CrHashSize(Alg);
    if (!Hl)
        return CR_NOT_SUPPORTED;
    if (OutLength > 255 * Hl || InfoLength > 1024)
        return CR_INVALID_PARAMETER;
    uint8_t T[64 + 1024 + 1], Block[64];
    size_t TLen = 0, Done = 0;
    for (uint8_t Counter = 1; Done < OutLength; Counter++) {
        // T(n) = HMAC(PRK, T(n-1) || info || n)
        size_t L = TLen;
        for (size_t i = 0; i < InfoLength; i++)
            T[L++] = ((const uint8_t *)Info)[i];
        T[L++] = Counter;
        CrHmac(Alg, Prk, PrkLength, T, L, Block);
        size_t Take = OutLength - Done < Hl ? OutLength - Done : Hl;
        for (size_t i = 0; i < Take; i++)
            ((uint8_t *)Out)[Done + i] = Block[i];
        Done += Take;
        for (size_t i = 0; i < Hl; i++)
            T[i] = Block[i];
        TLen = Hl;
    }
    CrZeroize(T, sizeof(T));
    CrZeroize(Block, sizeof(Block));
    return CR_OK;
}
