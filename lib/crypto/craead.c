// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Authenticated encryption with associated data:
//   - AES-256-GCM (NIST SP 800-38D), 96-bit nonces, 128-bit tags; AES from
//     craes.c (AES-NI or constant-time software), GHASH computed bit by bit
//     with masks (no table, no secret-dependent branch);
//   - ChaCha20-Poly1305 (RFC 8439), from Monocypher's ChaCha20 (IETF
//     variant) and Poly1305.
// Opening checks the tag in constant time before releasing any plaintext.

#include <onoos/cr.h>

#include "monocypher.h"

static uint64_t LoadBe64(const uint8_t *P)
{
    uint64_t V = 0;
    for (int i = 0; i < 8; i++)
        V = (V << 8) | P[i];
    return V;
}

static void StoreBe64(uint8_t *P, uint64_t V)
{
    for (int i = 7; i >= 0; i--) {
        P[i] = (uint8_t)V;
        V >>= 8;
    }
}

// ---------------------------------------------------------------------------
// GHASH (SP 800-38D section 6.3-6.4)
// ---------------------------------------------------------------------------

typedef struct {
    uint64_t H[2];      // hash subkey, big-endian halves
    uint64_t Y[2];      // running value
    uint8_t Buf[16];
    size_t Used;
} GHASH;

// Y = (Y ^ X) * H in GF(2^128), algorithm 1 of SP 800-38D, branch-free.
static void GhashMul(GHASH *G)
{
    uint64_t Z0 = 0, Z1 = 0, V0 = G->H[0], V1 = G->H[1];
    uint64_t X0 = G->Y[0], X1 = G->Y[1];
    for (int i = 0; i < 128; i++) {
        uint64_t Bit = i < 64 ? (X0 >> (63 - i)) & 1 : (X1 >> (127 - i)) & 1;
        uint64_t M = 0 - Bit;
        Z0 ^= V0 & M;
        Z1 ^= V1 & M;
        uint64_t Lsb = 0 - (V1 & 1);
        V1 = (V1 >> 1) | (V0 << 63);
        V0 = (V0 >> 1) ^ (0xE100000000000000ull & Lsb);
    }
    G->Y[0] = Z0;
    G->Y[1] = Z1;
}

static void GhashBlock(GHASH *G, const uint8_t B[16])
{
    G->Y[0] ^= LoadBe64(B);
    G->Y[1] ^= LoadBe64(B + 8);
    GhashMul(G);
}

// Absorbs Data, zero padding the last partial block when Pad is set.
static void GhashUpdate(GHASH *G, const uint8_t *Data, size_t Length)
{
    for (size_t i = 0; i < Length; i++) {
        G->Buf[G->Used++] = Data[i];
        if (G->Used == 16) {
            GhashBlock(G, G->Buf);
            G->Used = 0;
        }
    }
}

static void GhashPad(GHASH *G)
{
    if (G->Used) {
        for (size_t i = G->Used; i < 16; i++)
            G->Buf[i] = 0;
        GhashBlock(G, G->Buf);
        G->Used = 0;
    }
}

typedef struct {
    CR_AES256_KEY Key;          // must stay first: 16-byte aligned
    uint8_t J0[16];
} GCM_STATE;

static CR_STATUS GcmSetup(GCM_STATE *S, GHASH *G, const uint8_t Key[32], const uint8_t Nonce[12])
{
    CR_STATUS St = CrAes256SetKey(&S->Key, Key);
    if (St != CR_OK)
        return St;
    uint8_t Zero[16] = { 0 }, H[16];
    CrAes256EncryptBlock(&S->Key, Zero, H);
    G->H[0] = LoadBe64(H);
    G->H[1] = LoadBe64(H + 8);
    G->Y[0] = G->Y[1] = 0;
    G->Used = 0;
    CrZeroize(H, sizeof(H));
    for (int i = 0; i < 12; i++)
        S->J0[i] = Nonce[i];
    S->J0[12] = S->J0[13] = S->J0[14] = 0;
    S->J0[15] = 1;
    return CR_OK;
}

// GCTR from inc32(J0), four counter blocks per AES call.
static void GcmCtr(GCM_STATE *S, const uint8_t *In, uint8_t *Out, size_t Length)
{
    uint8_t Ctr[64], Ks[64];
    uint32_t C = ((uint32_t)S->J0[12] << 24) | ((uint32_t)S->J0[13] << 16) | ((uint32_t)S->J0[14] << 8) | S->J0[15];
    for (size_t Off = 0; Off < Length; Off += 64) {
        size_t N = (Length - Off + 15) / 16;
        if (N > 4)
            N = 4;
        for (size_t b = 0; b < N; b++) {
            C++;
            for (int i = 0; i < 12; i++)
                Ctr[16 * b + i] = S->J0[i];
            Ctr[16 * b + 12] = (uint8_t)(C >> 24);
            Ctr[16 * b + 13] = (uint8_t)(C >> 16);
            Ctr[16 * b + 14] = (uint8_t)(C >> 8);
            Ctr[16 * b + 15] = (uint8_t)C;
        }
        CrAes256EncryptBlocks(&S->Key, Ctr, Ks, N);
        size_t Take = Length - Off < 64 ? Length - Off : 64;
        for (size_t i = 0; i < Take; i++)
            Out[Off + i] = In[Off + i] ^ Ks[i];
    }
    CrZeroize(Ks, sizeof(Ks));
}

static void GcmTag(GCM_STATE *S, GHASH *G, size_t AdLength, size_t Length, uint8_t Tag[16])
{
    uint8_t L[16], Y[16];
    GhashPad(G);
    StoreBe64(L, (uint64_t)AdLength * 8);
    StoreBe64(L + 8, (uint64_t)Length * 8);
    GhashBlock(G, L);
    StoreBe64(Y, G->Y[0]);
    StoreBe64(Y + 8, G->Y[1]);
    uint8_t E[16];
    CrAes256EncryptBlock(&S->Key, S->J0, E);
    for (int i = 0; i < 16; i++)
        Tag[i] = Y[i] ^ E[i];
    CrZeroize(E, sizeof(E));
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 (RFC 8439 section 2.8)
// ---------------------------------------------------------------------------

static void PolyTail(crypto_poly1305_ctx *P, size_t Length)
{
    static const uint8_t Zero[16] = { 0 };
    if (Length & 15)
        crypto_poly1305_update(P, Zero, 16 - (Length & 15));
}

static void ChachaPolyTag(const uint8_t Key[32], const uint8_t Nonce[12], const uint8_t *Ad, size_t AdLength,
                          const uint8_t *Ct, size_t Length, uint8_t Tag[16])
{
    uint8_t PolyKey[64] = { 0 };
    crypto_chacha20_ietf(PolyKey, PolyKey, 64, Key, Nonce, 0);
    crypto_poly1305_ctx P;
    crypto_poly1305_init(&P, PolyKey);
    crypto_poly1305_update(&P, Ad, AdLength);
    PolyTail(&P, AdLength);
    crypto_poly1305_update(&P, Ct, Length);
    PolyTail(&P, Length);
    uint8_t Lens[16];
    for (int i = 0; i < 8; i++) {
        Lens[i] = (uint8_t)((uint64_t)AdLength >> (8 * i));
        Lens[8 + i] = (uint8_t)((uint64_t)Length >> (8 * i));
    }
    crypto_poly1305_update(&P, Lens, 16);
    crypto_poly1305_final(&P, Tag);
    CrZeroize(PolyKey, sizeof(PolyKey));
}

// ---------------------------------------------------------------------------
// Interface
// ---------------------------------------------------------------------------

static CR_STATUS Check(ONO_CRYPT_ALG Alg, size_t KeyLength, size_t NonceLength, const void *Ad, size_t AdLength,
                       const void *In, size_t Length)
{
    if (Alg != ONO_ALG_AES_256_GCM && Alg != ONO_ALG_CHACHA20_POLY1305)
        return CR_NOT_SUPPORTED;
    if (KeyLength != 32 || NonceLength != 12 || (!Ad && AdLength) || (!In && Length) ||
        Length > ((uint64_t)1 << 36) - 64)
        return CR_INVALID_PARAMETER;
    return CR_OK;
}

CR_STATUS CrAeadSeal(ONO_CRYPT_ALG Alg, const uint8_t *Key, size_t KeyLength, const uint8_t *Nonce,
                     size_t NonceLength, const void *Ad, size_t AdLength, const void *In, size_t Length, void *Out)
{
    CR_STATUS St = Check(Alg, KeyLength, NonceLength, Ad, AdLength, In, Length);
    if (St != CR_OK)
        return St;
    uint8_t *C = Out;
    if (Alg == ONO_ALG_CHACHA20_POLY1305) {
        crypto_chacha20_ietf(C, In, Length, Key, Nonce, 1);
        ChachaPolyTag(Key, Nonce, Ad, AdLength, C, Length, C + Length);
        return CR_OK;
    }
    GCM_STATE *S = CrAllocate(sizeof(GCM_STATE) + 16);
    if (!S)
        return CR_NO_MEMORY;
    GCM_STATE *A = (GCM_STATE *)(((uintptr_t)S + 15) & ~(uintptr_t)15);
    GHASH G;
    St = GcmSetup(A, &G, Key, Nonce);
    if (St == CR_OK) {
        GcmCtr(A, In, C, Length);
        GhashUpdate(&G, Ad, AdLength);
        GhashPad(&G);
        GhashUpdate(&G, C, Length);
        GcmTag(A, &G, AdLength, Length, C + Length);
    }
    CrZeroize(&G, sizeof(G));
    CrFree(S, sizeof(GCM_STATE) + 16);
    return St;
}

CR_STATUS CrAeadOpen(ONO_CRYPT_ALG Alg, const uint8_t *Key, size_t KeyLength, const uint8_t *Nonce,
                     size_t NonceLength, const void *Ad, size_t AdLength, const void *In, size_t InLength, void *Out)
{
    if (InLength < CR_AEAD_TAG_SIZE)
        return CR_INVALID_PARAMETER;
    size_t Length = InLength - CR_AEAD_TAG_SIZE;
    CR_STATUS St = Check(Alg, KeyLength, NonceLength, Ad, AdLength, In, Length);
    if (St != CR_OK)
        return St;
    const uint8_t *C = In;
    uint8_t Tag[16];
    GCM_STATE *S = NULL, *A = NULL;
    GHASH G;
    if (Alg == ONO_ALG_CHACHA20_POLY1305) {
        ChachaPolyTag(Key, Nonce, Ad, AdLength, C, Length, Tag);
    } else {
        S = CrAllocate(sizeof(GCM_STATE) + 16);
        if (!S)
            return CR_NO_MEMORY;
        A = (GCM_STATE *)(((uintptr_t)S + 15) & ~(uintptr_t)15);
        St = GcmSetup(A, &G, Key, Nonce);
        if (St != CR_OK) {
            CrFree(S, sizeof(GCM_STATE) + 16);
            return St;
        }
        GhashUpdate(&G, Ad, AdLength);
        GhashPad(&G);
        GhashUpdate(&G, C, Length);
        GcmTag(A, &G, AdLength, Length, Tag);
    }
    uint8_t Diff = 0;
    for (int i = 0; i < 16; i++)
        Diff |= Tag[i] ^ C[Length + i];
    if (Diff == 0) {
        if (Alg == ONO_ALG_CHACHA20_POLY1305)
            crypto_chacha20_ietf(Out, C, Length, Key, Nonce, 1);
        else
            GcmCtr(A, C, Out, Length);
    }
    if (S) {
        CrZeroize(&G, sizeof(G));
        CrFree(S, sizeof(GCM_STATE) + 16);
    }
    CrZeroize(Tag, sizeof(Tag));
    return Diff == 0 ? CR_OK : CR_DECRYPT_FAILED;
}
