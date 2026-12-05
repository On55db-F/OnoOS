// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Stateful hash-based signatures, SHA-256 parameter sets (NIST SP 800-208):
//
//   - HSS/LMS, RFC 8554 ("Leighton-Micali Hash-Based Signatures"): LM-OTS
//     with W = 1, 2, 4, 8 and LMS trees of height 5 to 25, any number of
//     HSS levels up to 8;
//   - XMSS, RFC 8391 ("XMSS: eXtended Merkle Signature Scheme"): the
//     single-tree parameter sets XMSS-SHA2_10_256, _16_256 and _20_256.
//
// Their security rests only on SHA-256, which makes them the conservative
// choice for keys that must last a very long time and sign rarely: firmware
// and boot components. The signer must never reuse a one-time key, so
// signing is stateful; it exists only in host tools (ONOOS_CRYPTO_SIGNING),
// with the index chosen by the caller. The kernel and the loader only verify.
//
// Written from the two RFCs. Verification handles public data only and needs
// no constant-time care; the signing side (host only) derives one-time keys
// from a seed as RFC 8554 Appendix A describes (for XMSS, the same idea with
// the RFC 8391 PRF).
//
// Messages are domain-separated like Ed25519 in this provider: the signed
// message is len(Context) || Context || Message.

#include <onoos/cr.h>
#include <onoos/crypto.h>

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static uint32_t Get32(const uint8_t *P)
{
    return ((uint32_t)P[0] << 24) | ((uint32_t)P[1] << 16) | ((uint32_t)P[2] << 8) | P[3];
}

static void Put32(uint8_t *P, uint32_t V)
{
    P[0] = (uint8_t)(V >> 24);
    P[1] = (uint8_t)(V >> 16);
    P[2] = (uint8_t)(V >> 8);
    P[3] = (uint8_t)V;
}

static void Put16(uint8_t *P, uint16_t V)
{
    P[0] = (uint8_t)(V >> 8);
    P[1] = (uint8_t)V;
}

static bool Same(const uint8_t *A, const uint8_t *B, size_t N)
{
    uint8_t D = 0;
    for (size_t i = 0; i < N; i++)
        D |= A[i] ^ B[i];
    return D == 0;
}

static void Copy(uint8_t *D, const uint8_t *S, size_t N)
{
    for (size_t i = 0; i < N; i++)
        D[i] = S[i];
}

// The message a signature covers: len(Context) || Context || Data, or Data
// alone (Raw: HSS intermediate public keys, as RFC 8554 signs them).
typedef struct {
    bool Raw;
    const void *Context;
    size_t ContextLength;
    const void *Data;
    size_t Length;
} HBS_MSG;

static void HashMessage(SHA256_CONTEXT *C, const HBS_MSG *M)
{
    if (!M->Raw) {
        uint8_t L = (uint8_t)M->ContextLength;
        RtlSha256Update(C, &L, 1);
        RtlSha256Update(C, M->Context, M->ContextLength);
    }
    RtlSha256Update(C, M->Data, M->Length);
}

// ===========================================================================
// LMS / HSS (RFC 8554)
// ===========================================================================

#define LMS_N 32
#define D_PBLC 0x8080
#define D_MESG 0x8181
#define D_LEAF 0x8282
#define D_INTR 0x8383

typedef struct {
    uint32_t Type;
    uint8_t W, Ls;
    uint16_t P;
} LMOTS_PARAMS;

static const LMOTS_PARAMS LmotsParams[] = {
    { CR_LMOTS_SHA256_N32_W1, 1, 7, 265 },
    { CR_LMOTS_SHA256_N32_W2, 2, 6, 133 },
    { CR_LMOTS_SHA256_N32_W4, 4, 4, 67 },
    { CR_LMOTS_SHA256_N32_W8, 8, 0, 34 },
};

static const LMOTS_PARAMS *GetLmots(uint32_t Type)
{
    for (size_t i = 0; i < sizeof(LmotsParams) / sizeof(LmotsParams[0]); i++)
        if (LmotsParams[i].Type == Type)
            return &LmotsParams[i];
    return NULL;
}

static int LmsHeight(uint32_t Type)   // 0 if unknown
{
    return Type >= CR_LMS_SHA256_M32_H5 && Type <= CR_LMS_SHA256_M32_H25 ? 5 * (int)(Type - 4) : 0;
}

static size_t LmotsSigSize(const LMOTS_PARAMS *P) { return 4 + LMS_N + (size_t)P->P * LMS_N; }

// coef(S, i, w) of RFC 8554 section 3.1.3.
static unsigned Coef(const uint8_t *S, unsigned i, unsigned W)
{
    unsigned Mask = (1u << W) - 1;
    return (S[i * W / 8] >> (8 - (W * (i % (8 / W)) + W))) & Mask;
}

// Q || Cksm(Q), RFC 8554 section 4.4.
static void QWithChecksum(const LMOTS_PARAMS *P, const uint8_t Q[32], uint8_t Out[34])
{
    unsigned Sum = 0, Max = (1u << P->W) - 1;
    for (unsigned i = 0; i < LMS_N * 8 / P->W; i++)
        Sum += Max - Coef(Q, i, P->W);
    Sum <<= P->Ls;
    Copy(Out, Q, 32);
    Out[32] = (uint8_t)(Sum >> 8);
    Out[33] = (uint8_t)Sum;
}

// tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp) for j in [From, To).
static void Chain(const uint8_t I[16], uint32_t Q, uint16_t Index, unsigned From, unsigned To, uint8_t Tmp[32])
{
    uint8_t Pre[16 + 4 + 2 + 1];
    Copy(Pre, I, 16);
    Put32(Pre + 16, Q);
    Put16(Pre + 20, Index);
    for (unsigned j = From; j < To; j++) {
        SHA256_CONTEXT C;
        Pre[22] = (uint8_t)j;
        RtlSha256Init(&C);
        RtlSha256Update(&C, Pre, sizeof(Pre));
        RtlSha256Update(&C, Tmp, 32);
        RtlSha256Final(&C, Tmp);
    }
}

// Algorithm 4b: the candidate one-time public key Kc from a signature.
static bool LmotsCandidate(const LMOTS_PARAMS *P, const uint8_t I[16], uint32_t Q, const uint8_t *Sig,
                           const HBS_MSG *M, uint8_t Kc[32])
{
    if (Get32(Sig) != P->Type)
        return false;
    const uint8_t *Cv = Sig + 4, *Y = Sig + 4 + LMS_N;
    uint8_t Hdr[16 + 4 + 2], Qv[32], Qc[34], Tmp[32];
    Copy(Hdr, I, 16);
    Put32(Hdr + 16, Q);
    Put16(Hdr + 20, D_MESG);
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Hdr, sizeof(Hdr));
    RtlSha256Update(&C, Cv, LMS_N);
    HashMessage(&C, M);
    RtlSha256Final(&C, Qv);
    QWithChecksum(P, Qv, Qc);

    SHA256_CONTEXT K;
    Put16(Hdr + 20, D_PBLC);
    RtlSha256Init(&K);
    RtlSha256Update(&K, Hdr, sizeof(Hdr));
    for (unsigned i = 0; i < P->P; i++) {
        Copy(Tmp, Y + (size_t)i * LMS_N, 32);
        Chain(I, Q, (uint16_t)i, Coef(Qc, i, P->W), (1u << P->W) - 1, Tmp);
        RtlSha256Update(&K, Tmp, 32);
    }
    RtlSha256Final(&K, Kc);
    return true;
}

static void LeafHash(const uint8_t I[16], uint32_t Node, const uint8_t K[32], uint8_t Out[32])
{
    uint8_t Hdr[22];
    Copy(Hdr, I, 16);
    Put32(Hdr + 16, Node);
    Put16(Hdr + 20, D_LEAF);
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Hdr, sizeof(Hdr));
    RtlSha256Update(&C, K, 32);
    RtlSha256Final(&C, Out);
}

static void InteriorHash(const uint8_t I[16], uint32_t Node, const uint8_t L[32], const uint8_t R[32],
                         uint8_t Out[32])
{
    uint8_t Hdr[22];
    Copy(Hdr, I, 16);
    Put32(Hdr + 16, Node);
    Put16(Hdr + 20, D_INTR);
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Hdr, sizeof(Hdr));
    RtlSha256Update(&C, L, 32);
    RtlSha256Update(&C, R, 32);
    RtlSha256Final(&C, Out);
}

// Size of the LMS signature at Sig (Avail bytes there), 0 if malformed.
static size_t LmsSignatureSize(const uint8_t *Sig, size_t Avail, uint32_t ExpectLms, uint32_t ExpectOts)
{
    if (Avail < 8)
        return 0;
    const LMOTS_PARAMS *P = GetLmots(Get32(Sig + 4));
    if (!P || P->Type != ExpectOts)
        return 0;
    size_t Off = 4 + LmotsSigSize(P);
    if (Avail < Off + 4 || Get32(Sig + Off) != ExpectLms)
        return 0;
    size_t Size = Off + 4 + (size_t)LmsHeight(ExpectLms) * LMS_N;
    return Size <= Avail ? Size : 0;
}

// Algorithm 6a. Pub is an LMS public key (56 bytes), Sig exactly one LMS
// signature (its size checked by the caller).
static bool LmsVerify(const uint8_t *Pub, const uint8_t *Sig, const HBS_MSG *M)
{
    uint32_t LmsType = Get32(Pub), OtsType = Get32(Pub + 4);
    const uint8_t *I = Pub + 8, *T1 = Pub + 24;
    int H = LmsHeight(LmsType);
    const LMOTS_PARAMS *P = GetLmots(OtsType);
    if (!H || !P)
        return false;
    uint32_t Q = Get32(Sig);
    if (Q >= (1u << H))
        return false;
    uint8_t Kc[32], Tmp[32];
    if (!LmotsCandidate(P, I, Q, Sig + 4, M, Kc))
        return false;
    const uint8_t *Path = Sig + 4 + LmotsSigSize(P) + 4;
    uint32_t Node = (1u << H) + Q;
    LeafHash(I, Node, Kc, Tmp);
    for (int i = 0; Node > 1; i++, Node >>= 1) {
        if (Node & 1)
            InteriorHash(I, Node / 2, Path + (size_t)i * LMS_N, Tmp, Tmp);
        else
            InteriorHash(I, Node / 2, Tmp, Path + (size_t)i * LMS_N, Tmp);
    }
    return Same(Tmp, T1, 32);
}

// HSS (RFC 8554 section 6.3). PublicKey = u32 L || LMS public key; the
// signature = u32 Nspk || (LMS signature || LMS public key) * Nspk || LMS
// signature, Nspk = L - 1. Each intermediate public key is signed as a
// message without context.
static CR_STATUS HssVerify(const uint8_t *PublicKey, size_t PublicKeySize, const void *Context,
                           size_t ContextLength, const void *Message, size_t Length, const uint8_t *Sig,
                           size_t SigSize)
{
    if (PublicKeySize != CR_HSS_PUBLIC_KEY_SIZE)
        return CR_INVALID_PARAMETER;
    uint32_t Levels = Get32(PublicKey);
    if (Levels < 1 || Levels > 8 || SigSize < 4 || Get32(Sig) != Levels - 1)
        return CR_BAD_SIGNATURE;
    const uint8_t *Pub = PublicKey + 4;
    size_t Off = 4;
    for (uint32_t l = 0; l < Levels; l++) {
        size_t S = LmsSignatureSize(Sig + Off, SigSize - Off, Get32(Pub), Get32(Pub + 4));
        if (!S)
            return CR_BAD_SIGNATURE;
        if (l + 1 < Levels) {
            const uint8_t *Next = Sig + Off + S;
            if (SigSize - Off - S < CR_LMS_PUBLIC_KEY_SIZE || !LmsHeight(Get32(Next)) || !GetLmots(Get32(Next + 4)))
                return CR_BAD_SIGNATURE;
            // The child key is signed as a raw message: no context prefix.
            HBS_MSG Child = { true, NULL, 0, Next, CR_LMS_PUBLIC_KEY_SIZE };
            if (!LmsVerify(Pub, Sig + Off, &Child))
                return CR_BAD_SIGNATURE;
            Pub = Next;
            Off += S + CR_LMS_PUBLIC_KEY_SIZE;
        } else {
            if (Off + S != SigSize)
                return CR_BAD_SIGNATURE;
            HBS_MSG Msg = { false, Context, ContextLength, Message, Length };
            if (!LmsVerify(Pub, Sig + Off, &Msg))
                return CR_BAD_SIGNATURE;
        }
    }
    return CR_OK;
}

// ===========================================================================
// XMSS (RFC 8391), SHA-256, n = 32, w = 16, single tree
// ===========================================================================

#define XN 32
#define XW 16
#define XLEN1 64
#define XLEN2 3
#define XLEN (XLEN1 + XLEN2)

static int XmssHeight(uint32_t Oid)
{
    switch (Oid) {
    case CR_XMSS_SHA2_10_256: return 10;
    case CR_XMSS_SHA2_16_256: return 16;
    case CR_XMSS_SHA2_20_256: return 20;
    default: return 0;
    }
}

// ADRS (RFC 8391 section 2.5): eight 32-bit words, big-endian.
enum { A_LAYER = 0, A_TREE_HI = 1, A_TREE_LO = 2, A_TYPE = 3, A_W4 = 4, A_W5 = 5, A_W6 = 6, A_KEYMASK = 7 };
typedef uint32_t ADRS[8];

// SHA-256(toByte(Domain, 32) || Key || M1 || M2).
static void XHash(uint8_t Domain, const uint8_t *Key, size_t KeyLength, const void *M1, size_t L1, const void *M2,
                  size_t L2, uint8_t Out[XN])
{
    uint8_t Pad[XN] = { 0 };
    Pad[XN - 1] = Domain;
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Pad, XN);
    RtlSha256Update(&C, Key, KeyLength);
    if (L1)
        RtlSha256Update(&C, M1, L1);
    if (L2)
        RtlSha256Update(&C, M2, L2);
    RtlSha256Final(&C, Out);
}

static void AdrsBytes(const ADRS A, uint8_t Out[32])
{
    for (int i = 0; i < 8; i++)
        Put32(Out + 4 * i, A[i]);
}

static void Prf(const uint8_t Seed[XN], const ADRS A, uint8_t Out[XN])
{
    uint8_t B[32];
    AdrsBytes(A, B);
    XHash(3, Seed, XN, B, 32, NULL, 0, Out);
}

// chain(X, i, s, SEED, ADRS), RFC 8391 algorithm 2.
static void XChain(uint8_t Tmp[XN], unsigned Start, unsigned Steps, const uint8_t Seed[XN], ADRS A)
{
    uint8_t Key[XN], Bm[XN];
    for (unsigned j = Start; j < Start + Steps; j++) {
        A[A_W6] = j;
        A[A_KEYMASK] = 0;
        Prf(Seed, A, Key);
        A[A_KEYMASK] = 1;
        Prf(Seed, A, Bm);
        for (int b = 0; b < XN; b++)
            Tmp[b] ^= Bm[b];
        XHash(0, Key, XN, Tmp, XN, NULL, 0, Tmp);
    }
}

// base_w of the message digest followed by its checksum (algorithms 1, 6).
static void XBaseW(const uint8_t M[XN], uint8_t Out[XLEN])
{
    unsigned Csum = 0;
    for (int i = 0; i < XLEN1; i++) {
        Out[i] = (uint8_t)((M[i / 2] >> (i & 1 ? 0 : 4)) & 15);
        Csum += XW - 1 - Out[i];
    }
    Csum <<= 4;   // 8 - ((len_2 * lg(w)) % 8)
    uint8_t Cb[2] = { (uint8_t)(Csum >> 8), (uint8_t)Csum };
    for (int i = 0; i < XLEN2; i++)
        Out[XLEN1 + i] = (uint8_t)((Cb[i / 2] >> (i & 1 ? 0 : 4)) & 15);
}

// RAND_HASH(LEFT, RIGHT, SEED, ADRS), algorithm 7.
static void RandHash(const uint8_t L[XN], const uint8_t R[XN], const uint8_t Seed[XN], ADRS A, uint8_t Out[XN])
{
    uint8_t Key[XN], Bm0[XN], Bm1[XN], In[2 * XN];
    A[A_KEYMASK] = 0;
    Prf(Seed, A, Key);
    A[A_KEYMASK] = 1;
    Prf(Seed, A, Bm0);
    A[A_KEYMASK] = 2;
    Prf(Seed, A, Bm1);
    for (int b = 0; b < XN; b++) {
        In[b] = L[b] ^ Bm0[b];
        In[XN + b] = R[b] ^ Bm1[b];
    }
    XHash(1, Key, XN, In, 2 * XN, NULL, 0, Out);
}

// ltree, algorithm 8 (Pk is overwritten).
static void LTree(uint8_t Pk[XLEN][XN], const uint8_t Seed[XN], uint32_t Index, uint8_t Out[XN])
{
    ADRS A = { 0 };
    A[A_TYPE] = 1;
    A[A_W4] = Index;
    unsigned Len = XLEN;
    A[A_W5] = 0;
    while (Len > 1) {
        for (unsigned i = 0; i < Len / 2; i++) {
            A[A_W6] = i;
            RandHash(Pk[2 * i], Pk[2 * i + 1], Seed, A, Pk[i]);
        }
        if (Len & 1)
            Copy(Pk[Len / 2], Pk[Len - 1], XN);
        Len = (Len + 1) / 2;
        A[A_W5]++;
    }
    Copy(Out, Pk[0], XN);
}

// XMSS_rootFromSig (algorithm 13) and the comparison of algorithm 14.
static CR_STATUS XmssVerify(const uint8_t *PublicKey, size_t PublicKeySize, const void *Context,
                            size_t ContextLength, const void *Message, size_t Length, const uint8_t *Sig,
                            size_t SigSize)
{
    if (PublicKeySize != CR_XMSS_PUBLIC_KEY_SIZE)
        return CR_INVALID_PARAMETER;
    int H = XmssHeight(Get32(PublicKey));
    if (!H)
        return CR_BAD_SIGNATURE;
    const uint8_t *Root = PublicKey + 4, *Seed = PublicKey + 4 + XN;
    if (SigSize != 4 + XN + (size_t)XLEN * XN + (size_t)H * XN)
        return CR_BAD_SIGNATURE;
    uint32_t Idx = Get32(Sig);
    if (H < 32 && Idx >= (1u << H))
        return CR_BAD_SIGNATURE;
    const uint8_t *R = Sig + 4, *Ots = Sig + 4 + XN, *Auth = Ots + XLEN * XN;

    // M' = H_msg(r || root || toByte(idx_sig, n), M)
    uint8_t Key[3 * XN] = { 0 }, Mp[XN];
    Copy(Key, R, XN);
    Copy(Key + XN, Root, XN);
    Put32(Key + 3 * XN - 4, Idx);
    uint8_t Pad[XN] = { 0 };
    Pad[XN - 1] = 2;
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Pad, XN);
    RtlSha256Update(&C, Key, sizeof(Key));
    HBS_MSG Msg = { false, Context, ContextLength, Message, Length };
    HashMessage(&C, &Msg);
    RtlSha256Final(&C, Mp);

    uint8_t (*Pk)[XN] = CrAllocate(XLEN * XN);
    if (!Pk)
        return CR_NO_MEMORY;
    uint8_t W[XLEN], Node[XN];
    XBaseW(Mp, W);
    ADRS A = { 0 };
    A[A_TYPE] = 0;
    A[A_W4] = Idx;
    for (int i = 0; i < XLEN; i++) {
        A[A_W5] = (uint32_t)i;
        Copy(Pk[i], Ots + (size_t)i * XN, XN);
        XChain(Pk[i], W[i], XW - 1 - W[i], Seed, A);
    }
    LTree(Pk, Seed, Idx, Node);
    CrFree(Pk, XLEN * XN);

    ADRS T = { 0 };
    T[A_TYPE] = 2;
    for (int k = 0; k < H; k++) {
        T[A_W5] = (uint32_t)k;
        T[A_W6] = Idx >> (k + 1);
        if (((Idx >> k) & 1) == 0)
            RandHash(Node, Auth + (size_t)k * XN, Seed, T, Node);
        else
            RandHash(Auth + (size_t)k * XN, Node, Seed, T, Node);
    }
    return Same(Node, Root, XN) ? CR_OK : CR_BAD_SIGNATURE;
}

// ===========================================================================
// Entry point used by CrSignatureVerify
// ===========================================================================

CR_STATUS CrHbsVerify(ONO_CRYPT_ALG Alg, const uint8_t *PublicKey, size_t PublicKeySize, const void *Context,
                      size_t ContextLength, const void *Message, size_t Length, const uint8_t *Signature,
                      size_t SignatureSize)
{
    if (!PublicKey || !Signature || ContextLength > 255 || (!Context && ContextLength) || (!Message && Length) ||
        SignatureSize > CR_HBS_MAX_SIGNATURE_SIZE)
        return CR_INVALID_PARAMETER;
    switch (Alg) {
    case ONO_ALG_HSS_LMS_SHA256:
        return HssVerify(PublicKey, PublicKeySize, Context, ContextLength, Message, Length, Signature,
                         SignatureSize);
    case ONO_ALG_XMSS_SHA2_256:
        return XmssVerify(PublicKey, PublicKeySize, Context, ContextLength, Message, Length, Signature,
                          SignatureSize);
    default:
        return CR_NOT_SUPPORTED;
    }
}

size_t CrHssSignatureSize(uint32_t Levels, const uint32_t *LmsTypes, const uint32_t *OtsTypes)
{
    if (Levels < 1 || Levels > 8)
        return 0;
    size_t Size = 4;
    for (uint32_t l = 0; l < Levels; l++) {
        const LMOTS_PARAMS *P = GetLmots(OtsTypes[l]);
        int H = LmsHeight(LmsTypes[l]);
        if (!P || !H)
            return 0;
        Size += 4 + LmotsSigSize(P) + 4 + (size_t)H * LMS_N;
        if (l + 1 < Levels)
            Size += CR_LMS_PUBLIC_KEY_SIZE;
    }
    return Size;
}

size_t CrXmssSignatureSize(uint32_t Oid)
{
    int H = XmssHeight(Oid);
    return H ? 4 + XN + (size_t)XLEN * XN + (size_t)H * XN : 0;
}

#ifdef ONOOS_CRYPTO_SIGNING
// ===========================================================================
// Signing, host tools only. Trees are recomputed for every signature, which
// is fine for the rare signatures of firmware and boot images with heights
// up to 15 (HSS) or 16 (XMSS); the caller owns the state (next index) and
// must never reuse an index.
// ===========================================================================

// Per-tree secrets: I and SEED of HSS level L, tree T, from the master seed.
static void LmsTreeSecrets(const uint8_t Master[32], uint32_t Level, uint64_t Tree, uint8_t I[16],
                           uint8_t Seed[32])
{
    uint8_t Info[16] = "OnoOS HSS tree";
    Info[14] = (uint8_t)Level;
    uint8_t Salt[8], Out[48];
    for (int i = 0; i < 8; i++)
        Salt[i] = (uint8_t)(Tree >> (8 * i));
    CrHkdfSha512(Salt, sizeof(Salt), Master, 32, Info, sizeof(Info), Out, sizeof(Out));
    Copy(I, Out, 16);
    Copy(Seed, Out + 16, 32);
    CrZeroize(Out, sizeof(Out));
}

// x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED) (RFC 8554 appendix A).
static void OtsSecret(const uint8_t I[16], const uint8_t Seed[32], uint32_t Q, uint16_t Index, uint8_t Out[32])
{
    uint8_t Hdr[23];
    Copy(Hdr, I, 16);
    Put32(Hdr + 16, Q);
    Put16(Hdr + 20, Index);
    Hdr[22] = 0xFF;
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Hdr, sizeof(Hdr));
    RtlSha256Update(&C, Seed, 32);
    RtlSha256Final(&C, Out);
}

static void OtsPublic(const LMOTS_PARAMS *P, const uint8_t I[16], const uint8_t Seed[32], uint32_t Q,
                      uint8_t K[32])
{
    uint8_t Hdr[22], Tmp[32];
    Copy(Hdr, I, 16);
    Put32(Hdr + 16, Q);
    Put16(Hdr + 20, D_PBLC);
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Hdr, sizeof(Hdr));
    for (unsigned i = 0; i < P->P; i++) {
        OtsSecret(I, Seed, Q, (uint16_t)i, Tmp);
        Chain(I, Q, (uint16_t)i, 0, (1u << P->W) - 1, Tmp);
        RtlSha256Update(&C, Tmp, 32);
    }
    RtlSha256Final(&C, K);
    CrZeroize(Tmp, sizeof(Tmp));
}

// The whole tree, T[1 .. 2^(H+1) - 1] (T[r] at offset 32 r).
static uint8_t *LmsTree(const LMOTS_PARAMS *P, int H, const uint8_t I[16], const uint8_t Seed[32])
{
    size_t Nodes = (size_t)2 << H;
    uint8_t *T = CrAllocate(Nodes * 32);
    if (!T)
        return NULL;
    uint32_t Leaves = 1u << H;
    for (uint32_t q = 0; q < Leaves; q++) {
        uint8_t K[32];
        OtsPublic(P, I, Seed, q, K);
        LeafHash(I, Leaves + q, K, T + (size_t)(Leaves + q) * 32);
    }
    for (uint32_t r = Leaves - 1; r >= 1; r--)
        InteriorHash(I, r, T + (size_t)2 * r * 32, T + (size_t)(2 * r + 1) * 32, T + (size_t)r * 32);
    return T;
}

// One LMS signature by tree (I, Seed) with leaf Q; writes the signature and
// the tree's public key.
static CR_STATUS LmsSign(uint32_t LmsType, uint32_t OtsType, const uint8_t I[16], const uint8_t Seed[32], uint32_t Q,
                         const HBS_MSG *M, uint8_t *Sig, uint8_t Pub[CR_LMS_PUBLIC_KEY_SIZE])
{
    const LMOTS_PARAMS *P = GetLmots(OtsType);
    int H = LmsHeight(LmsType);
    uint8_t *T = LmsTree(P, H, I, Seed);
    if (!T)
        return CR_NO_MEMORY;
    Put32(Pub, LmsType);
    Put32(Pub + 4, OtsType);
    Copy(Pub + 8, I, 16);
    Copy(Pub + 24, T + 32, 32);

    // Algorithm 3: C, Q, then y[i] = chain(x[i], 0, coef).
    uint8_t *Ots = Sig + 4;
    Put32(Sig, Q);
    Put32(Ots, OtsType);
    uint8_t *Cv = Ots + 4, *Y = Ots + 4 + LMS_N;
    CR_STATUS S = CrRandomBytes(Cv, LMS_N);
    if (S != CR_OK) {
        CrFree(T, (size_t)64 << H);
        return S;
    }
    uint8_t Hdr[22], Qv[32], Qc[34];
    Copy(Hdr, I, 16);
    Put32(Hdr + 16, Q);
    Put16(Hdr + 20, D_MESG);
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Hdr, sizeof(Hdr));
    RtlSha256Update(&C, Cv, LMS_N);
    HashMessage(&C, M);
    RtlSha256Final(&C, Qv);
    QWithChecksum(P, Qv, Qc);
    for (unsigned i = 0; i < P->P; i++) {
        uint8_t *Yi = Y + (size_t)i * LMS_N;
        OtsSecret(I, Seed, Q, (uint16_t)i, Yi);
        Chain(I, Q, (uint16_t)i, 0, Coef(Qc, i, P->W), Yi);
    }
    uint8_t *After = Ots + LmotsSigSize(P);
    Put32(After, LmsType);
    uint32_t Node = (1u << H) + Q;
    for (int i = 0; i < H; i++, Node >>= 1)
        Copy(After + 4 + (size_t)i * LMS_N, T + (size_t)(Node ^ 1) * 32, 32);
    CrFree(T, (size_t)64 << H);
    return CR_OK;
}

// One LMS tree's public key from its I and SEED (RFC 8554 appendix A
// derivation): checks the key generation against the RFC test vectors.
CR_STATUS CrLmsPublicKeyFromSeed(uint32_t LmsType, uint32_t OtsType, const uint8_t I[16], const uint8_t Seed[32],
                                 uint8_t PublicKey[CR_LMS_PUBLIC_KEY_SIZE])
{
    const LMOTS_PARAMS *P = GetLmots(OtsType);
    int H = LmsHeight(LmsType);
    if (!P || !H || H > 15)
        return CR_NOT_SUPPORTED;
    uint8_t *T = LmsTree(P, H, I, Seed);
    if (!T)
        return CR_NO_MEMORY;
    Put32(PublicKey, LmsType);
    Put32(PublicKey + 4, OtsType);
    Copy(PublicKey + 8, I, 16);
    Copy(PublicKey + 24, T + 32, 32);
    CrFree(T, (size_t)64 << H);
    return CR_OK;
}

static CR_STATUS HssCheckParams(const CR_HSS_PARAMS *Params)
{
    if (Params->Levels < 1 || Params->Levels > 8)
        return CR_INVALID_PARAMETER;
    for (uint32_t l = 0; l < Params->Levels; l++)
        if (!GetLmots(Params->OtsTypes[l]) || LmsHeight(Params->LmsTypes[l]) < 5 ||
            LmsHeight(Params->LmsTypes[l]) > 15)   // host signer: trees are recomputed
            return CR_NOT_SUPPORTED;
    return CR_OK;
}

CR_STATUS CrHssKeyPair(const CR_HSS_PARAMS *Params, const uint8_t Master[32], uint8_t PublicKey[CR_HSS_PUBLIC_KEY_SIZE])
{
    CR_STATUS S = HssCheckParams(Params);
    if (S != CR_OK)
        return S;
    uint8_t I[16], Seed[32];
    LmsTreeSecrets(Master, 0, 0, I, Seed);
    int H = LmsHeight(Params->LmsTypes[0]);
    uint8_t *T = LmsTree(GetLmots(Params->OtsTypes[0]), H, I, Seed);
    if (!T)
        return CR_NO_MEMORY;
    Put32(PublicKey, Params->Levels);
    Put32(PublicKey + 4, Params->LmsTypes[0]);
    Put32(PublicKey + 8, Params->OtsTypes[0]);
    Copy(PublicKey + 12, I, 16);
    Copy(PublicKey + 28, T + 32, 32);
    CrFree(T, (size_t)64 << H);
    CrZeroize(Seed, sizeof(Seed));
    return CR_OK;
}

CR_STATUS CrHssSign(const CR_HSS_PARAMS *Params, const uint8_t Master[32], uint64_t Index, const void *Context,
                    size_t ContextLength, const void *Message, size_t Length, uint8_t *Signature,
                    size_t SignatureSize)
{
    CR_STATUS S = HssCheckParams(Params);
    if (S != CR_OK)
        return S;
    if (ContextLength > 255 || SignatureSize != CrHssSignatureSize(Params->Levels, Params->LmsTypes, Params->OtsTypes))
        return CR_INVALID_PARAMETER;
    int Bits = 0;
    for (uint32_t l = 0; l < Params->Levels; l++)
        Bits += LmsHeight(Params->LmsTypes[l]);
    if (Bits < 64 && Index >> Bits)
        return CR_INVALID_PARAMETER;   // key exhausted
    Put32(Signature, Params->Levels - 1);
    uint8_t *Out = Signature + 4;
    uint64_t Tree = 0;                  // index of the tree at this level
    int Remaining = Bits;
    uint8_t Pub[CR_LMS_PUBLIC_KEY_SIZE], ChildPub[CR_LMS_PUBLIC_KEY_SIZE];
    for (uint32_t l = 0; l < Params->Levels; l++) {
        int H = LmsHeight(Params->LmsTypes[l]);
        Remaining -= H;
        uint32_t Q = (uint32_t)((Index >> Remaining) & ((1u << H) - 1));
        uint8_t I[16], Seed[32];
        LmsTreeSecrets(Master, l, Tree, I, Seed);
        uint8_t *LmsSig = Out;
        size_t SigLen = 4 + LmotsSigSize(GetLmots(Params->OtsTypes[l])) + 4 + (size_t)H * LMS_N;
        uint64_t ChildTree = (Tree << H) | Q;
        if (l + 1 < Params->Levels) {
            // Sign the child tree's public key.
            uint8_t CI[16], CSeed[32];
            LmsTreeSecrets(Master, l + 1, ChildTree, CI, CSeed);
            int CH = LmsHeight(Params->LmsTypes[l + 1]);
            uint8_t *CT = LmsTree(GetLmots(Params->OtsTypes[l + 1]), CH, CI, CSeed);
            if (!CT)
                return CR_NO_MEMORY;
            Put32(ChildPub, Params->LmsTypes[l + 1]);
            Put32(ChildPub + 4, Params->OtsTypes[l + 1]);
            Copy(ChildPub + 8, CI, 16);
            Copy(ChildPub + 24, CT + 32, 32);
            CrFree(CT, (size_t)64 << CH);
            CrZeroize(CSeed, sizeof(CSeed));
            HBS_MSG M = { true, NULL, 0, ChildPub, sizeof(ChildPub) };
            S = LmsSign(Params->LmsTypes[l], Params->OtsTypes[l], I, Seed, Q, &M, LmsSig, Pub);
            Copy(Out + SigLen, ChildPub, sizeof(ChildPub));
            Out += SigLen + sizeof(ChildPub);
        } else {
            HBS_MSG M = { false, Context, ContextLength, Message, Length };
            S = LmsSign(Params->LmsTypes[l], Params->OtsTypes[l], I, Seed, Q, &M, LmsSig, Pub);
            Out += SigLen;
        }
        CrZeroize(Seed, sizeof(Seed));
        if (S != CR_OK)
            return S;
        Tree = ChildTree;
    }
    return CR_OK;
}

// XMSS keys: SK_SEED, SK_PRF and PUB_SEED expanded from a 32-byte master seed.
static void XmssSecrets(const uint8_t Master[32], uint8_t SkSeed[XN], uint8_t SkPrf[XN], uint8_t PubSeed[XN])
{
    uint8_t Out[3 * XN];
    CrHkdfSha512(NULL, 0, Master, 32, "OnoOS XMSS key", 14, Out, sizeof(Out));
    Copy(SkSeed, Out, XN);
    Copy(SkPrf, Out + XN, XN);
    Copy(PubSeed, Out + 2 * XN, XN);
    CrZeroize(Out, sizeof(Out));
}

// WOTS+ secret element i of leaf Idx: SHA-256(toByte(4, 32) || SK_SEED ||
// PUB_SEED || ADRS) (the keygen PRF of the reference implementation).
static void WotsSecret(const uint8_t SkSeed[XN], const uint8_t PubSeed[XN], uint32_t Idx, uint32_t i, uint8_t Out[XN])
{
    ADRS A = { 0 };
    A[A_W4] = Idx;
    A[A_W5] = i;
    uint8_t B[32];
    AdrsBytes(A, B);
    XHash(4, SkSeed, XN, PubSeed, XN, B, 32, Out);
}

static void XmssLeaf(const uint8_t SkSeed[XN], const uint8_t PubSeed[XN], uint32_t Idx, uint8_t (*Pk)[XN],
                     uint8_t Out[XN])
{
    ADRS A = { 0 };
    A[A_W4] = Idx;
    for (uint32_t i = 0; i < XLEN; i++) {
        A[A_W5] = i;
        WotsSecret(SkSeed, PubSeed, Idx, i, Pk[i]);
        XChain(Pk[i], 0, XW - 1, PubSeed, A);
    }
    LTree(Pk, PubSeed, Idx, Out);
}

// Every node: level k (0 = leaves) index i at Nodes[(2^(H-k) - 1 + i)]... laid out
// level by level from the leaves, Level[k] = start offset of level k.
static uint8_t *XmssTree(int H, const uint8_t SkSeed[XN], const uint8_t PubSeed[XN], size_t *Bytes)
{
    size_t Count = ((size_t)2 << H) - 1;
    *Bytes = Count * XN;
    uint8_t *Nodes = CrAllocate(*Bytes);
    uint8_t (*Pk)[XN] = CrAllocate(XLEN * XN);
    if (!Nodes || !Pk) {
        if (Nodes) CrFree(Nodes, *Bytes);
        if (Pk) CrFree(Pk, XLEN * XN);
        return NULL;
    }
    for (uint32_t i = 0; i < (1u << H); i++)
        XmssLeaf(SkSeed, PubSeed, i, Pk, Nodes + (size_t)i * XN);
    CrFree(Pk, XLEN * XN);
    size_t Below = 0, Here = (size_t)1 << H;
    for (int k = 0; k < H; k++) {
        size_t Next = Below + ((size_t)1 << (H - k));
        ADRS A = { 0 };
        A[A_TYPE] = 2;
        A[A_W5] = (uint32_t)k;
        for (size_t i = 0; i < (Here >> 1); i++) {
            A[A_W6] = (uint32_t)i;
            RandHash(Nodes + (Below + 2 * i) * XN, Nodes + (Below + 2 * i + 1) * XN, PubSeed, A,
                     Nodes + (Next + i) * XN);
        }
        Below = Next;
        Here >>= 1;
    }
    return Nodes;
}

static CR_STATUS XmssCheck(uint32_t Oid)
{
    int H = XmssHeight(Oid);
    return H && H <= 16 ? CR_OK : CR_NOT_SUPPORTED;   // host signer recomputes the tree
}

CR_STATUS CrXmssKeyPair(uint32_t Oid, const uint8_t Master[32], uint8_t PublicKey[CR_XMSS_PUBLIC_KEY_SIZE])
{
    CR_STATUS S = XmssCheck(Oid);
    if (S != CR_OK)
        return S;
    int H = XmssHeight(Oid);
    uint8_t SkSeed[XN], SkPrf[XN], PubSeed[XN];
    XmssSecrets(Master, SkSeed, SkPrf, PubSeed);
    size_t Bytes;
    uint8_t *Nodes = XmssTree(H, SkSeed, PubSeed, &Bytes);
    if (!Nodes)
        return CR_NO_MEMORY;
    Put32(PublicKey, Oid);
    Copy(PublicKey + 4, Nodes + Bytes - XN, XN);
    Copy(PublicKey + 4 + XN, PubSeed, XN);
    CrFree(Nodes, Bytes);
    CrZeroize(SkSeed, sizeof(SkSeed));
    CrZeroize(SkPrf, sizeof(SkPrf));
    return CR_OK;
}

CR_STATUS CrXmssSign(uint32_t Oid, const uint8_t Master[32], uint32_t Index, const void *Context,
                     size_t ContextLength, const void *Message, size_t Length, uint8_t *Signature,
                     size_t SignatureSize)
{
    CR_STATUS S = XmssCheck(Oid);
    if (S != CR_OK)
        return S;
    int H = XmssHeight(Oid);
    if (ContextLength > 255 || SignatureSize != CrXmssSignatureSize(Oid) || Index >= (1u << H))
        return CR_INVALID_PARAMETER;
    uint8_t SkSeed[XN], SkPrf[XN], PubSeed[XN];
    XmssSecrets(Master, SkSeed, SkPrf, PubSeed);
    size_t Bytes;
    uint8_t *Nodes = XmssTree(H, SkSeed, PubSeed, &Bytes);
    if (!Nodes)
        return CR_NO_MEMORY;
    const uint8_t *Root = Nodes + Bytes - XN;

    // r = PRF(SK_PRF, toByte(idx_sig, 32)); M' = H_msg(r || root || toByte(idx, n), M).
    uint8_t IdxBytes[32] = { 0 }, R[XN], Mp[XN];
    Put32(IdxBytes + 28, Index);
    XHash(3, SkPrf, XN, IdxBytes, 32, NULL, 0, R);
    uint8_t Pad[XN] = { 0 };
    Pad[XN - 1] = 2;
    SHA256_CONTEXT C;
    RtlSha256Init(&C);
    RtlSha256Update(&C, Pad, XN);
    RtlSha256Update(&C, R, XN);
    RtlSha256Update(&C, Root, XN);
    RtlSha256Update(&C, IdxBytes, XN);
    HBS_MSG M = { false, Context, ContextLength, Message, Length };
    HashMessage(&C, &M);
    RtlSha256Final(&C, Mp);

    Put32(Signature, Index);
    Copy(Signature + 4, R, XN);
    uint8_t W[XLEN];
    XBaseW(Mp, W);
    uint8_t *Ots = Signature + 4 + XN;
    ADRS A = { 0 };
    A[A_W4] = Index;
    for (uint32_t i = 0; i < XLEN; i++) {
        A[A_W5] = i;
        WotsSecret(SkSeed, PubSeed, Index, i, Ots + (size_t)i * XN);
        XChain(Ots + (size_t)i * XN, 0, W[i], PubSeed, A);
    }
    uint8_t *Auth = Ots + XLEN * XN;
    size_t Below = 0;
    for (int k = 0; k < H; k++) {
        uint32_t Sibling = (Index >> k) ^ 1;
        Copy(Auth + (size_t)k * XN, Nodes + (Below + Sibling) * XN, XN);
        Below += (size_t)1 << (H - k);
    }
    CrFree(Nodes, Bytes);
    CrZeroize(SkSeed, sizeof(SkSeed));
    CrZeroize(SkPrf, sizeof(SkPrf));
    return CR_OK;
}
#endif
