// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Ed25519 (RFC 8032, "Edwards-Curve Digital Signature Algorithm"), written
// from the RFC. Field elements of GF(2^255 - 19) are five 51-bit limbs;
// points use extended twisted Edwards coordinates (X:Y:Z:T), x = X/Z,
// y = Y/Z, xy = T/Z, with the unified addition law for a = -1 (complete,
// so it also doubles). The curve constants below (d, 2d, sqrt(-1) and the
// base point) were computed from their definitions in RFC 8032 section 5.1.
//
// Scalar multiplication always performs the same operations whatever the
// scalar (conditional moves, no secret-dependent branches or indexing), so
// signing on the host does not leak the key through timing. The kernel and
// the loader only verify.

#include <onoos/crypto.h>

typedef unsigned __int128 u128;
typedef uint64_t FE[5];

#define MASK51 ((1ULL << 51) - 1)

typedef struct {
    FE X, Y, Z, T;
} GE;

static const uint8_t ConstD2[32] = {
    0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
    0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24,
};
static const uint8_t ConstD[32] = {
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
};
static const uint8_t ConstSqrtM1[32] = {
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
};
static const uint8_t ConstBx[32] = {
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c, 0x69,
    0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
};
static const uint8_t ConstBy[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
};
static const uint8_t ConstBt[32] = {
    0xa3, 0xdd, 0xb7, 0xa5, 0xb3, 0x8a, 0xde, 0x6d, 0xf5, 0x52, 0x51, 0x77, 0x80, 0x9f, 0xf0, 0x20,
    0x7d, 0xe3, 0xab, 0x64, 0x8e, 0x4e, 0xea, 0x66, 0x65, 0x76, 0x8b, 0xd7, 0x0f, 0x5f, 0x87, 0x67,
};

// Exponents, little-endian: p - 2 (inversion) and (p - 5) / 8 (square roots).
static const uint8_t ExpPMinus2[32] = {
    0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
};
static const uint8_t ExpPMinus5Div8[32] = {
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
};

// The group order L = 2^252 + 27742317777372353535851937790883648493.
static const uint64_t OrderL[4] = {
    0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL, 0, 0x1000000000000000ULL,
};

static void Wipe(void *P, size_t N)
{
    volatile uint8_t *V = P;
    while (N--)
        *V++ = 0;
}

bool RtlCryptoEqual(const void *A, const void *B, size_t Length)
{
    const volatile uint8_t *X = A, *Y = B;
    uint8_t D = 0;
    for (size_t i = 0; i < Length; i++)
        D |= X[i] ^ Y[i];
    return D == 0;
}

static uint64_t Load64(const uint8_t *P)
{
    uint64_t V = 0;
    for (int i = 7; i >= 0; i--)
        V = (V << 8) | P[i];
    return V;
}

static void Store64(uint8_t *P, uint64_t V)
{
    for (int i = 0; i < 8; i++)
        P[i] = (uint8_t)(V >> (8 * i));
}

// ---------------------------------------------------------------------------
// Field arithmetic modulo p = 2^255 - 19
// ---------------------------------------------------------------------------

static void FeCopy(FE H, const FE F) { for (int i = 0; i < 5; i++) H[i] = F[i]; }
static void FeZero(FE H) { for (int i = 0; i < 5; i++) H[i] = 0; }
static void FeOne(FE H) { FeZero(H); H[0] = 1; }

// Weak reduction: every limb below 2^51, except limb 0 which may exceed it
// by a little (19 times the carry out of limb 4).
static void FeCarry(FE H)
{
    uint64_t C;
    C = H[0] >> 51; H[0] &= MASK51; H[1] += C;
    C = H[1] >> 51; H[1] &= MASK51; H[2] += C;
    C = H[2] >> 51; H[2] &= MASK51; H[3] += C;
    C = H[3] >> 51; H[3] &= MASK51; H[4] += C;
    C = H[4] >> 51; H[4] &= MASK51; H[0] += 19 * C;
}

static void FeAdd(FE H, const FE F, const FE G)
{
    for (int i = 0; i < 5; i++)
        H[i] = F[i] + G[i];
    FeCarry(H);
}

// F + 4p - G: inputs are weakly reduced, so no limb goes negative.
static void FeSub(FE H, const FE F, const FE G)
{
    H[0] = F[0] + 0x1FFFFFFFFFFFB4ULL - G[0];
    for (int i = 1; i < 5; i++)
        H[i] = F[i] + 0x1FFFFFFFFFFFFCULL - G[i];
    FeCarry(H);
}

static void FeNeg(FE H, const FE F)
{
    FE Z;
    FeZero(Z);
    FeSub(H, Z, F);
}

static void FeMul(FE H, const FE F, const FE G)
{
    uint64_t f0 = F[0], f1 = F[1], f2 = F[2], f3 = F[3], f4 = F[4];
    uint64_t g0 = G[0], g1 = G[1], g2 = G[2], g3 = G[3], g4 = G[4];
    uint64_t g1_19 = 19 * g1, g2_19 = 19 * g2, g3_19 = 19 * g3, g4_19 = 19 * g4;

    u128 r0 = (u128)f0 * g0 + (u128)f1 * g4_19 + (u128)f2 * g3_19 + (u128)f3 * g2_19 + (u128)f4 * g1_19;
    u128 r1 = (u128)f0 * g1 + (u128)f1 * g0 + (u128)f2 * g4_19 + (u128)f3 * g3_19 + (u128)f4 * g2_19;
    u128 r2 = (u128)f0 * g2 + (u128)f1 * g1 + (u128)f2 * g0 + (u128)f3 * g4_19 + (u128)f4 * g3_19;
    u128 r3 = (u128)f0 * g3 + (u128)f1 * g2 + (u128)f2 * g1 + (u128)f3 * g0 + (u128)f4 * g4_19;
    u128 r4 = (u128)f0 * g4 + (u128)f1 * g3 + (u128)f2 * g2 + (u128)f3 * g1 + (u128)f4 * g0;

    r1 += (uint64_t)(r0 >> 51);
    r2 += (uint64_t)(r1 >> 51);
    r3 += (uint64_t)(r2 >> 51);
    r4 += (uint64_t)(r3 >> 51);
    u128 h0 = ((uint64_t)r0 & MASK51) + (u128)19 * (uint64_t)(r4 >> 51);
    uint64_t h1 = (uint64_t)r1 & MASK51;
    H[0] = (uint64_t)h0 & MASK51;
    H[1] = h1 + (uint64_t)(h0 >> 51);
    H[2] = (uint64_t)r2 & MASK51;
    H[3] = (uint64_t)r3 & MASK51;
    H[4] = (uint64_t)r4 & MASK51;
}

static void FeSq(FE H, const FE F) { FeMul(H, F, F); }

// Constant-time: H = Bit ? F : H.
static void FeCmov(FE H, const FE F, uint64_t Bit)
{
    uint64_t M = 0 - Bit;
    for (int i = 0; i < 5; i++)
        H[i] ^= M & (H[i] ^ F[i]);
}

// Low 255 bits of S (bit 255 is ignored).
static void FeFromBytes(FE H, const uint8_t S[32])
{
    uint64_t W0 = Load64(S), W1 = Load64(S + 8), W2 = Load64(S + 16), W3 = Load64(S + 24);
    H[0] = W0 & MASK51;
    H[1] = ((W0 >> 51) | (W1 << 13)) & MASK51;
    H[2] = ((W1 >> 38) | (W2 << 26)) & MASK51;
    H[3] = ((W2 >> 25) | (W3 << 39)) & MASK51;
    H[4] = (W3 >> 12) & MASK51;
}

// Canonical encoding (fully reduced into [0, p)).
static void FeToBytes(uint8_t S[32], const FE F)
{
    FE T;
    FeCopy(T, F);
    FeCarry(T);
    FeCarry(T);
    // Now T < 2p. Q = 1 exactly when T >= p, that is when T + 19 >= 2^255.
    uint64_t Q = (T[0] + 19) >> 51;
    Q = (T[1] + Q) >> 51;
    Q = (T[2] + Q) >> 51;
    Q = (T[3] + Q) >> 51;
    Q = (T[4] + Q) >> 51;
    T[0] += 19 * Q;
    T[1] += T[0] >> 51; T[0] &= MASK51;
    T[2] += T[1] >> 51; T[1] &= MASK51;
    T[3] += T[2] >> 51; T[2] &= MASK51;
    T[4] += T[3] >> 51; T[3] &= MASK51;
    T[4] &= MASK51;   // drops the 2^255 of "- p"
    Store64(S, T[0] | (T[1] << 51));
    Store64(S + 8, (T[1] >> 13) | (T[2] << 38));
    Store64(S + 16, (T[2] >> 26) | (T[3] << 25));
    Store64(S + 24, (T[3] >> 39) | (T[4] << 12));
}

static bool FeIsNegative(const FE F)
{
    uint8_t S[32];
    FeToBytes(S, F);
    return S[0] & 1;
}

static bool FeIsZero(const FE F)
{
    uint8_t S[32], Z[32] = { 0 };
    FeToBytes(S, F);
    return RtlCryptoEqual(S, Z, 32);
}

static bool FeEqual(const FE F, const FE G)
{
    uint8_t A[32], B[32];
    FeToBytes(A, F);
    FeToBytes(B, G);
    return RtlCryptoEqual(A, B, 32);
}

// H = F^E, E < 2^255 (public exponents only).
static void FePow(FE H, const FE F, const uint8_t E[32])
{
    FE R;
    FeOne(R);
    for (int i = 254; i >= 0; i--) {
        FeSq(R, R);
        if ((E[i / 8] >> (i % 8)) & 1)
            FeMul(R, R, F);
    }
    FeCopy(H, R);
}

static void FeInvert(FE H, const FE F) { FePow(H, F, ExpPMinus2); }

// ---------------------------------------------------------------------------
// Group operations
// ---------------------------------------------------------------------------

static void GeIdentity(GE *P)
{
    FeZero(P->X);
    FeOne(P->Y);
    FeOne(P->Z);
    FeZero(P->T);
}

static void GeBase(GE *P)
{
    FeFromBytes(P->X, ConstBx);
    FeFromBytes(P->Y, ConstBy);
    FeOne(P->Z);
    FeFromBytes(P->T, ConstBt);
}

// R = P + Q (unified, complete for a = -1; R may alias P or Q).
static void GeAdd(GE *R, const GE *P, const GE *Q)
{
    FE A, B, C, D, E, F, G, H, T, D2;
    FeFromBytes(D2, ConstD2);
    FeSub(A, P->Y, P->X);
    FeSub(T, Q->Y, Q->X);
    FeMul(A, A, T);
    FeAdd(B, P->Y, P->X);
    FeAdd(T, Q->Y, Q->X);
    FeMul(B, B, T);
    FeMul(C, P->T, Q->T);
    FeMul(C, C, D2);
    FeMul(D, P->Z, Q->Z);
    FeAdd(D, D, D);
    FeSub(E, B, A);
    FeSub(F, D, C);
    FeAdd(G, D, C);
    FeAdd(H, B, A);
    FeMul(R->X, E, F);
    FeMul(R->Y, G, H);
    FeMul(R->T, E, H);
    FeMul(R->Z, F, G);
}

static void GeCmov(GE *R, const GE *P, uint64_t Bit)
{
    FeCmov(R->X, P->X, Bit);
    FeCmov(R->Y, P->Y, Bit);
    FeCmov(R->Z, P->Z, Bit);
    FeCmov(R->T, P->T, Bit);
}

// R = [K]P, K a 256-bit little-endian scalar. Same work for every K.
static void GeScalarMult(GE *R, const GE *P, const uint8_t K[32])
{
    GE Acc, Sum;
    GeIdentity(&Acc);
    for (int i = 255; i >= 0; i--) {
        GeAdd(&Acc, &Acc, &Acc);
        GeAdd(&Sum, &Acc, P);
        GeCmov(&Acc, &Sum, (K[i / 8] >> (i % 8)) & 1);
    }
    *R = Acc;
    Wipe(&Sum, sizeof(Sum));
}

static void GeToBytes(uint8_t S[32], const GE *P)
{
    FE Zi, X, Y;
    FeInvert(Zi, P->Z);
    FeMul(X, P->X, Zi);
    FeMul(Y, P->Y, Zi);
    FeToBytes(S, Y);
    S[31] |= (uint8_t)(FeIsNegative(X) << 7);
}

// RFC 8032 section 5.1.3, strict: y must be canonical (< p) and x = 0 with
// the sign bit set is rejected.
static bool GeFromBytes(GE *P, const uint8_t S[32])
{
    FE U, V, V3, X, Y, T, D, SqrtM1;
    uint8_t Check[32];
    bool Sign = S[31] >> 7;

    FeFromBytes(Y, S);
    FeToBytes(Check, Y);
    Check[31] |= (uint8_t)(Sign << 7);
    if (!RtlCryptoEqual(Check, S, 32))
        return false;                       // y >= p

    FeFromBytes(D, ConstD);
    FeFromBytes(SqrtM1, ConstSqrtM1);
    FeSq(U, Y);
    FeMul(V, U, D);
    FeOne(T);
    FeSub(U, U, T);                         // u = y^2 - 1
    FeAdd(V, V, T);                         // v = d y^2 + 1

    FeSq(V3, V);
    FeMul(V3, V3, V);                       // v^3
    FeSq(X, V3);
    FeMul(X, X, V);
    FeMul(X, X, U);                         // u v^7
    FePow(X, X, ExpPMinus5Div8);
    FeMul(X, X, V3);
    FeMul(X, X, U);                         // x = u v^3 (u v^7)^((p-5)/8)

    FeSq(T, X);
    FeMul(T, T, V);                         // v x^2
    if (!FeEqual(T, U)) {
        FE NegU;
        FeNeg(NegU, U);
        if (!FeEqual(T, NegU))
            return false;                   // not a square: no such point
        FeMul(X, X, SqrtM1);
    }
    if (FeIsZero(X) && Sign)
        return false;
    if (FeIsNegative(X) != Sign)
        FeNeg(X, X);

    FeCopy(P->X, X);
    FeCopy(P->Y, Y);
    FeOne(P->Z);
    FeMul(P->T, X, Y);
    return true;
}

// ---------------------------------------------------------------------------
// Scalars modulo L
// ---------------------------------------------------------------------------

// Out = In mod L, In of Length bytes (little-endian, at most 64). Bit-serial
// long division with a constant-time conditional subtraction.
static void ScReduce(uint8_t Out[32], const uint8_t *In, size_t Length)
{
    uint64_t R[4] = { 0, 0, 0, 0 };
    for (int i = (int)(Length * 8) - 1; i >= 0; i--) {
        uint64_t Bit = (In[i / 8] >> (i % 8)) & 1;
        R[3] = (R[3] << 1) | (R[2] >> 63);
        R[2] = (R[2] << 1) | (R[1] >> 63);
        R[1] = (R[1] << 1) | (R[0] >> 63);
        R[0] = (R[0] << 1) | Bit;
        uint64_t T[4], Borrow = 0;
        for (int j = 0; j < 4; j++) {
            u128 D = (u128)R[j] - OrderL[j] - Borrow;
            T[j] = (uint64_t)D;
            Borrow = (uint64_t)(D >> 64) & 1;
        }
        uint64_t Keep = 0 - Borrow;         // all ones when R < L
        for (int j = 0; j < 4; j++)
            R[j] = (R[j] & Keep) | (T[j] & ~Keep);
    }
    for (int j = 0; j < 4; j++)
        Store64(Out + 8 * j, R[j]);
    Wipe(R, sizeof(R));
}

static bool ScIsCanonical(const uint8_t S[32])
{
    for (int j = 3; j >= 0; j--) {
        uint64_t W = Load64(S + 8 * j);
        if (W < OrderL[j])
            return true;
        if (W > OrderL[j])
            return false;
    }
    return false;                           // S == L
}

static void HashToScalar(uint8_t Out[32], const uint8_t *A, size_t ALen, const uint8_t *B, size_t BLen,
                         const void *M, size_t MLen)
{
    SHA512_CONTEXT Ctx;
    uint8_t H[64];
    RtlSha512Init(&Ctx);
    RtlSha512Update(&Ctx, A, ALen);
    if (B)
        RtlSha512Update(&Ctx, B, BLen);
    RtlSha512Update(&Ctx, M, MLen);
    RtlSha512Final(&Ctx, H);
    ScReduce(Out, H, 64);
    Wipe(H, sizeof(H));
}

bool RtlEd25519Verify(const uint8_t PublicKey[ED25519_PUBLIC_KEY_SIZE], const void *Message,
                      size_t Length, const uint8_t Signature[ED25519_SIGNATURE_SIZE])
{
    const uint8_t *R = Signature, *S = Signature + 32;
    if (!ScIsCanonical(S))
        return false;
    GE A;
    if (!GeFromBytes(&A, PublicKey))
        return false;
    GE Rp;
    if (!GeFromBytes(&Rp, R))               // R must be a valid point encoding
        return false;

    uint8_t K[32];
    HashToScalar(K, R, 32, PublicKey, 32, Message, Length);

    // [S]B - [k]A must equal R.
    FeNeg(A.X, A.X);
    FeNeg(A.T, A.T);
    GE B, SB, KA;
    GeBase(&B);
    GeScalarMult(&SB, &B, S);
    GeScalarMult(&KA, &A, K);
    GeAdd(&SB, &SB, &KA);
    uint8_t Check[32];
    GeToBytes(Check, &SB);
    return RtlCryptoEqual(Check, R, 32);
}

#ifdef ONOOS_CRYPTO_SIGNING

static void ExpandSecret(const uint8_t Secret[32], uint8_t Scalar[32], uint8_t Prefix[32])
{
    SHA512_CONTEXT Ctx;
    uint8_t H[64];
    RtlSha512Init(&Ctx);
    RtlSha512Update(&Ctx, Secret, 32);
    RtlSha512Final(&Ctx, H);
    for (int i = 0; i < 32; i++) {
        Scalar[i] = H[i];
        Prefix[i] = H[32 + i];
    }
    Scalar[0] &= 248;
    Scalar[31] &= 127;
    Scalar[31] |= 64;
    Wipe(H, sizeof(H));
}

void RtlEd25519PublicKey(const uint8_t Secret[ED25519_SECRET_KEY_SIZE], uint8_t PublicKey[ED25519_PUBLIC_KEY_SIZE])
{
    uint8_t A[32], Prefix[32];
    GE B, P;
    ExpandSecret(Secret, A, Prefix);
    GeBase(&B);
    GeScalarMult(&P, &B, A);
    GeToBytes(PublicKey, &P);
    Wipe(A, sizeof(A));
    Wipe(Prefix, sizeof(Prefix));
}

void RtlEd25519Sign(const uint8_t Secret[ED25519_SECRET_KEY_SIZE], const void *Message, size_t Length,
                    uint8_t Signature[ED25519_SIGNATURE_SIZE])
{
    uint8_t A[32], Prefix[32], PublicKey[32], Rs[32], K[32];
    GE B, P;
    ExpandSecret(Secret, A, Prefix);
    GeBase(&B);
    GeScalarMult(&P, &B, A);
    GeToBytes(PublicKey, &P);

    HashToScalar(Rs, Prefix, 32, NULL, 0, Message, Length);   // r
    GeScalarMult(&P, &B, Rs);
    GeToBytes(Signature, &P);                                  // R
    HashToScalar(K, Signature, 32, PublicKey, 32, Message, Length);

    // S = (r + k * a) mod L, from the 512-bit product.
    uint64_t Kw[4], Aw[4], Prod[8] = { 0 };
    for (int j = 0; j < 4; j++) {
        Kw[j] = Load64(K + 8 * j);
        Aw[j] = Load64(A + 8 * j);
    }
    for (int i = 0; i < 4; i++) {
        u128 Carry = 0;
        for (int j = 0; j < 4; j++) {
            u128 T = (u128)Kw[i] * Aw[j] + Prod[i + j] + Carry;
            Prod[i + j] = (uint64_t)T;
            Carry = T >> 64;
        }
        Prod[i + 4] = (uint64_t)Carry;
    }
    u128 Carry = 0;
    for (int j = 0; j < 8; j++) {
        u128 T = (u128)Prod[j] + (j < 4 ? Load64(Rs + 8 * j) : 0) + Carry;
        Prod[j] = (uint64_t)T;
        Carry = T >> 64;
    }
    uint8_t Wide[64];
    for (int j = 0; j < 8; j++)
        Store64(Wide + 8 * j, Prod[j]);
    ScReduce(Signature + 32, Wide, 64);

    Wipe(A, sizeof(A));
    Wipe(Prefix, sizeof(Prefix));
    Wipe(Rs, sizeof(Rs));
    Wipe(Prod, sizeof(Prod));
    Wipe(Wide, sizeof(Wide));
    Wipe(Aw, sizeof(Aw));
}

#endif
