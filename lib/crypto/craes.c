// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// AES-256 (FIPS 197), XTS-AES-256 (IEEE 1619-2018 / SP 800-38E) and the AES
// key wrap (RFC 3394 / SP 800-38F), with two interchangeable implementations
// that produce identical round keys and results:
//
//   - hardware: the AES-NI instructions (Intel "Advanced Encryption Standard
//     (AES) New Instructions Set" white paper for their semantics);
//   - software, for processors without AES-NI, constant time by
//     construction. There is deliberately no table-based AES: its S-box
//     lookups leak the key through the cache. Instead four blocks are kept
//     "bit-sliced" in eight 64-bit words (word i holds bit i of all 64 state
//     bytes), and every step is plain Boolean arithmetic on those words: the
//     S-box is a 189-gate circuit over the tower field GF((2^4)^2)
//     (lib/crypto/craes_sbox.h, generated and checked against the definition
//     by tools/gen/gen-aes-sbox.py), ShiftRows and MixColumns are shifts and
//     rotations. Every byte goes through the same instructions whatever its
//     value; no branch and no memory index depends on a key or data byte.
//     About 10x slower than AES-NI (roughly 100 MiB/s of XTS per core on a
//     current CPU), which is still enough for a hard disk or SATA SSD.
//
// Callers pick nothing: CrAes256SetKey uses AES-NI when the processor has it
// and the software code otherwise; CrAes256SetKeyEx forces one (self-tests
// run both).
//
// The code is built without SSE (-mgeneral-regs-only), so every vector
// instruction is in inline assembly on explicit registers, bracketed by
// CrBeginVectorUse / CrEndVectorUse; round keys are 16-byte aligned (legacy SSE
// memory operands require it).

#include <onoos/cr.h>

#include "craes_sbox.h"

static int AesState;   // 0 unknown, 1 available, -1 not available

bool CrAesHardwareAvailable(void)
{
    if (AesState == 0) {
        uint32_t A, B, C, D;
        __asm__ volatile("cpuid" : "=a"(A), "=b"(B), "=c"(C), "=d"(D) : "a"(1), "c"(0));
        // ECX bit 25 = AES-NI, bit 19 = SSE4.1 (PINSR/PEXTR not used, but any
        // AES-NI processor has it), EDX bit 26 = SSE2.
        AesState = ((C >> 25) & 1) && ((D >> 26) & 1) ? 1 : -1;
    }
    return AesState > 0;
}

// ---------------------------------------------------------------------------
// Constant-time software AES
// ---------------------------------------------------------------------------

#define SWAPMOVE(A, B, MASK, N)                                 \
    do {                                                        \
        uint64_t T_ = (((A) >> (N)) ^ (B)) & (MASK);            \
        (B) ^= T_;                                              \
        (A) ^= T_ << (N);                                       \
    } while (0)

// Exchanges the three low bits of the word index with the three low bits of
// the bit position: Q[i] bit (8j + k) <-> Q[k] bit (8j + i). After it, Q[i]
// holds bit i of each of the 64 bytes. It is its own inverse.
static void Ortho(uint64_t Q[8])
{
    SWAPMOVE(Q[0], Q[1], 0x5555555555555555ull, 1);
    SWAPMOVE(Q[2], Q[3], 0x5555555555555555ull, 1);
    SWAPMOVE(Q[4], Q[5], 0x5555555555555555ull, 1);
    SWAPMOVE(Q[6], Q[7], 0x5555555555555555ull, 1);
    SWAPMOVE(Q[0], Q[2], 0x3333333333333333ull, 2);
    SWAPMOVE(Q[1], Q[3], 0x3333333333333333ull, 2);
    SWAPMOVE(Q[4], Q[6], 0x3333333333333333ull, 2);
    SWAPMOVE(Q[5], Q[7], 0x3333333333333333ull, 2);
    SWAPMOVE(Q[0], Q[4], 0x0F0F0F0F0F0F0F0Full, 4);
    SWAPMOVE(Q[1], Q[5], 0x0F0F0F0F0F0F0F0Full, 4);
    SWAPMOVE(Q[2], Q[6], 0x0F0F0F0F0F0F0F0Full, 4);
    SWAPMOVE(Q[3], Q[7], 0x0F0F0F0F0F0F0F0Full, 4);
}

typedef struct {
    uint64_t Q[8], T[8];
    uint8_t S[64];
} SOFT_SCRATCH;   // every secret intermediate, wiped once per call

static uint64_t Load64(const uint8_t *P)
{
    uint64_t V = 0;
    for (int i = 0; i < 8; i++)
        V |= (uint64_t)P[i] << (8 * i);
    return V;
}

static void Store64(uint8_t *P, uint64_t V)
{
    for (int i = 0; i < 8; i++)
        P[i] = (uint8_t)(V >> (8 * i));
}

// SubBytes on 64 bytes in byte order (key schedule only).
static void SubBytes64(uint8_t S[64], SOFT_SCRATCH *W)
{
    uint64_t *Q = W->Q;
    for (int i = 0; i < 8; i++)
        Q[i] = Load64(S + 8 * i);
    Ortho(Q);
    CrAesSboxSliced(Q);
    Ortho(Q);
    for (int i = 0; i < 8; i++)
        Store64(S + 8 * i, Q[i]);
}

// Bit-sliced state of four blocks: word i holds bit i of the 64 state bytes,
// byte (block b, row r, column c) at bit 16r + 4c + b. A row is then one
// 16-bit lane, so ShiftRows is a rotation inside each lane and MixColumns a
// rotation of the whole word by whole lanes.

// Byte index in the 64-byte buffer that Ortho maps to bit 16r + 4c + b.
static inline unsigned SliceIndex(unsigned b, unsigned r, unsigned c)
{
    return 32 * (c & 1) + 8 * b + 2 * r + (c >> 1);
}

static void ToSlices(const uint8_t *In, size_t N, uint64_t Q[8], uint8_t L[64])
{
    for (unsigned b = 0; b < 4; b++)
        for (unsigned r = 0; r < 4; r++)
            for (unsigned c = 0; c < 4; c++)
                L[SliceIndex(b, r, c)] = b < N ? In[16 * b + r + 4 * c] : 0;
    for (int i = 0; i < 8; i++)
        Q[i] = Load64(L + 8 * i);
    Ortho(Q);
}

static void FromSlices(uint64_t Q[8], uint8_t *Out, size_t N, uint8_t L[64])
{
    Ortho(Q);
    for (int i = 0; i < 8; i++)
        Store64(L + 8 * i, Q[i]);
    for (unsigned b = 0; b < N; b++)
        for (unsigned r = 0; r < 4; r++)
            for (unsigned c = 0; c < 4; c++)
                Out[16 * b + r + 4 * c] = L[SliceIndex(b, r, c)];
}

static inline uint64_t Rotr64(uint64_t X, int N) { return (X >> N) | (X << (64 - N)); }

// Row r: column c takes column c + r (lane rotated right by 4r bits).
static inline uint64_t ShiftRowsWord(uint64_t X)
{
    return (X & 0x000000000000FFFFull) |
           ((X >> 4) & 0x000000000FFF0000ull) | ((X << 12) & 0x00000000F0000000ull) |
           ((X >> 8) & 0x000000FF00000000ull) | ((X << 8) & 0x0000FF0000000000ull) |
           ((X << 4) & 0xFFF0000000000000ull) | ((X >> 12) & 0x000F000000000000ull);
}

static inline uint64_t InvShiftRowsWord(uint64_t X)
{
    return (X & 0x000000000000FFFFull) |
           ((X << 4) & 0x00000000FFF00000ull) | ((X >> 12) & 0x00000000000F0000ull) |
           ((X >> 8) & 0x000000FF00000000ull) | ((X << 8) & 0x0000FF0000000000ull) |
           ((X >> 4) & 0x0FFF000000000000ull) | ((X << 12) & 0xF000000000000000ull);
}

// Multiplication by x in GF(2^8) on slices (x^8 = x^4 + x^3 + x + 1).
static inline void XtimeSlices(const uint64_t A[8], uint64_t R[8])
{
    uint64_t Hi = A[7];
    R[7] = A[6];
    R[6] = A[5];
    R[5] = A[4];
    R[4] = A[3] ^ Hi;
    R[3] = A[2] ^ Hi;
    R[2] = A[1];
    R[1] = A[0] ^ Hi;
    R[0] = Hi;
}

// b_r = 2(a_r ^ a_(r+1)) ^ a_(r+1) ^ a_(r+2) ^ a_(r+3); rotating the word
// right by 16 brings row r + 1 to row r.
static inline void MixColumnsSlices(uint64_t Q[8], uint64_t T[8])
{
    uint64_t X[8];
    for (int i = 0; i < 8; i++)
        T[i] = Q[i] ^ Rotr64(Q[i], 16);
    XtimeSlices(T, X);
    for (int i = 0; i < 8; i++)
        Q[i] = X[i] ^ Rotr64(Q[i], 16) ^ Rotr64(T[i], 32);
}

// InvMixColumns = MixColumns after a_r ^= 4(a_r ^ a_(r+2)).
static inline void InvMixColumnsSlices(uint64_t Q[8], uint64_t T[8])
{
    uint64_t X[8];
    for (int i = 0; i < 8; i++)
        T[i] = Q[i] ^ Rotr64(Q[i], 32);
    XtimeSlices(T, X);
    XtimeSlices(X, T);
    for (int i = 0; i < 8; i++)
        Q[i] ^= T[i];
    MixColumnsSlices(Q, T);
}

static inline void AddRoundKeySlices(uint64_t Q[8], const uint64_t K[8])
{
    for (int i = 0; i < 8; i++)
        Q[i] ^= K[i];
}

// Up to four blocks in parallel.
static void SoftBlocks(const CR_AES256_KEY *Key, bool Decrypt, const uint8_t *In, uint8_t *Out, size_t N)
{
    SOFT_SCRATCH W;
    uint64_t *Q = W.Q;
    const uint64_t (*K)[8] = Key->Sliced;
    ToSlices(In, N, Q, W.S);
    if (!Decrypt) {
        AddRoundKeySlices(Q, K[0]);
        for (int r = 1; r <= 14; r++) {
            CrAesSboxSliced(Q);
            for (int i = 0; i < 8; i++)
                Q[i] = ShiftRowsWord(Q[i]);
            if (r != 14)                              // r is public
                MixColumnsSlices(Q, W.T);
            AddRoundKeySlices(Q, K[r]);
        }
    } else {
        AddRoundKeySlices(Q, K[14]);
        for (int r = 13; r >= 0; r--) {
            for (int i = 0; i < 8; i++)
                Q[i] = InvShiftRowsWord(Q[i]);
            CrAesInvSboxSliced(Q);
            AddRoundKeySlices(Q, K[r]);
            if (r != 0)
                InvMixColumnsSlices(Q, W.T);
        }
    }
    FromSlices(Q, Out, N, W.S);
    CrZeroize(&W, sizeof(W));
}

// FIPS 197 5.2, AES-256 (Nk = 8, 60 words). Round keys are stored in the same
// byte order as the AES-NI expansion, so both implementations share them.
static void SoftExpandKey(CR_AES256_KEY *Key, const uint8_t Raw[32])
{
    uint8_t *W = &Key->Enc[0][0];
    SOFT_SCRATCH Sc;
    uint8_t *T = Sc.S;
    uint8_t Rcon = 1;
    for (int i = 0; i < 32; i++)
        W[i] = Raw[i];
    for (int i = 8; i < 60; i++) {
        for (int b = 0; b < 4; b++)
            T[b] = W[4 * (i - 1) + b];
        if ((i & 7) == 0 || (i & 7) == 4) {   // i is public
            if ((i & 7) == 0) {
                uint8_t R0 = T[0];
                T[0] = T[1];
                T[1] = T[2];
                T[2] = T[3];
                T[3] = R0;
            }
            for (int b = 4; b < 64; b++)
                T[b] = 0;
            SubBytes64(T, &Sc);
            if ((i & 7) == 0) {
                T[0] ^= Rcon;
                Rcon = (uint8_t)((Rcon << 1) ^ ((Rcon >> 7) * 0x1B));
            }
        }
        for (int b = 0; b < 4; b++)
            W[4 * i + b] = W[4 * (i - 8) + b] ^ T[b];
    }
    // Decryption uses the straight inverse cipher; Dec stays unused. Each
    // round key is replicated over the four block positions and sliced.
    CrZeroize(Key->Dec, sizeof(Key->Dec));
    uint8_t Rep[64];
    for (int r = 0; r < 15; r++) {
        for (int b = 0; b < 4; b++)
            for (int i = 0; i < 16; i++)
                Rep[16 * b + i] = Key->Enc[r][i];
        ToSlices(Rep, 4, Key->Sliced[r], Sc.S);
    }
    CrZeroize(Rep, sizeof(Rep));
    CrZeroize(&Sc, sizeof(Sc));
}

// AES-256 key expansion (FIPS 197 section 5.2) in ONE assembly block, so
// that no compiler-generated code runs between the steps while the key is in
// vector registers. AESKEYGENASSIST provides SubWord(RotWord(w)) ^ Rcon.
// xmm1 / xmm3 hold the previous even / odd round keys.
#define EVEN(RCON, OFF)                                                                     \
    "aeskeygenassist $" #RCON ", %%xmm3, %%xmm2\n\t"                                        \
    "pshufd $0xff, %%xmm2, %%xmm2\n\t"                                                      \
    "movdqa %%xmm1, %%xmm4\n\t" "pslldq $4, %%xmm4\n\t" "pxor %%xmm4, %%xmm1\n\t"           \
    "pslldq $4, %%xmm4\n\t" "pxor %%xmm4, %%xmm1\n\t"                                        \
    "pslldq $4, %%xmm4\n\t" "pxor %%xmm4, %%xmm1\n\t"                                        \
    "pxor %%xmm2, %%xmm1\n\t" "movdqa %%xmm1, " #OFF "(%[rk])\n\t"
#define ODD(OFF)                                                                            \
    "aeskeygenassist $0, %%xmm1, %%xmm2\n\t"                                                \
    "pshufd $0xaa, %%xmm2, %%xmm2\n\t"                                                      \
    "movdqa %%xmm3, %%xmm4\n\t" "pslldq $4, %%xmm4\n\t" "pxor %%xmm4, %%xmm3\n\t"           \
    "pslldq $4, %%xmm4\n\t" "pxor %%xmm4, %%xmm3\n\t"                                        \
    "pslldq $4, %%xmm4\n\t" "pxor %%xmm4, %%xmm3\n\t"                                        \
    "pxor %%xmm2, %%xmm3\n\t" "movdqa %%xmm3, " #OFF "(%[rk])\n\t"
#define INVMIX(OFF_IN, OFF_OUT)                                                             \
    "aesimc " #OFF_IN "(%[rk]), %%xmm0\n\t" "movdqa %%xmm0, " #OFF_OUT "(%[dk])\n\t"

static void ExpandKey(CR_AES256_KEY *Key, const uint8_t Raw[32])
{
    __asm__ volatile(
        "movdqu (%[raw]), %%xmm1\n\t"
        "movdqu 16(%[raw]), %%xmm3\n\t"
        "movdqa %%xmm1, 0(%[rk])\n\t"
        "movdqa %%xmm3, 16(%[rk])\n\t"
        EVEN(0x01, 32)  ODD(48)
        EVEN(0x02, 64)  ODD(80)
        EVEN(0x04, 96)  ODD(112)
        EVEN(0x08, 128) ODD(144)
        EVEN(0x10, 160) ODD(176)
        EVEN(0x20, 192) ODD(208)
        EVEN(0x40, 224)
        // Equivalent inverse cipher (FIPS 197 5.3.5): reversed order,
        // InvMixColumns on the inner round keys.
        "movdqa 224(%[rk]), %%xmm0\n\t" "movdqa %%xmm0, 0(%[dk])\n\t"
        INVMIX(208, 16)  INVMIX(192, 32)  INVMIX(176, 48)  INVMIX(160, 64)
        INVMIX(144, 80)  INVMIX(128, 96)  INVMIX(112, 112) INVMIX(96, 128)
        INVMIX(80, 144)  INVMIX(64, 160)  INVMIX(48, 176)  INVMIX(32, 192)
        INVMIX(16, 208)
        "movdqa 0(%[rk]), %%xmm0\n\t" "movdqa %%xmm0, 224(%[dk])\n\t"
        "pxor %%xmm0, %%xmm0\n\t" "pxor %%xmm1, %%xmm1\n\t" "pxor %%xmm2, %%xmm2\n\t"
        "pxor %%xmm3, %%xmm3\n\t" "pxor %%xmm4, %%xmm4"
        : : [raw] "r"(Raw), [rk] "r"(Key->Enc), [dk] "r"(Key->Dec)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "memory");
}

_Static_assert(sizeof(((CR_AES256_KEY *)0)->Enc) == 15 * 16, "round keys");

CR_STATUS CrAes256SetKeyEx(CR_AES256_KEY *Key, const uint8_t Raw[32], CR_AES_IMPL Impl)
{
    if (((uintptr_t)Key & 15) != 0)
        return CR_INVALID_PARAMETER;
    if (Impl == CR_AES_AUTO)
        Impl = CrAesHardwareAvailable() ? CR_AES_HARDWARE : CR_AES_SOFTWARE;
    if (Impl == CR_AES_HARDWARE) {
        if (!CrAesHardwareAvailable())
            return CR_NOT_SUPPORTED;
        CR_VECTOR_STATE V;
        CrBeginVectorUse(&V);
        ExpandKey(Key, Raw);
        CrEndVectorUse(&V);
    } else if (Impl == CR_AES_SOFTWARE) {
        SoftExpandKey(Key, Raw);
    } else {
        return CR_INVALID_PARAMETER;
    }
    Key->Impl = (uint32_t)Impl;
    return CR_OK;
}

CR_STATUS CrAes256SetKey(CR_AES256_KEY *Key, const uint8_t Raw[32])
{
    return CrAes256SetKeyEx(Key, Raw, CR_AES_AUTO);
}

CR_AES_IMPL CrAesKeyImplementation(const CR_AES256_KEY *Key)
{
    return (CR_AES_IMPL)Key->Impl;
}

// Out = AES-256(In), one assembly block per 16-byte block (load, 14 rounds,
// store, clear), so the state never sits in a register the compiler owns.
#define ROUNDS(OP, LAST)                                                                    \
    "pxor 0(%[k]), %%xmm0\n\t"                                                              \
    OP " 16(%[k]), %%xmm0\n\t"  OP " 32(%[k]), %%xmm0\n\t"  OP " 48(%[k]), %%xmm0\n\t"      \
    OP " 64(%[k]), %%xmm0\n\t"  OP " 80(%[k]), %%xmm0\n\t"  OP " 96(%[k]), %%xmm0\n\t"      \
    OP " 112(%[k]), %%xmm0\n\t" OP " 128(%[k]), %%xmm0\n\t" OP " 144(%[k]), %%xmm0\n\t"     \
    OP " 160(%[k]), %%xmm0\n\t" OP " 176(%[k]), %%xmm0\n\t" OP " 192(%[k]), %%xmm0\n\t"     \
    OP " 208(%[k]), %%xmm0\n\t" LAST " 224(%[k]), %%xmm0\n\t"

static void HwBlock(const CR_AES256_KEY *Key, bool Decrypt, const uint8_t In[16], uint8_t Out[16])
{
    if (Decrypt)
        __asm__ volatile("movdqu (%[i]), %%xmm0\n\t" ROUNDS("aesdec", "aesdeclast")
                         "movdqu %%xmm0, (%[o])\n\t" "pxor %%xmm0, %%xmm0"
                         : : [i] "r"(In), [o] "r"(Out), [k] "r"(Key->Dec) : "xmm0", "memory");
    else
        __asm__ volatile("movdqu (%[i]), %%xmm0\n\t" ROUNDS("aesenc", "aesenclast")
                         "movdqu %%xmm0, (%[o])\n\t" "pxor %%xmm0, %%xmm0"
                         : : [i] "r"(In), [o] "r"(Out), [k] "r"(Key->Enc) : "xmm0", "memory");
}

// N blocks (In and Out may be the same buffer). The caller has called
// BeginUse; the key's implementation is valid.
static void Blocks(const CR_AES256_KEY *Key, bool Decrypt, const uint8_t *In, uint8_t *Out, size_t N)
{
    if (Key->Impl == CR_AES_HARDWARE) {
        for (size_t i = 0; i < N; i++)
            HwBlock(Key, Decrypt, In + 16 * i, Out + 16 * i);
        return;
    }
    while (N) {
        size_t Now = N < 4 ? N : 4;
        SoftBlocks(Key, Decrypt, In, Out, Now);
        In += 16 * Now;
        Out += 16 * Now;
        N -= Now;
    }
}

static void Block(const CR_AES256_KEY *Key, bool Decrypt, const uint8_t In[16], uint8_t Out[16])
{
    Blocks(Key, Decrypt, In, Out, 1);
}

// Vector registers are only touched by the AES-NI path.
static bool BeginUse(const CR_AES256_KEY *Key, CR_VECTOR_STATE *V)
{
    if (((uintptr_t)Key & 15) != 0)
        return false;
    if (Key->Impl == CR_AES_HARDWARE) {
        if (!CrAesHardwareAvailable())
            return false;
        CrBeginVectorUse(V);
        return true;
    }
    return Key->Impl == CR_AES_SOFTWARE;
}

static void EndUse(const CR_AES256_KEY *Key, CR_VECTOR_STATE *V)
{
    if (Key->Impl == CR_AES_HARDWARE)
        CrEndVectorUse(V);
}

CR_STATUS CrAes256EncryptBlock(const CR_AES256_KEY *Key, const uint8_t In[16], uint8_t Out[16])
{
    return CrAes256EncryptBlocks(Key, In, Out, 1);
}

CR_STATUS CrAes256EncryptBlocks(const CR_AES256_KEY *Key, const void *In, void *Out, size_t Blocks_)
{
    CR_VECTOR_STATE V;
    if (!BeginUse(Key, &V))
        return CR_INVALID_PARAMETER;
    Blocks(Key, false, In, Out, Blocks_);
    EndUse(Key, &V);
    return CR_OK;
}

CR_STATUS CrAes256DecryptBlock(const CR_AES256_KEY *Key, const uint8_t In[16], uint8_t Out[16])
{
    CR_VECTOR_STATE V;
    if (!BeginUse(Key, &V))
        return CR_INVALID_PARAMETER;
    Block(Key, true, In, Out);
    EndUse(Key, &V);
    return CR_OK;
}

// ---------------------------------------------------------------------------
// XTS-AES-256
// ---------------------------------------------------------------------------

CR_STATUS CrXtsSetKey(CR_XTS_KEY *Key, const uint8_t Raw[64])
{
    return CrXtsSetKeyEx(Key, Raw, CR_AES_AUTO);
}

CR_STATUS CrXtsSetKeyEx(CR_XTS_KEY *Key, const uint8_t Raw[64], CR_AES_IMPL Impl)
{
    // IEEE 1619-2018 5.1 / SP 800-38E: Key1 and Key2 must differ.
    uint8_t Diff = 0;
    for (int i = 0; i < 32; i++)
        Diff |= Raw[i] ^ Raw[32 + i];
    if (!Diff)
        return CR_INVALID_PARAMETER;
    CR_STATUS S = CrAes256SetKeyEx(&Key->Data, Raw, Impl);
    if (S == CR_OK)
        S = CrAes256SetKeyEx(&Key->Tweak, Raw + 32, Impl);
    if (S != CR_OK)
        CrXtsWipeKey(Key);
    return S;
}

void CrXtsWipeKey(CR_XTS_KEY *Key)
{
    CrZeroize(Key, sizeof(*Key));
}

// T = T * alpha in GF(2^128), little-endian byte order (IEEE 1619 5.2).
static void MulAlpha(uint64_t T[2])
{
    uint64_t Carry = T[1] >> 63;
    T[1] = (T[1] << 1) | (T[0] >> 63);
    T[0] = (T[0] << 1) ^ (0x87 & (0 - Carry));   // no branch on the tweak
}

static void TweakBytes(const uint64_t T[2], uint8_t Out[16])
{
    for (int i = 0; i < 16; i++)
        Out[i] = (uint8_t)(T[i >> 3] >> (8 * (i & 7)));
}

static CR_STATUS Xts(const CR_XTS_KEY *Key, bool Decrypt, uint64_t DataUnit, const void *In, void *Out,
                     size_t Length)
{
    if (Length < 16 || (Length & 15) || ((uintptr_t)Key & 15) || Key->Data.Impl != Key->Tweak.Impl)
        return CR_INVALID_PARAMETER;
    CR_VECTOR_STATE V;
    if (!BeginUse(&Key->Data, &V))
        return CR_INVALID_PARAMETER;
    const uint8_t *Src = In;
    uint8_t *Dst = Out;
    uint8_t Tw[16], Buf[64], Tws[64];
    for (int i = 0; i < 8; i++) {
        Tw[i] = (uint8_t)(DataUnit >> (8 * i));
        Tw[8 + i] = 0;
    }
    Block(&Key->Tweak, false, Tw, Tw);
    uint64_t T[2];
    T[0] = T[1] = 0;
    for (int i = 0; i < 8; i++) {
        T[0] |= (uint64_t)Tw[i] << (8 * i);
        T[1] |= (uint64_t)Tw[8 + i] << (8 * i);
    }
    // Four blocks at a time: the software AES computes them in parallel.
    for (size_t Off = 0; Off < Length;) {
        size_t N = (Length - Off) / 16;
        if (N > 4)
            N = 4;
        for (size_t b = 0; b < N; b++) {
            TweakBytes(T, Tws + 16 * b);
            MulAlpha(T);
            for (int i = 0; i < 16; i++)
                Buf[16 * b + i] = Src[Off + 16 * b + i] ^ Tws[16 * b + i];
        }
        Blocks(&Key->Data, Decrypt, Buf, Buf, N);
        for (size_t i = 0; i < 16 * N; i++)
            Dst[Off + i] = Buf[i] ^ Tws[i];
        Off += 16 * N;
    }
    EndUse(&Key->Data, &V);
    CrZeroize(Tw, sizeof(Tw));
    CrZeroize(Tws, sizeof(Tws));
    CrZeroize(Buf, sizeof(Buf));
    CrZeroize(T, sizeof(T));
    return CR_OK;
}

CR_STATUS CrXtsEncrypt(const CR_XTS_KEY *Key, uint64_t DataUnit, const void *In, void *Out, size_t Length)
{
    return Xts(Key, false, DataUnit, In, Out, Length);
}

CR_STATUS CrXtsDecrypt(const CR_XTS_KEY *Key, uint64_t DataUnit, const void *In, void *Out, size_t Length)
{
    return Xts(Key, true, DataUnit, In, Out, Length);
}

// ---------------------------------------------------------------------------
// AES-256 key wrap, RFC 3394 section 2.2 (default IV A6A6A6A6A6A6A6A6).
// ---------------------------------------------------------------------------

CR_STATUS CrAesKeyWrap(const uint8_t Kek[32], const void *Key, size_t Length, uint8_t *Wrapped)
{
    if (Length < 16 || (Length & 7) || Length > 4096)
        return CR_INVALID_PARAMETER;
    CR_AES256_KEY *K = CrAllocate(sizeof(*K) + 16);
    if (!K)
        return CR_NO_MEMORY;
    CR_AES256_KEY *Ka = (CR_AES256_KEY *)(((uintptr_t)K + 15) & ~(uintptr_t)15);
    CR_STATUS S = CrAes256SetKey(Ka, Kek);
    if (S != CR_OK) {
        CrFree(K, sizeof(*K) + 16);
        return S;
    }
    size_t N = Length / 8;
    uint8_t *R = Wrapped + 8;
    uint8_t A[8], B[16];
    for (int i = 0; i < 8; i++)
        A[i] = 0xA6;
    for (size_t i = 0; i < Length; i++)
        R[i] = ((const uint8_t *)Key)[i];
    CR_VECTOR_STATE V;
    BeginUse(Ka, &V);
    for (uint64_t j = 0; j <= 5; j++) {
        for (size_t i = 0; i < N; i++) {
            for (int b = 0; b < 8; b++) {
                B[b] = A[b];
                B[8 + b] = R[8 * i + b];
            }
            Block(Ka, false, B, B);
            uint64_t t = N * j + i + 1;
            for (int b = 0; b < 8; b++) {
                A[b] = B[b] ^ (uint8_t)(t >> (8 * (7 - b)));
                R[8 * i + b] = B[8 + b];
            }
        }
    }
    EndUse(Ka, &V);
    for (int b = 0; b < 8; b++)
        Wrapped[b] = A[b];
    CrZeroize(B, sizeof(B));
    CrFree(K, sizeof(*K) + 16);
    return CR_OK;
}

CR_STATUS CrAesKeyUnwrap(const uint8_t Kek[32], const uint8_t *Wrapped, size_t WrappedLength, void *Key)
{
    if (WrappedLength < 24 || (WrappedLength & 7) || WrappedLength > 4096 + 8)
        return CR_INVALID_PARAMETER;
    CR_AES256_KEY *K = CrAllocate(sizeof(*K) + 16);
    uint8_t *R = CrAllocate(WrappedLength);
    if (!K || !R) {
        if (K) CrFree(K, sizeof(*K) + 16);
        if (R) CrFree(R, WrappedLength);
        return CR_NO_MEMORY;
    }
    CR_AES256_KEY *Ka = (CR_AES256_KEY *)(((uintptr_t)K + 15) & ~(uintptr_t)15);
    CR_STATUS S = CrAes256SetKey(Ka, Kek);
    if (S != CR_OK) {
        CrFree(K, sizeof(*K) + 16);
        CrFree(R, WrappedLength);
        return S;
    }
    size_t N = WrappedLength / 8 - 1;
    uint8_t A[8], B[16];
    for (int b = 0; b < 8; b++)
        A[b] = Wrapped[b];
    for (size_t i = 0; i < N * 8; i++)
        R[i] = Wrapped[8 + i];
    CR_VECTOR_STATE V;
    BeginUse(Ka, &V);
    for (int64_t j = 5; j >= 0; j--) {
        for (size_t i = N; i-- > 0;) {
            uint64_t t = N * (uint64_t)j + i + 1;
            for (int b = 0; b < 8; b++) {
                B[b] = A[b] ^ (uint8_t)(t >> (8 * (7 - b)));
                B[8 + b] = R[8 * i + b];
            }
            Block(Ka, true, B, B);
            for (int b = 0; b < 8; b++) {
                A[b] = B[b];
                R[8 * i + b] = B[8 + b];
            }
        }
    }
    EndUse(Ka, &V);
    uint8_t Bad = 0;
    for (int b = 0; b < 8; b++)
        Bad |= A[b] ^ 0xA6;
    if (!Bad)
        for (size_t i = 0; i < N * 8; i++)
            ((uint8_t *)Key)[i] = R[i];
    CrZeroize(B, sizeof(B));
    CrFree(R, WrappedLength);
    CrFree(K, sizeof(*K) + 16);
    return Bad ? CR_DECRYPT_FAILED : CR_OK;
}
