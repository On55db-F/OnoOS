// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// AES-256 with the AES-NI instructions only (FIPS 197; Intel "Advanced
// Encryption Standard (AES) New Instructions Set" white paper for the
// instruction semantics), XTS-AES-256 (IEEE 1619-2018 / SP 800-38E) and the
// AES key wrap (RFC 3394 / SP 800-38F).
//
// There is deliberately no table-based software AES: its S-box lookups leak
// the key through the cache. On a processor without AES-NI the functions
// return CR_NOT_SUPPORTED.
//
// The code is built without SSE (-mgeneral-regs-only), so every vector
// instruction is in inline assembly on explicit registers, bracketed by
// CrBeginVectorUse / CrEndVectorUse; round keys are 16-byte aligned (legacy SSE
// memory operands require it).

#include <onoos/cr.h>

static int AesState;   // 0 unknown, 1 available, -1 not available

bool CrAesAvailable(void)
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

CR_STATUS CrAes256SetKey(CR_AES256_KEY *Key, const uint8_t Raw[32])
{
    if (((uintptr_t)Key & 15) != 0)
        return CR_INVALID_PARAMETER;
    if (!CrAesAvailable())
        return CR_NOT_SUPPORTED;
    CR_VECTOR_STATE V;
    CrBeginVectorUse(&V);
    ExpandKey(Key, Raw);
    CrEndVectorUse(&V);
    return CR_OK;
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

static void Block(const CR_AES256_KEY *Key, bool Decrypt, const uint8_t In[16], uint8_t Out[16])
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

CR_STATUS CrAes256EncryptBlock(const CR_AES256_KEY *Key, const uint8_t In[16], uint8_t Out[16])
{
    if (((uintptr_t)Key & 15) != 0)
        return CR_INVALID_PARAMETER;
    if (!CrAesAvailable())
        return CR_NOT_SUPPORTED;
    CR_VECTOR_STATE V;
    CrBeginVectorUse(&V);
    Block(Key, false, In, Out);
    CrEndVectorUse(&V);
    return CR_OK;
}

// ---------------------------------------------------------------------------
// XTS-AES-256
// ---------------------------------------------------------------------------

CR_STATUS CrXtsSetKey(CR_XTS_KEY *Key, const uint8_t Raw[64])
{
    // IEEE 1619-2018 5.1 / SP 800-38E: Key1 and Key2 must differ.
    uint8_t Diff = 0;
    for (int i = 0; i < 32; i++)
        Diff |= Raw[i] ^ Raw[32 + i];
    if (!Diff)
        return CR_INVALID_PARAMETER;
    CR_STATUS S = CrAes256SetKey(&Key->Data, Raw);
    if (S == CR_OK)
        S = CrAes256SetKey(&Key->Tweak, Raw + 32);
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

static CR_STATUS Xts(const CR_XTS_KEY *Key, bool Decrypt, uint64_t DataUnit, const void *In, void *Out,
                     size_t Length)
{
    if (Length < 16 || (Length & 15) || ((uintptr_t)Key & 15))
        return CR_INVALID_PARAMETER;
    if (!CrAesAvailable())
        return CR_NOT_SUPPORTED;
    const uint8_t *Src = In;
    uint8_t *Dst = Out;
    uint8_t Tw[16], Buf[16];
    for (int i = 0; i < 8; i++) {
        Tw[i] = (uint8_t)(DataUnit >> (8 * i));
        Tw[8 + i] = 0;
    }
    CR_VECTOR_STATE V;
    CrBeginVectorUse(&V);
    Block(&Key->Tweak, false, Tw, Tw);
    uint64_t T[2];
    T[0] = T[1] = 0;
    for (int i = 0; i < 8; i++) {
        T[0] |= (uint64_t)Tw[i] << (8 * i);
        T[1] |= (uint64_t)Tw[8 + i] << (8 * i);
    }
    for (size_t Off = 0; Off < Length; Off += 16) {
        for (int i = 0; i < 16; i++)
            Buf[i] = Src[Off + i] ^ (uint8_t)(T[i >> 3] >> (8 * (i & 7)));
        Block(&Key->Data, Decrypt, Buf, Buf);
        for (int i = 0; i < 16; i++)
            Dst[Off + i] = Buf[i] ^ (uint8_t)(T[i >> 3] >> (8 * (i & 7)));
        MulAlpha(T);
    }
    CrEndVectorUse(&V);
    CrZeroize(Tw, sizeof(Tw));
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
    CrBeginVectorUse(&V);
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
    CrEndVectorUse(&V);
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
    CrBeginVectorUse(&V);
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
    CrEndVectorUse(&V);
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
