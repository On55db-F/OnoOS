// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Known-answer tests of the crypto provider. The kernel runs them at every
// boot (a provider that gives wrong answers must not protect anything), the
// host test tests/crypto runs them under ASan/UBSan. Vectors come from the
// standards (FIPS 197, IEEE 1619, RFC 3394/4231/5869/7748/9106) and from the
// upstream mldsa-native / mlkem-native test vectors, which those projects
// check against the NIST ACVP vectors.

#include <onoos/cr.h>

#include "crpq.h"
#include "crhbs_kat.h"
#include "monocypher.h"

// mldsa-native / mlkem-native v2.1.0 examples/monolithic_build_multilevel:
// seed (= ML-KEM d and m), ML-KEM z, and SHA-256 of the expected outputs.
static const uint8_t Seed[32] = {
    0x93, 0x4d, 0x60, 0xb3, 0x56, 0x24, 0xd7, 0x40, 0xb3, 0x0a, 0x7f, 0x22,
    0x7a, 0xf2, 0xae, 0x7c, 0x67, 0x8e, 0x4e, 0x04, 0xe1, 0x3c, 0x5f, 0x50,
    0x9e, 0xad, 0xe2, 0xb7, 0x9a, 0xea, 0x77, 0xe2,
};
static const uint8_t KemZ[32] = {
    0x3e, 0x2a, 0x2e, 0xa6, 0xc9, 0xc4, 0x76, 0xfc, 0x49, 0x37, 0xb0, 0x13,
    0xc9, 0x93, 0xa7, 0x93, 0xd6, 0xc0, 0xab, 0x99, 0x60, 0x69, 0x5b, 0xa8,
    0x38, 0xf6, 0x49, 0xda, 0x53, 0x9c, 0xa3, 0xd0,
};
static const uint8_t Dsa65PkHash[32] = {
    0xb9, 0x91, 0x81, 0x58, 0x30, 0x9a, 0x18, 0xdc, 0x8a, 0x96, 0x90, 0x09,
    0xa9, 0xdd, 0x3f, 0xda, 0xc3, 0x12, 0x8c, 0x29, 0x7c, 0x08, 0x03, 0x29,
    0xb9, 0x18, 0x8e, 0xcf, 0x07, 0xdb, 0x6f, 0xe9,
};
static const uint8_t Dsa65SkHash[32] = {
    0x13, 0xba, 0x3e, 0x12, 0x03, 0x3b, 0xdd, 0xdf, 0x09, 0xdd, 0xa4, 0xb1,
    0x65, 0x65, 0xa7, 0xd5, 0x48, 0x86, 0x04, 0x44, 0xa9, 0xc2, 0x14, 0xe5,
    0xc8, 0x12, 0xf0, 0xee, 0xba, 0x1b, 0x26, 0x59,
};
static const uint8_t Dsa65SigHash[32] = {
    0xcc, 0x53, 0x1f, 0x10, 0x81, 0xf2, 0x72, 0x1e, 0x5e, 0x8a, 0xe0, 0x30,
    0xf0, 0x74, 0xf0, 0xa0, 0x5e, 0x31, 0x70, 0x0b, 0x71, 0x02, 0xc6, 0x49,
    0xec, 0x2a, 0x00, 0xbe, 0x9e, 0x92, 0xf3, 0x35,
};
static const uint8_t Dsa87PkHash[32] = {
    0xc0, 0x8b, 0x47, 0x8f, 0xdd, 0x48, 0x5c, 0xac, 0x7a, 0x67, 0x19, 0xc2,
    0xa7, 0xd2, 0x6e, 0x12, 0xc2, 0xb7, 0xbb, 0xc5, 0x56, 0xfc, 0xb7, 0x18,
    0x75, 0x1b, 0x7b, 0xda, 0xbc, 0xa8, 0x47, 0x34,
};
static const uint8_t Dsa87SigHash[32] = {
    0x5f, 0x84, 0xb0, 0x1d, 0x4f, 0x57, 0x2d, 0x5f, 0x54, 0x61, 0x03, 0x2c,
    0xe6, 0x78, 0xd8, 0x7c, 0x33, 0x8b, 0xa2, 0x9a, 0x97, 0x7a, 0xde, 0xb7,
    0x1a, 0xd3, 0x62, 0xeb, 0xd1, 0x29, 0x54, 0x9c,
};
static const uint8_t Kem768PkHash[32] = {
    0xc4, 0x5a, 0x69, 0x9a, 0x9e, 0xfc, 0xb1, 0xa7, 0x99, 0x57, 0x8c, 0xe9,
    0x5f, 0x24, 0xb0, 0x63, 0xb0, 0xb9, 0xdd, 0xc0, 0x87, 0x9a, 0xfd, 0xb3,
    0x96, 0x7f, 0xd9, 0xe1, 0xe3, 0xe8, 0xc2, 0x47,
};
static const uint8_t Kem768SkHash[32] = {
    0x1d, 0xc4, 0xab, 0x01, 0x88, 0xbf, 0xd9, 0x0b, 0x41, 0xbb, 0xd9, 0x18,
    0x84, 0xe4, 0x0a, 0x41, 0xcc, 0xd0, 0xf4, 0x6e, 0x5d, 0x37, 0x54, 0xb6,
    0x15, 0x37, 0x3c, 0x96, 0x56, 0xf6, 0xaf, 0x39,
};
static const uint8_t Kem768CtHash[32] = {
    0x0b, 0x99, 0xb2, 0xaf, 0x81, 0x97, 0x19, 0x43, 0xe4, 0xef, 0x6e, 0x6f,
    0x17, 0xf4, 0x2b, 0xe4, 0xf3, 0xca, 0xa9, 0xfe, 0xa1, 0x8d, 0xa0, 0xf6,
    0x3d, 0xf1, 0xd4, 0x36, 0x39, 0xa7, 0x47, 0x43,
};
static const uint8_t Kem768Ss[32] = {
    0x0b, 0x1b, 0x32, 0xbe, 0x26, 0x24, 0x7c, 0xbc, 0xbe, 0x09, 0x16, 0xf8,
    0xb0, 0xb7, 0x29, 0x69, 0x9c, 0x32, 0xa9, 0x6d, 0x51, 0xef, 0xa4, 0xa4,
    0xcd, 0x5b, 0x28, 0x92, 0x39, 0xc8, 0x20, 0x7e,
};
static const uint8_t Kem1024PkHash[32] = {
    0xd9, 0x4b, 0x79, 0xa3, 0x39, 0x76, 0xd1, 0xa3, 0x2c, 0xc8, 0x5e, 0x7f,
    0x21, 0x76, 0x86, 0xaa, 0x53, 0x2e, 0xb7, 0x7e, 0x3f, 0x60, 0xde, 0x5a,
    0x09, 0xc8, 0x09, 0x59, 0xb9, 0x99, 0x1c, 0x6c,
};
static const uint8_t Kem1024CtHash[32] = {
    0x97, 0x45, 0xd9, 0x27, 0xc0, 0x3d, 0xce, 0x34, 0x79, 0x5c, 0x0c, 0x86,
    0x8a, 0xfa, 0xc8, 0x93, 0x87, 0xe4, 0x99, 0xb8, 0x42, 0x6b, 0xc3, 0x2d,
    0xda, 0x54, 0x15, 0x8e, 0x57, 0x3e, 0x5b, 0xb5,
};
static const uint8_t Kem1024Ss[32] = {
    0xfa, 0x24, 0x82, 0x8f, 0x2b, 0x3d, 0xec, 0xb0, 0x5d, 0x0e, 0x8d, 0x1e,
    0x72, 0x8c, 0x52, 0x93, 0x8b, 0xfb, 0x8c, 0xe7, 0x39, 0xa6, 0x1c, 0x7d,
    0xb9, 0x36, 0xee, 0xe7, 0x7d, 0xd1, 0x98, 0xa6,
};

// RFC 4231 test case 2 (HMAC-SHA-512).
static const uint8_t HmacExpected[64] = {
    0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2, 0xe3, 0x95, 0xfb, 0xe7,
    0x3b, 0x56, 0xe0, 0xa3, 0x87, 0xbd, 0x64, 0x22, 0x2e, 0x83, 0x1f, 0xd6,
    0x10, 0x27, 0x0c, 0xd7, 0xea, 0x25, 0x05, 0x54, 0x97, 0x58, 0xbf, 0x75,
    0xc0, 0x5a, 0x99, 0x4a, 0x6d, 0x03, 0x4f, 0x65, 0xf8, 0xf0, 0xe6, 0xfd,
    0xca, 0xea, 0xb1, 0xa3, 0x4d, 0x4a, 0x6b, 0x4b, 0x63, 0x6e, 0x07, 0x0a,
    0x38, 0xbc, 0xe7, 0x37,
};

// HKDF-SHA-512 with the inputs of RFC 5869 test case 1 (L = 42), computed
// with an independent implementation (Python cryptography / OpenSSL).
static const uint8_t HkdfExpected[42] = {
    0x83, 0x23, 0x90, 0x08, 0x6c, 0xda, 0x71, 0xfb, 0x47, 0x62, 0x5b, 0xb5,
    0xce, 0xb1, 0x68, 0xe4, 0xc8, 0xe2, 0x6a, 0x1a, 0x16, 0xed, 0x34, 0xd9,
    0xfc, 0x7f, 0xe9, 0x2c, 0x14, 0x81, 0x57, 0x93, 0x38, 0xda, 0x36, 0x2c,
    0xb8, 0xd9, 0xf9, 0x25, 0xd7, 0xcb,
};

// RFC 9106 section 5.3 (Argon2id).
static const uint8_t Argon2idExpected[32] = {
    0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3,
    0x4a, 0x8b, 0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e,
    0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59,
};

// RFC 7748 section 6.1 (X25519).
static const uint8_t AliceSecret[32] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72,
    0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
    0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
};
static const uint8_t BobPublic[32] = {
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2,
    0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
    0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
};
static const uint8_t X25519Shared[32] = {
    0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4,
    0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
    0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
};

// FIPS 197 appendix C.3 (AES-256).
static const uint8_t AesPlain[16] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff,
};
static const uint8_t AesCipher[16] = {
    0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90,
    0x4b, 0x49, 0x60, 0x89,
};

// IEEE 1619-2018 XTS-AES-256 vector 10 (data unit 0xFF, 512 bytes): keys,
// first ciphertext block and SHA-256 of the whole ciphertext.
static const uint8_t XtsKey[64] = {
    0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45, 0x23, 0x53, 0x60, 0x28,
    0x74, 0x71, 0x35, 0x26, 0x62, 0x49, 0x77, 0x57, 0x24, 0x70, 0x93, 0x69,
    0x99, 0x59, 0x57, 0x49, 0x66, 0x96, 0x76, 0x27, 0x31, 0x41, 0x59, 0x26,
    0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33, 0x83, 0x27, 0x95,
    0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37, 0x51, 0x05, 0x82, 0x09,
    0x74, 0x94, 0x45, 0x92,
};
static const uint8_t XtsFirst[16] = {
    0x1c, 0x3b, 0x3a, 0x10, 0x2f, 0x77, 0x03, 0x86, 0xe4, 0x83, 0x6c, 0x99,
    0xe3, 0x70, 0xcf, 0x9b,
};
static const uint8_t XtsHash[32] = {
    0xe9, 0x7e, 0x97, 0x4f, 0xa3, 0x93, 0xaf, 0x79, 0x4f, 0x7a, 0x46, 0x84,
    0x39, 0x58, 0x14, 0xcf, 0x82, 0x0d, 0xe6, 0x0a, 0x01, 0xea, 0xec, 0x67,
    0x7d, 0x87, 0xb4, 0x52, 0xe3, 0x16, 0xb3, 0x64,
};

// RFC 3394 section 4.6 (256-bit key data with a 256-bit KEK).
static const uint8_t KwData[32] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};
static const uint8_t KwWrapped[40] = {
    0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4, 0xcb, 0xcc, 0xb3, 0x5c,
    0xfb, 0x87, 0xf8, 0x26, 0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26,
    0xcb, 0xc7, 0xf0, 0xe7, 0x1a, 0x99, 0xf4, 0x3b, 0xfb, 0x98, 0x8b, 0x9b,
    0x7a, 0x02, 0xdd, 0x21,
};


// SHA-384 ("abc", FIPS 180-4), HMAC-SHA-256/384 (RFC 4231 case 2),
// HKDF-SHA-256 (RFC 5869 case 1), AES-256-GCM (McGrew-Viega case 14),
// ChaCha20-Poly1305 (RFC 8439 2.8.2 tag), and SHA-256 of both AEADs over a
// 77-byte message (partial blocks, associated data).
static const uint8_t Sha384Abc[48] = {
    0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
    0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
    0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
};
static const uint8_t Hmac256Expected[32] = {
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
};
static const uint8_t Hmac384Expected[48] = {
    0xaf, 0x45, 0xd2, 0xe3, 0x76, 0x48, 0x40, 0x31, 0x61, 0x7f, 0x78, 0xd2, 0xb5, 0x8a, 0x6b, 0x1b,
    0x9c, 0x7e, 0xf4, 0x64, 0xf5, 0xa0, 0x1b, 0x47, 0xe4, 0x2e, 0xc3, 0x73, 0x63, 0x22, 0x44, 0x5e,
    0x8e, 0x22, 0x40, 0xca, 0x5e, 0x69, 0xe2, 0xc7, 0x8b, 0x32, 0x39, 0xec, 0xfa, 0xb2, 0x16, 0x49,
};
static const uint8_t Hkdf256Expected[42] = {
    0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
    0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
    0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
};
static const uint8_t GcmTc14[32] = {
    0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
    0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
};
static const uint8_t ChaChaPolyTag[16] = {
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
};
static const uint8_t Gcm77Hash[32] = {
    0xec, 0x8a, 0x5a, 0xa3, 0xcf, 0xe3, 0xdb, 0xe0, 0x01, 0x56, 0x75, 0xda, 0xb9, 0x8c, 0x6f, 0x96,
    0x36, 0xb2, 0xf0, 0xf1, 0x13, 0x3f, 0x81, 0x8b, 0x92, 0x15, 0x6c, 0xf8, 0x8e, 0x35, 0x92, 0x31,
};
static const uint8_t ChaCha77Hash[32] = {
    0x7c, 0x2d, 0xd9, 0x02, 0x5d, 0x4c, 0x25, 0x0f, 0x85, 0x3b, 0x70, 0xb0, 0x26, 0x3c, 0xcb, 0x35,
    0x82, 0xbc, 0x14, 0xdc, 0xf2, 0xe8, 0x34, 0xf8, 0xd1, 0x26, 0x3a, 0xc1, 0x54, 0x04, 0xe9, 0xa0,
};

static bool Equal(const void *A, const void *B, size_t N)
{
    return RtlCryptoEqual(A, B, N);
}

static bool HashIs(const void *Data, size_t Length, const uint8_t Expected[32])
{
    uint8_t H[32];
    RtlSha256(Data, Length, H);
    return Equal(H, Expected, 32);
}

static const char *Failed;
static void (*ReportFn)(bool, const char *);

static void Report(bool Ok, const char *What)
{
    if (!Ok && !Failed)
        Failed = What;
    if (ReportFn)
        ReportFn(Ok, What);
}

static void TestAes(CR_AES_IMPL Impl, const uint8_t Key[32])
{
    bool Hw = Impl == CR_AES_HARDWARE;
    if (Hw && !CrAesHardwareAvailable()) {
        Report(true, "crypto: no AES-NI on this processor: hardware AES tests skipped");
        return;
    }
    CR_AES256_KEY *K = CrAllocate(sizeof(CR_XTS_KEY) + 16);
    uint8_t *Data = CrAllocate(512);
    if (!K || !Data) {
        Report(false, "crypto: memory for the AES tests");
        if (K) CrFree(K, sizeof(CR_XTS_KEY) + 16);
        if (Data) CrFree(Data, 512);
        return;
    }
    CR_XTS_KEY *Xk = (CR_XTS_KEY *)(((uintptr_t)K + 15) & ~(uintptr_t)15);
    uint8_t Block[16], Back[16];
    bool AesOk = CrAes256SetKeyEx(&Xk->Data, Key, Impl) == CR_OK &&
                 CrAes256EncryptBlock(&Xk->Data, AesPlain, Block) == CR_OK && Equal(Block, AesCipher, 16) &&
                 CrAes256DecryptBlock(&Xk->Data, Block, Back) == CR_OK && Equal(Back, AesPlain, 16);
    Report(AesOk, Hw ? "crypto: AES-256 with AES-NI (FIPS 197 C.3), encrypt and decrypt"
                     : "crypto: AES-256 constant-time software (FIPS 197 C.3), encrypt and decrypt");

    bool XtsOk = false, XtsBack = false;
    if (CrXtsSetKeyEx(Xk, XtsKey, Impl) == CR_OK) {
        for (int i = 0; i < 512; i++)
            Data[i] = (uint8_t)i;
        XtsOk = CrXtsEncrypt(Xk, 0xFF, Data, Data, 512) == CR_OK && Equal(Data, XtsFirst, 16) &&
                HashIs(Data, 512, XtsHash);
        XtsBack = CrXtsDecrypt(Xk, 0xFF, Data, Data, 512) == CR_OK;
        for (int i = 0; i < 512 && XtsBack; i++)
            XtsBack = Data[i] == (uint8_t)i;
    }
    Report(XtsOk && XtsBack, Hw ? "crypto: XTS-AES-256 with AES-NI (IEEE 1619 vector 10)"
                                : "crypto: XTS-AES-256 software (IEEE 1619 vector 10)");
    uint8_t Same[64] = { 0 };
    Report(CrXtsSetKeyEx(Xk, Same, Impl) == CR_INVALID_PARAMETER, "crypto: XTS refuses Key1 == Key2");
    CrFree(Data, 512);
    CrFree(K, sizeof(CR_XTS_KEY) + 16);
}

static void TestSymmetric(void)
{
    uint8_t Mac[64];
    CrHmacSha512("Jefe", 4, "what do ya want for nothing?", 28, Mac);
    Report(Equal(Mac, HmacExpected, 64), "crypto: HMAC-SHA-512 (RFC 4231)");

    uint8_t Ikm[22], Salt[13], Info[10], Okm[42];
    for (int i = 0; i < 22; i++) Ikm[i] = 0x0B;
    for (int i = 0; i < 13; i++) Salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) Info[i] = (uint8_t)(0xF0 + i);
    Report(CrHkdfSha512(Salt, 13, Ikm, 22, Info, 10, Okm, 42) == CR_OK && Equal(Okm, HkdfExpected, 42),
           "crypto: HKDF-SHA-512");

    uint8_t Pass[32], ASalt[16], Secret[8], Ad[12], Tag[32];
    for (int i = 0; i < 32; i++) Pass[i] = 1;
    for (int i = 0; i < 16; i++) ASalt[i] = 2;
    for (int i = 0; i < 8; i++) Secret[i] = 3;
    for (int i = 0; i < 12; i++) Ad[i] = 4;
    Report(CrArgon2idEx(Pass, 32, ASalt, 16, Secret, 8, Ad, 12, 32, 3, 4, Tag, 32) == CR_OK &&
               Equal(Tag, Argon2idExpected, 32),
           "crypto: Argon2id (RFC 9106)");

    uint8_t Shared[32];
    crypto_x25519(Shared, AliceSecret, BobPublic);
    Report(Equal(Shared, X25519Shared, 32), "crypto: X25519 (RFC 7748)");

    static const CR_AES_IMPL Impls[] = { CR_AES_HARDWARE, CR_AES_SOFTWARE };
    uint8_t Key[32];
    for (int i = 0; i < 32; i++)
        Key[i] = (uint8_t)i;
    for (int n = 0; n < 2; n++)
        TestAes(Impls[n], Key);
    uint8_t Wrapped[40], Unwrapped[32];
    bool KwOk = CrAesKeyWrap(Key, KwData, 32, Wrapped) == CR_OK && Equal(Wrapped, KwWrapped, 40) &&
                CrAesKeyUnwrap(Key, Wrapped, 40, Unwrapped) == CR_OK && Equal(Unwrapped, KwData, 32);
    Wrapped[5] ^= 1;
    Report(KwOk && CrAesKeyUnwrap(Key, Wrapped, 40, Unwrapped) == CR_DECRYPT_FAILED,
           "crypto: AES-256 key wrap (RFC 3394), tampering detected");
}

static void TestAead(void)
{
    uint8_t D[48];
    Report(CrHash(ONO_ALG_SHA2_384, "abc", 3, D, 48) == CR_OK && Equal(D, Sha384Abc, 48), "crypto: SHA-384");
    CR_HASH_CTX H;
    bool Ok = CrHashInit(&H, ONO_ALG_SHA2_384) == CR_OK;
    CrHashUpdate(&H, "a", 1);
    CrHashUpdate(&H, "bc", 2);
    CrHashPeek(&H, D);
    Ok = Ok && Equal(D, Sha384Abc, 48);
    CrHashFinal(&H, D);
    Report(Ok && Equal(D, Sha384Abc, 48), "crypto: incremental hash, peek keeps the context");
    Report(CrHmac(ONO_ALG_SHA2_256, "Jefe", 4, "what do ya want for nothing?", 28, D) == CR_OK &&
               Equal(D, Hmac256Expected, 32) &&
               CrHmac(ONO_ALG_SHA2_384, "Jefe", 4, "what do ya want for nothing?", 28, D) == CR_OK &&
               Equal(D, Hmac384Expected, 48),
           "crypto: HMAC-SHA-256 and HMAC-SHA-384 (RFC 4231)");
    uint8_t Ikm[22], Salt[13], Info[10], Prk[32], Okm[42];
    for (int i = 0; i < 22; i++) Ikm[i] = 0x0B;
    for (int i = 0; i < 13; i++) Salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) Info[i] = (uint8_t)(0xF0 + i);
    Report(CrHkdfExtract(ONO_ALG_SHA2_256, Salt, 13, Ikm, 22, Prk) == CR_OK &&
               CrHkdfExpand(ONO_ALG_SHA2_256, Prk, 32, Info, 10, Okm, 42) == CR_OK && Equal(Okm, Hkdf256Expected, 42),
           "crypto: HKDF-SHA-256 (RFC 5869)");

    uint8_t Zero[32] = { 0 }, Out[32], Back[16];
    Ok = CrAeadSeal(ONO_ALG_AES_256_GCM, Zero, 32, Zero, 12, NULL, 0, Zero, 16, Out) == CR_OK &&
         Equal(Out, GcmTc14, 32) &&
         CrAeadOpen(ONO_ALG_AES_256_GCM, Zero, 32, Zero, 12, NULL, 0, Out, 32, Back) == CR_OK && Equal(Back, Zero, 16);
    Out[31] ^= 1;
    Report(Ok && CrAeadOpen(ONO_ALG_AES_256_GCM, Zero, 32, Zero, 12, NULL, 0, Out, 32, Back) == CR_DECRYPT_FAILED,
           "crypto: AES-256-GCM (SP 800-38D), tampering refused");

    static const char Sunscreen[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
                                    "for the future, sunscreen would be it.";
    static const uint8_t CcNonce[12] = { 0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
    static const uint8_t CcAd[12] = { 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
    uint8_t CcKey[32], Sealed[114 + 16];
    for (int i = 0; i < 32; i++) CcKey[i] = (uint8_t)(0x80 + i);
    Report(CrAeadSeal(ONO_ALG_CHACHA20_POLY1305, CcKey, 32, CcNonce, 12, CcAd, 12, Sunscreen, 114, Sealed) == CR_OK &&
               Equal(Sealed + 114, ChaChaPolyTag, 16),
           "crypto: ChaCha20-Poly1305 (RFC 8439)");

    uint8_t Key[32], Nonce[12], Msg[77], Ct[77 + 16];
    for (int i = 0; i < 32; i++) Key[i] = (uint8_t)i;
    for (int i = 0; i < 12; i++) Nonce[i] = (uint8_t)i;
    for (int i = 0; i < 77; i++) Msg[i] = (uint8_t)(i * 7);
    static const ONO_CRYPT_ALG Aeads[2] = { ONO_ALG_AES_256_GCM, ONO_ALG_CHACHA20_POLY1305 };
    const uint8_t *Hashes[2] = { Gcm77Hash, ChaCha77Hash };
    Ok = true;
    for (int a = 0; a < 2; a++) {
        Ok = Ok && CrAeadSeal(Aeads[a], Key, 32, Nonce, 12, "OnoOS AEAD", 10, Msg, 77, Ct) == CR_OK &&
             HashIs(Ct, sizeof(Ct), Hashes[a]) &&
             CrAeadOpen(Aeads[a], Key, 32, Nonce, 12, "OnoOS AEAD", 10, Ct, sizeof(Ct), Ct) == CR_OK &&
             Equal(Ct, Msg, 77);
    }
    Report(Ok, "crypto: AEAD partial blocks with associated data, in place");
}

static void TestMlDsa(void)
{
    static const char Msg[] = "This is a test message for ML-DSA digital signature algorithm!";
    static const char Ctx[] = "test_context_123";
    uint8_t Pre[2 + sizeof(Ctx) - 1];
    Pre[0] = 0;                        // pure ML-DSA (FIPS 204 algorithm 2)
    Pre[1] = sizeof(Ctx) - 1;
    for (size_t i = 0; i < sizeof(Ctx) - 1; i++)
        Pre[2 + i] = (uint8_t)Ctx[i];

    size_t Need = ONO_ML_DSA_87_PUBLIC_KEY_SIZE + ONO_ML_DSA_87_SECRET_KEY_SIZE + ONO_ML_DSA_87_SIGNATURE_SIZE;
    uint8_t *Mem = CrAllocate(Need);
    if (!Mem) {
        Report(false, "crypto: memory for the ML-DSA tests");
        return;
    }
    uint8_t *Pk = Mem, *Sk = Mem + ONO_ML_DSA_87_PUBLIC_KEY_SIZE, *Sig = Sk + ONO_ML_DSA_87_SECRET_KEY_SIZE;

    bool Ok = OnoMldsa65_keypair_internal(Pk, Sk, Seed) == 0 &&
              HashIs(Pk, ONO_ML_DSA_65_PUBLIC_KEY_SIZE, Dsa65PkHash) &&
              HashIs(Sk, ONO_ML_DSA_65_SECRET_KEY_SIZE, Dsa65SkHash);
    Report(Ok, "crypto: ML-DSA-65 key generation (known answer)");
    Ok = OnoMldsa65_signature_internal(Sig, (const uint8_t *)Msg, sizeof(Msg) - 1, Pre, sizeof(Pre), Seed, Sk,
                                       0) == 0 &&
         HashIs(Sig, ONO_ML_DSA_65_SIGNATURE_SIZE, Dsa65SigHash);
    Report(Ok, "crypto: ML-DSA-65 signature (known answer)");
    Ok = CrSignatureVerify(ONO_ALG_ML_DSA_65, Pk, ONO_ML_DSA_65_PUBLIC_KEY_SIZE, Ctx, sizeof(Ctx) - 1, Msg,
                           sizeof(Msg) - 1, Sig, ONO_ML_DSA_65_SIGNATURE_SIZE) == CR_OK;
    Sig[100] ^= 0x10;
    bool Forged = CrSignatureVerify(ONO_ALG_ML_DSA_65, Pk, ONO_ML_DSA_65_PUBLIC_KEY_SIZE, Ctx, sizeof(Ctx) - 1,
                                    Msg, sizeof(Msg) - 1, Sig, ONO_ML_DSA_65_SIGNATURE_SIZE) == CR_BAD_SIGNATURE;
    Sig[100] ^= 0x10;
    bool OtherCtx = CrSignatureVerify(ONO_ALG_ML_DSA_65, Pk, ONO_ML_DSA_65_PUBLIC_KEY_SIZE, "x", 1, Msg,
                                      sizeof(Msg) - 1, Sig, ONO_ML_DSA_65_SIGNATURE_SIZE) == CR_BAD_SIGNATURE;
    bool Short = CrSignatureVerify(ONO_ALG_ML_DSA_65, Pk, ONO_ML_DSA_65_PUBLIC_KEY_SIZE, Ctx, sizeof(Ctx) - 1,
                                   Msg, sizeof(Msg) - 1, Sig, 100) == CR_INVALID_PARAMETER;
    Report(Ok && Forged && OtherCtx && Short,
           "crypto: ML-DSA-65 verify accepts the signature, refuses a forged one, another context, a bad length");

    Ok = OnoMldsa87_keypair_internal(Pk, Sk, Seed) == 0 && HashIs(Pk, ONO_ML_DSA_87_PUBLIC_KEY_SIZE, Dsa87PkHash) &&
         OnoMldsa87_signature_internal(Sig, (const uint8_t *)Msg, sizeof(Msg) - 1, Pre, sizeof(Pre), Seed, Sk,
                                       0) == 0 &&
         HashIs(Sig, ONO_ML_DSA_87_SIGNATURE_SIZE, Dsa87SigHash) &&
         CrSignatureVerify(ONO_ALG_ML_DSA_87, Pk, ONO_ML_DSA_87_PUBLIC_KEY_SIZE, Ctx, sizeof(Ctx) - 1, Msg,
                           sizeof(Msg) - 1, Sig, ONO_ML_DSA_87_SIGNATURE_SIZE) == CR_OK;
    Report(Ok, "crypto: ML-DSA-87 key generation, signature and verification (known answer)");
    CrFree(Mem, Need);
}

static void TestMlKem(void)
{
    size_t Need = ONO_ML_KEM_1024_PUBLIC_KEY_SIZE + ONO_ML_KEM_1024_SECRET_KEY_SIZE +
                  ONO_ML_KEM_1024_CIPHERTEXT_SIZE + 64 + 64 + 64;
    uint8_t *Mem = CrAllocate(Need);
    if (!Mem) {
        Report(false, "crypto: memory for the ML-KEM tests");
        return;
    }
    uint8_t *Pk = Mem, *Sk = Pk + ONO_ML_KEM_1024_PUBLIC_KEY_SIZE, *Ct = Sk + ONO_ML_KEM_1024_SECRET_KEY_SIZE;
    uint8_t *Coins = Ct + ONO_ML_KEM_1024_CIPHERTEXT_SIZE, *Ss = Coins + 64, *Ss2 = Ss + 64;
    for (int i = 0; i < 32; i++) {
        Coins[i] = Seed[i];
        Coins[32 + i] = KemZ[i];
    }
    bool Ok = OnoMlkem768_keypair_derand(Pk, Sk, Coins) == 0 &&
              HashIs(Pk, ONO_ML_KEM_768_PUBLIC_KEY_SIZE, Kem768PkHash) &&
              HashIs(Sk, ONO_ML_KEM_768_SECRET_KEY_SIZE, Kem768SkHash) &&
              OnoMlkem768_enc_derand(Ct, Ss, Pk, Seed) == 0 &&
              HashIs(Ct, ONO_ML_KEM_768_CIPHERTEXT_SIZE, Kem768CtHash) && Equal(Ss, Kem768Ss, 32) &&
              CrKemDecapsulate(ONO_ALG_ML_KEM_768, Sk, ONO_ML_KEM_768_SECRET_KEY_SIZE, Ct,
                               ONO_ML_KEM_768_CIPHERTEXT_SIZE, Ss2, 32) == CR_OK &&
              Equal(Ss2, Kem768Ss, 32);
    Ct[7] ^= 1;
    bool Rejected = CrKemDecapsulate(ONO_ALG_ML_KEM_768, Sk, ONO_ML_KEM_768_SECRET_KEY_SIZE, Ct,
                                     ONO_ML_KEM_768_CIPHERTEXT_SIZE, Ss2, 32) == CR_OK &&
                    !Equal(Ss2, Kem768Ss, 32);
    Report(Ok && Rejected, "crypto: ML-KEM-768 (known answer, implicit rejection of a modified ciphertext)");

    Ok = OnoMlkem1024_keypair_derand(Pk, Sk, Coins) == 0 &&
         HashIs(Pk, ONO_ML_KEM_1024_PUBLIC_KEY_SIZE, Kem1024PkHash) &&
         OnoMlkem1024_enc_derand(Ct, Ss, Pk, Seed) == 0 &&
         HashIs(Ct, ONO_ML_KEM_1024_CIPHERTEXT_SIZE, Kem1024CtHash) && Equal(Ss, Kem1024Ss, 32) &&
         CrKemDecapsulate(ONO_ALG_ML_KEM_1024, Sk, ONO_ML_KEM_1024_SECRET_KEY_SIZE, Ct,
                          ONO_ML_KEM_1024_CIPHERTEXT_SIZE, Ss2, 32) == CR_OK &&
         Equal(Ss2, Kem1024Ss, 32);
    Report(Ok, "crypto: ML-KEM-1024 (known answer)");
    CrFree(Mem, Need);

    // Hybrid round trips with fresh keys, and the seeded key pair of the
    // 1024 hybrid (disk recovery keys): same seed, same key pair.
    size_t HNeed = 2 * ONO_X25519_ML_KEM_1024_PUBLIC_KEY_SIZE + ONO_X25519_ML_KEM_1024_SECRET_KEY_SIZE +
                   ONO_X25519_ML_KEM_1024_CIPHERTEXT_SIZE + 128;
    Mem = CrAllocate(HNeed);
    if (!Mem) {
        Report(false, "crypto: memory for the hybrid KEM test");
        return;
    }
    uint8_t *HPk = Mem, *HPk2 = HPk + ONO_X25519_ML_KEM_1024_PUBLIC_KEY_SIZE;
    uint8_t *HSk = HPk2 + ONO_X25519_ML_KEM_1024_PUBLIC_KEY_SIZE;
    uint8_t *HCt = HSk + ONO_X25519_ML_KEM_1024_SECRET_KEY_SIZE, *A = HCt + ONO_X25519_ML_KEM_1024_CIPHERTEXT_SIZE;
    uint8_t *B = A + 64;
    static const ONO_CRYPT_ALG Hybrids[] = { ONO_ALG_X25519_ML_KEM_768, ONO_ALG_X25519_ML_KEM_1024 };
    for (int h = 0; h < 2; h++) {
        const CR_ALG_INFO *I = CrGetAlgorithmInfo(Hybrids[h]);
        Ok = I && CrKemKeyPair(Hybrids[h], HPk, I->PublicKeySize, HSk, I->SecretKeySize) == CR_OK &&
             CrKemEncapsulate(Hybrids[h], HPk, I->PublicKeySize, HCt, I->OutputSize, A, 64) == CR_OK &&
             CrKemDecapsulate(Hybrids[h], HSk, I->SecretKeySize, HCt, I->OutputSize, B, 64) == CR_OK &&
             Equal(A, B, 64);
        Report(Ok, h == 0 ? "crypto: X25519MLKEM768 hybrid key exchange round trip"
                          : "crypto: X25519MLKEM1024 hybrid key exchange round trip");
    }
    const CR_ALG_INFO *I = CrGetAlgorithmInfo(ONO_ALG_X25519_ML_KEM_1024);
    Ok = CrKemKeyPairFromSeed(ONO_ALG_X25519_ML_KEM_1024, Seed, HPk, I->PublicKeySize, HSk, I->SecretKeySize) ==
             CR_OK &&
         CrKemKeyPairFromSeed(ONO_ALG_X25519_ML_KEM_1024, Seed, HPk2, I->PublicKeySize, HSk, I->SecretKeySize) ==
             CR_OK &&
         Equal(HPk, HPk2, I->PublicKeySize) &&
         CrKemEncapsulate(ONO_ALG_X25519_ML_KEM_1024, HPk, I->PublicKeySize, HCt, I->OutputSize, A, 64) == CR_OK &&
         CrKemDecapsulate(ONO_ALG_X25519_ML_KEM_1024, HSk, I->SecretKeySize, HCt, I->OutputSize, B, 64) == CR_OK &&
         Equal(A, B, 64);
    Report(Ok, "crypto: X25519MLKEM1024 key pair from a seed (recovery keys)");
    CrFree(Mem, HNeed);
}

static void TestHashBased(void)
{
    static const char Msg[] = HBS_KAT_MESSAGE;
    bool Ok = CrSignatureVerify(ONO_ALG_HSS_LMS_SHA256, HssKatPublicKey, sizeof(HssKatPublicKey), "kat", 3, Msg,
                                sizeof(Msg) - 1, HssKatSignature, sizeof(HssKatSignature)) == CR_OK &&
              CrSignatureVerify(ONO_ALG_HSS_LMS_SHA256, HssKatPublicKey, sizeof(HssKatPublicKey), "kaT", 3, Msg,
                                sizeof(Msg) - 1, HssKatSignature, sizeof(HssKatSignature)) == CR_BAD_SIGNATURE;
    Report(Ok, "crypto: HSS/LMS-SHA256 verification (H5, W8), other context refused");
    Ok = CrSignatureVerify(ONO_ALG_XMSS_SHA2_256, XmssKatPublicKey, sizeof(XmssKatPublicKey), "kat", 3, Msg,
                           sizeof(Msg) - 1, XmssKatSignature, sizeof(XmssKatSignature)) == CR_OK &&
         CrSignatureVerify(ONO_ALG_XMSS_SHA2_256, XmssKatPublicKey, sizeof(XmssKatPublicKey), "kat", 3, Msg,
                           sizeof(Msg) - 2, XmssKatSignature, sizeof(XmssKatSignature)) == CR_BAD_SIGNATURE;
    Report(Ok, "crypto: XMSS-SHA2_10_256 verification, other message refused");
}

static void TestRandom(void)
{
    uint8_t A[64], B[64];
    bool Ok = CrRandomBytes(A, sizeof(A)) == CR_OK && CrRandomBytes(B, sizeof(B)) == CR_OK && !Equal(A, B, 64);
    uint8_t Or = 0;
    for (int i = 0; i < 64; i++)
        Or |= A[i];
    Report(Ok && Or, "crypto: random generator (ChaCha20, fast key erasure) produces distinct output");
}

const char *CrRunSelfTests(void (*ReportCallback)(bool Ok, const char *What))
{
    Failed = NULL;
    ReportFn = ReportCallback;
    TestSymmetric();
    TestAead();
    TestMlDsa();
    TestMlKem();
    TestHashBased();
    TestRandom();
    ReportFn = NULL;
    return Failed;
}
