// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Host test of the crypto provider: the kernel's known-answer tests, plus
// round trips with fresh random keys, built with ASan/UBSan by
// tools/crypto-test.sh.

#include <stdio.h>
#include <string.h>

#include <onoos/cr.h>

static int Failures;

static void Report(bool Ok, const char *What)
{
    printf("  [%s] %s\n", Ok ? " OK " : "FAIL", What);
    if (!Ok)
        Failures++;
}

static void Check(bool Ok, const char *What) { Report(Ok, What); }

static void RoundTrips(void)
{
    static const ONO_CRYPT_ALG Sigs[] = { ONO_ALG_ED25519, ONO_ALG_ML_DSA_65, ONO_ALG_ML_DSA_87 };
    for (size_t i = 0; i < sizeof(Sigs) / sizeof(Sigs[0]); i++) {
        const CR_ALG_INFO *I = CrGetAlgorithmInfo(Sigs[i]);
        uint8_t Seed[32], Pk[ONO_MAX_PUBLIC_KEY_SIZE], Sk[ONO_ML_DSA_87_SECRET_KEY_SIZE], Sig[ONO_MAX_SIGNATURE_SIZE];
        bool Ok = CrRandomBytes(Seed, 32) == CR_OK &&
                  CrSignatureKeyPairFromSeed(Sigs[i], Seed, Pk, I->PublicKeySize, Sk, I->SecretKeySize) == CR_OK &&
                  CrSignatureSign(Sigs[i], Sk, I->SecretKeySize, "ctx", 3, "hello", 5, false, Sig, I->OutputSize) == CR_OK &&
                  CrSignatureVerify(Sigs[i], Pk, I->PublicKeySize, "ctx", 3, "hello", 5, Sig, I->OutputSize) == CR_OK &&
                  CrSignatureVerify(Sigs[i], Pk, I->PublicKeySize, "ctx", 3, "hellO", 5, Sig, I->OutputSize) ==
                      CR_BAD_SIGNATURE &&
                  CrSignatureVerify(Sigs[i], Pk, I->PublicKeySize, "ctX", 3, "hello", 5, Sig, I->OutputSize) ==
                      CR_BAD_SIGNATURE;
        char Name[96];
        snprintf(Name, sizeof(Name), "host: %s sign/verify round trip, other message and context refused", I->Name);
        Check(Ok, Name);
    }
    static const ONO_CRYPT_ALG Kems[] = { ONO_ALG_ML_KEM_768, ONO_ALG_ML_KEM_1024, ONO_ALG_X25519_ML_KEM_768 };
    for (size_t i = 0; i < sizeof(Kems) / sizeof(Kems[0]); i++) {
        const CR_ALG_INFO *I = CrGetAlgorithmInfo(Kems[i]);
        uint8_t Pk[2048], Sk[4096], Ct[2048], A[64], B[64];
        bool Ok = CrKemKeyPair(Kems[i], Pk, I->PublicKeySize, Sk, I->SecretKeySize) == CR_OK &&
                  CrKemEncapsulate(Kems[i], Pk, I->PublicKeySize, Ct, I->OutputSize, A, I->SharedSecretSize) == CR_OK &&
                  CrKemDecapsulate(Kems[i], Sk, I->SecretKeySize, Ct, I->OutputSize, B, I->SharedSecretSize) == CR_OK &&
                  memcmp(A, B, I->SharedSecretSize) == 0 &&
                  CrKemEncapsulate(Kems[i], Pk, I->PublicKeySize - 1, Ct, I->OutputSize, A, I->SharedSecretSize) ==
                      CR_INVALID_PARAMETER;
        char Name[96];
        snprintf(Name, sizeof(Name), "host: %s encapsulate/decapsulate round trip", I->Name);
        Check(Ok, Name);
    }
    Check(CrSignatureVerify(0x7777, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == CR_NOT_SUPPORTED,
          "host: unknown algorithm identifiers are refused");
}

int main(void)
{
    printf("crypto provider self-tests:\n");
    const char *Failed = CrRunSelfTests(Report);
    RoundTrips();
    if (Failed || Failures) {
        printf("crypto-test: %d failure(s)\n", Failures);
        return 1;
    }
    printf("crypto-test: all tests passed\n");
    return 0;
}
