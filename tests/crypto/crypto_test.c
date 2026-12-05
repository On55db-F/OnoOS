// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Host test of the crypto provider: the kernel's known-answer tests, plus
// round trips with fresh random keys, built with ASan/UBSan by
// tools/crypto-test.sh.

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <time.h>

#include <onoos/cr.h>
#include <onoos/crvol.h>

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
    static const ONO_CRYPT_ALG Kems[] = { ONO_ALG_ML_KEM_768, ONO_ALG_ML_KEM_1024, ONO_ALG_X25519_ML_KEM_768,
                                          ONO_ALG_X25519_ML_KEM_1024 };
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

// Encrypted volumes (kernel/crypto/crvol.c): every kind of slot, wrong
// credentials, a tampered header (falls back to the backup copy), hostile
// parameters, recovery codes and sector encryption.
static void VolumeTests(void)
{
    uint8_t *Area = calloc(1, ONOVOL_HEADER_AREA_SIZE), Master[64], Got[64];
    uint8_t KeyFile[64], OtherFile[64], Digest[64], OtherDigest[64], Seed[32];
    static uint8_t RecPk[CRVOL_RECOVERY_PUBLIC_KEY_SIZE], RecSk[CRVOL_RECOVERY_SECRET_KEY_SIZE];
    char Code[ONOVOL_RECOVERY_CODE_CHARS + 1];
    CRVOL_KDF_PARAMS Fast = { ONOVOL_ARGON2_MIN_KIB, 1, 1 };
    int Copy = -1, Slot = -1;

    CrRandomBytes(KeyFile, sizeof(KeyFile));
    CrRandomBytes(OtherFile, sizeof(OtherFile));
    CrVolKeyFileDigest(KeyFile, sizeof(KeyFile), Digest);
    CrVolKeyFileDigest(OtherFile, sizeof(OtherFile), OtherDigest);
    CrRandomBytes(Seed, sizeof(Seed));
    CrVolRecoveryEncode(Seed, Code);

    CRVOL_CREDENTIALS Pass = { .Passphrase = "correct horse", .PassphraseLength = 13 };
    CRVOL_CREDENTIALS Wrong = { .Passphrase = "correct hors3", .PassphraseLength = 13 };
    CRVOL_CREDENTIALS File = { .KeyFileDigest = Digest };
    CRVOL_CREDENTIALS Other = { .KeyFileDigest = OtherDigest };
    CRVOL_CREDENTIALS Both = { .Passphrase = "second", .PassphraseLength = 6, .KeyFileDigest = OtherDigest };
    CRVOL_CREDENTIALS BothNoFile = { .Passphrase = "second", .PassphraseLength = 6 };

    bool Ok = CrVolCreateHeader(Area, 512, ONOVOL_DEFAULT_DATA_OFFSET, 64 * 512, "test", 0, 0, Master) == CRVOL_OK &&
              CrVolAddSlot(Area, Master, ONOVOL_SLOT_PASSPHRASE, &Pass, &Fast, NULL, 0, NULL) == CRVOL_OK &&
              CrVolAddSlot(Area, Master, ONOVOL_SLOT_KEYFILE, &File, NULL, NULL, 0, NULL) == CRVOL_OK &&
              CrVolAddSlot(Area, Master, ONOVOL_SLOT_PASSPHRASE_KEYFILE, &Both, &Fast, NULL, 0, NULL) == CRVOL_OK &&
              CrVolRecoveryKeyPair(Seed, RecPk, RecSk) == CR_OK &&
              CrVolAddSlot(Area, Master, ONOVOL_SLOT_RECOVERY_KEM, NULL, NULL, RecPk, sizeof(RecPk), NULL) ==
                  CRVOL_OK &&
              CrVolSeal(Area, Master) == CRVOL_OK;
    memcpy(Area + ONOVOL_HEADER_SIZE, Area, ONOVOL_HEADER_SIZE);
    Check(Ok, "volume: header with passphrase, key file, two-factor and recovery slots");

    Ok = CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &Pass, Got, &Copy, &Slot) == CRVOL_OK &&
         !memcmp(Got, Master, 64) && Copy == 0 && Slot == 0;
    Check(Ok, "volume: passphrase opens slot 0");
    Check(CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &Wrong, Got, NULL, NULL) == CRVOL_WRONG_CREDENTIALS,
          "volume: wrong passphrase refused");
    Ok = CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &File, Got, NULL, &Slot) == CRVOL_OK && Slot == 1 &&
         !memcmp(Got, Master, 64);
    Check(Ok, "volume: key file opens its slot");
    Check(CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &Other, Got, NULL, NULL) == CRVOL_NO_MATCHING_SLOT,
          "volume: another key file matches no slot");
    Ok = CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &Both, Got, NULL, &Slot) == CRVOL_OK && Slot == 2;
    Check(Ok, "volume: passphrase + key file opens the two-factor slot");
    Check(CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &BothNoFile, Got, NULL, NULL) == CRVOL_WRONG_CREDENTIALS,
          "volume: two-factor passphrase without the key file refused");

    // Recovery: the code, retyped in lower case with O for 0 and spaces.
    char Typed[sizeof(Code)];
    for (size_t i = 0; i < sizeof(Code); i++) {
        char C = Code[i];
        Typed[i] = C == '0' ? 'o' : C == '-' ? ' ' : (C >= 'A' && C <= 'Z') ? (char)(C - 'A' + 'a') : C;
    }
    uint8_t Seed2[32];
    static uint8_t Pk2[CRVOL_RECOVERY_PUBLIC_KEY_SIZE], Sk2[CRVOL_RECOVERY_SECRET_KEY_SIZE];
    CRVOL_CREDENTIALS Rec = { .RecoverySecretKey = Sk2, .RecoverySecretKeySize = sizeof(Sk2) };
    Ok = CrVolRecoveryDecode(Typed, strlen(Typed), Seed2) && !memcmp(Seed, Seed2, 32) &&
         CrVolRecoveryKeyPair(Seed2, Pk2, Sk2) == CR_OK &&
         CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &Rec, Got, NULL, &Slot) == CRVOL_OK && Slot == 3 &&
         !memcmp(Got, Master, 64);
    Check(Ok, "volume: recovery code (X25519MLKEM1024) opens the recovery slot");
    Typed[3] = Typed[3] == 'a' ? 'b' : 'a';
    Check(!CrVolRecoveryDecode(Typed, strlen(Typed), Seed2), "volume: recovery code with a typo refused (check)");
    uint8_t OtherSeed[32];
    CrRandomBytes(OtherSeed, 32);
    CrVolRecoveryKeyPair(OtherSeed, Pk2, Sk2);
    Check(CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &Rec, Got, NULL, NULL) == CRVOL_NO_MATCHING_SLOT,
          "volume: another recovery key matches no slot");

    // Tampered primary (label changed): the backup copy opens; both: refused.
    Area[200] ^= 1;
    Ok = CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &File, Got, &Copy, NULL) == CRVOL_OK && Copy == 1;
    Check(Ok, "volume: tampered primary header detected, backup copy used");
    Area[ONOVOL_HEADER_SIZE + 200] ^= 1;
    Check(CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &File, Got, NULL, NULL) == CRVOL_HEADER_TAMPERED,
          "volume: both header copies tampered: refused");
    Area[200] ^= 1;
    Area[ONOVOL_HEADER_SIZE + 200] ^= 1;

    // Hostile Argon2id cost: refused before any allocation.
    uint8_t *Bad = malloc(ONOVOL_HEADER_SIZE);
    memcpy(Bad, Area, ONOVOL_HEADER_SIZE);
    uint32_t Huge = 0x7fffffff;
    memcpy(Bad + ONOVOL_SLOT_AREA_OFFSET + 8, &Huge, 4);   // slot 0 MemoryKiB
    Check(CrVolCheckHeader(Bad, ONOVOL_HEADER_SIZE) == CRVOL_BAD_HEADER &&
              CrVolUnlock(Bad, ONOVOL_HEADER_SIZE, &Pass, Got, NULL, NULL) == CRVOL_BAD_HEADER,
          "volume: header asking for 2 TiB of Argon2id memory refused");
    free(Bad);

    // Removing the passphrase slot: the passphrase no longer opens it.
    Ok = CrVolRemoveSlot(Area, 0) == CRVOL_OK && CrVolSeal(Area, Master) == CRVOL_OK &&
         CrVolUnlock(Area, ONOVOL_HEADER_SIZE, &Pass, Got, NULL, NULL) == CRVOL_NO_MATCHING_SLOT &&
         CrVolUnlock(Area, ONOVOL_HEADER_SIZE, &File, Got, NULL, NULL) == CRVOL_OK;
    Check(Ok, "volume: removed slot no longer opens, others still do");

    // Sectors: round trip; equal plaintext sectors encrypt differently.
    {
        CR_XTS_KEY K;
        uint8_t Data[4 * 512], Plain[4 * 512];
        memset(Data, 0x5A, sizeof(Data));
        memcpy(Plain, Data, sizeof(Data));
        Ok = CrVolSetKey(&K, Master) == CR_OK && CrVolEncryptSectors(&K, 100, Data, 4, 512) == CR_OK &&
             memcmp(Data, Data + 512, 512) != 0 && memcmp(Data, Plain, 512) != 0 &&
             CrVolDecryptSectors(&K, 100, Data, 4, 512) == CR_OK && !memcmp(Data, Plain, sizeof(Data));
        CrXtsWipeKey(&K);
        Check(Ok, "volume: XTS-AES-256 sectors round trip, per-sector tweak");
    }
    free(Area);
}

// The two AES implementations must agree on random keys, blocks and XTS data
// units of every length; then a rough throughput comparison.
static double Seconds(void)
{
    struct timespec T;
    clock_gettime(CLOCK_MONOTONIC, &T);
    return T.tv_sec + T.tv_nsec / 1e9;
}

static void AesCrossCheck(void)
{
    if (!CrAesHardwareAvailable()) {
        Check(true, "aes: no AES-NI on the host, cross-check skipped");
        return;
    }
    CR_XTS_KEY *H = aligned_alloc(16, sizeof(CR_XTS_KEY)), *S = aligned_alloc(16, sizeof(CR_XTS_KEY));
    uint8_t Raw[64], A[4096], B[4096], In[4096];
    bool Ok = true;
    for (int Round = 0; Round < 200 && Ok; Round++) {
        CrRandomBytes(Raw, sizeof(Raw));
        CrRandomBytes(In, sizeof(In));
        size_t Len = 16 * (1 + (size_t)(Raw[0] | Raw[1] << 8) % 256);
        Ok = CrXtsSetKeyEx(H, Raw, CR_AES_HARDWARE) == CR_OK && CrXtsSetKeyEx(S, Raw, CR_AES_SOFTWARE) == CR_OK &&
             !memcmp(H->Data.Enc, S->Data.Enc, sizeof(H->Data.Enc)) &&
             CrAes256EncryptBlocks(&H->Data, In, A, Len / 16) == CR_OK &&
             CrAes256EncryptBlocks(&S->Data, In, B, Len / 16) == CR_OK && !memcmp(A, B, Len) &&
             CrXtsEncrypt(H, Round, In, A, Len) == CR_OK && CrXtsEncrypt(S, Round, In, B, Len) == CR_OK &&
             !memcmp(A, B, Len) && CrXtsDecrypt(S, Round, B, B, Len) == CR_OK && !memcmp(B, In, Len) &&
             CrAes256DecryptBlock(&S->Data, A, B) == CR_OK && CrAes256DecryptBlock(&H->Data, A, A + 16) == CR_OK &&
             !memcmp(B, A + 16, 16);
    }
    Check(Ok, "aes: software and AES-NI agree (200 random keys, blocks, XTS lengths, decryption)");

    static uint8_t Buf[1 << 20];
    for (int Impl = 1; Impl <= 2; Impl++) {
        CR_XTS_KEY *K = Impl == 1 ? H : S;
        CrXtsSetKeyEx(K, Raw, (CR_AES_IMPL)Impl);
        double T0 = Seconds();
        int Mib = Impl == 1 ? 64 : 4;
        for (int i = 0; i < Mib; i++)
            for (size_t Off = 0; Off < sizeof(Buf); Off += 4096)
                CrXtsEncrypt(K, Off, Buf + Off, Buf + Off, 4096);
        double T = Seconds() - T0;
        printf("  [info] XTS-AES-256 %s: %.1f MiB/s\n", Impl == 1 ? "AES-NI  " : "software", Mib / T);
    }
    free(H);
    free(S);
}

int main(void)
{
    printf("crypto provider self-tests:\n");
    const char *Failed = CrRunSelfTests(Report);
    RoundTrips();
    VolumeTests();
    AesCrossCheck();
    if (Failed || Failures) {
        printf("crypto-test: %d failure(s)\n", Failures);
        return 1;
    }
    printf("crypto-test: all tests passed\n");
    return 0;
}
