// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Credential store (credstore.h). Every secret is wiped (CrZeroize) before
// its buffer is left.

#include <onoos/cr.h>

#include "credstore.h"

#define LSA_ARGON2_MEMORY_KIB 19456u     // RFC 9106 / OWASP minimum for Argon2id
#define LSA_ARGON2_ITERATIONS 2u
#define LSA_ARGON2_LANES      1u
#define LSA_MAX_AD            128u

static const char Context[] = "OnoOS LSA credential v1";

static char Lower(char C)
{
    return C >= 'A' && C <= 'Z' ? (char)(C - 'A' + 'a') : C;
}

// Associated data: Prefix || RID (little endian) || lower-case name.
static size_t BuildAd(uint8_t *Ad, const void *Prefix, size_t PrefixLength, const char *Name, uint32_t Rid)
{
    size_t N = 0;
    memcpy(Ad, Prefix, PrefixLength);
    N += PrefixLength;
    for (int i = 0; i < 4; i++)
        Ad[N++] = (uint8_t)(Rid >> (8 * i));
    for (size_t i = 0; Name[i] && N < LSA_MAX_AD; i++)
        Ad[N++] = (uint8_t)Lower(Name[i]);
    return N;
}

static NTSTATUS DeriveKey(const LSA_CREDENTIAL *C, const char *Name, uint32_t Rid, const void *Secret,
                          size_t SecretLength, uint8_t Key[32])
{
    if (C->KdfAlg != ONO_ALG_ARGON2ID)
        return STATUS_NOT_SUPPORTED;
    uint8_t Ad[LSA_MAX_AD];
    size_t AdLength = BuildAd(Ad, Context, sizeof(Context) - 1, Name, Rid);
    CR_STATUS S = CrArgon2idEx(Secret, SecretLength, C->Salt, sizeof(C->Salt), NULL, 0, Ad, AdLength, C->MemoryKiB,
                               C->Iterations, C->Lanes, Key, 32);
    return S == CR_OK ? STATUS_SUCCESS : S == CR_NO_MEMORY ? STATUS_NO_MEMORY : STATUS_UNSUCCESSFUL;
}

// The header part of the record that the AEAD authenticates.
#define HEADER_LENGTH (offsetof(LSA_CREDENTIAL, Sealed))

static NTSTATUS Create(const char *Name, uint32_t Rid, const void *Secret, size_t SecretLength,
                       const uint8_t *MasterKey, uint32_t MemoryKiB, uint32_t Iterations, LSA_CREDENTIAL *C)
{
    memset(C, 0, sizeof(*C));
    C->Magic = LSA_CREDENTIAL_MAGIC;
    C->KdfAlg = ONO_ALG_ARGON2ID;
    C->AeadAlg = ONO_ALG_AES_256_GCM;
    C->MemoryKiB = MemoryKiB;
    C->Iterations = Iterations;
    C->Lanes = LSA_ARGON2_LANES;
    uint8_t Master[LSA_MASTER_KEY_SIZE], Key[32];
    if (CrRandomBytes(C->Salt, sizeof(C->Salt)) != CR_OK || CrRandomBytes(C->Nonce, sizeof(C->Nonce)) != CR_OK ||
        (!MasterKey && CrRandomBytes(Master, sizeof(Master)) != CR_OK))
        return STATUS_UNSUCCESSFUL;
    if (MasterKey)
        memcpy(Master, MasterKey, sizeof(Master));
    NTSTATUS Status = DeriveKey(C, Name, Rid, Secret, SecretLength, Key);
    if (NT_SUCCESS(Status)) {
        uint8_t Ad[LSA_MAX_AD];
        size_t AdLength = BuildAd(Ad, C, HEADER_LENGTH, Name, Rid);
        if (CrAeadSeal(C->AeadAlg, Key, sizeof(Key), C->Nonce, sizeof(C->Nonce), Ad, AdLength, Master, sizeof(Master),
                       C->Sealed) != CR_OK)
            Status = STATUS_UNSUCCESSFUL;
    }
    CrZeroize(Master, sizeof(Master));
    CrZeroize(Key, sizeof(Key));
    if (!NT_SUCCESS(Status))
        CrZeroize(C, sizeof(*C));
    return Status;
}

NTSTATUS LsaCredentialCreate(const char *Name, uint32_t Rid, const void *Secret, size_t SecretLength,
                             const uint8_t *MasterKey, LSA_CREDENTIAL *Credential)
{
    return Create(Name, Rid, Secret, SecretLength, MasterKey, LSA_ARGON2_MEMORY_KIB, LSA_ARGON2_ITERATIONS,
                  Credential);
}

NTSTATUS LsaCredentialVerify(const LSA_CREDENTIAL *C, const char *Name, uint32_t Rid, const void *Secret,
                             size_t SecretLength, uint8_t *MasterKey)
{
    if (C->Magic != LSA_CREDENTIAL_MAGIC || C->AeadAlg != ONO_ALG_AES_256_GCM || C->Lanes != LSA_ARGON2_LANES ||
        C->MemoryKiB < 8 * C->Lanes || C->MemoryKiB > 1024u * 1024u || !C->Iterations || C->Iterations > 64)
        return STATUS_LOGON_FAILURE;
    uint8_t Key[32], Master[LSA_MASTER_KEY_SIZE];
    NTSTATUS Status = DeriveKey(C, Name, Rid, Secret, SecretLength, Key);
    if (NT_SUCCESS(Status)) {
        uint8_t Ad[LSA_MAX_AD];
        size_t AdLength = BuildAd(Ad, C, HEADER_LENGTH, Name, Rid);
        if (CrAeadOpen(C->AeadAlg, Key, sizeof(Key), C->Nonce, sizeof(C->Nonce), Ad, AdLength, C->Sealed,
                       sizeof(C->Sealed), Master) != CR_OK)
            Status = STATUS_LOGON_FAILURE;
        else if (MasterKey)
            memcpy(MasterKey, Master, sizeof(Master));
    } else if (Status != STATUS_NO_MEMORY) {
        Status = STATUS_LOGON_FAILURE;
    }
    CrZeroize(Key, sizeof(Key));
    CrZeroize(Master, sizeof(Master));
    return Status;
}

bool LsaCredentialSelfTest(void)
{
    // Small parameters: this checks the construction, not the cost.
    static const char Pass[] = "correct horse", Other[] = "correct horsf";
    LSA_CREDENTIAL C, D;
    uint8_t K1[LSA_MASTER_KEY_SIZE], K2[LSA_MASTER_KEY_SIZE];
    bool Ok = NT_SUCCESS(Create("Test", 1000, Pass, sizeof(Pass) - 1, NULL, 64, 1, &C)) &&
              NT_SUCCESS(LsaCredentialVerify(&C, "TEST", 1000, Pass, sizeof(Pass) - 1, K1)) &&
              LsaCredentialVerify(&C, "Test", 1000, Other, sizeof(Other) - 1, NULL) == STATUS_LOGON_FAILURE &&
              LsaCredentialVerify(&C, "Test", 1001, Pass, sizeof(Pass) - 1, NULL) == STATUS_LOGON_FAILURE &&
              LsaCredentialVerify(&C, "Tester", 1000, Pass, sizeof(Pass) - 1, NULL) == STATUS_LOGON_FAILURE;
    // A changed header (weaker parameters) is caught by the tag.
    D = C;
    D.Iterations = 2;
    Ok = Ok && LsaCredentialVerify(&D, "Test", 1000, Pass, sizeof(Pass) - 1, NULL) == STATUS_LOGON_FAILURE;
    // Re-sealing keeps the master key under a new password.
    Ok = Ok && NT_SUCCESS(Create("Test", 1000, Other, sizeof(Other) - 1, K1, 64, 1, &D)) &&
         NT_SUCCESS(LsaCredentialVerify(&D, "Test", 1000, Other, sizeof(Other) - 1, K2)) &&
         memcmp(K1, K2, sizeof(K1)) == 0 &&
         LsaCredentialVerify(&D, "Test", 1000, Pass, sizeof(Pass) - 1, NULL) == STATUS_LOGON_FAILURE;
    CrZeroize(K1, sizeof(K1));
    CrZeroize(K2, sizeof(K2));
    return Ok;
}
