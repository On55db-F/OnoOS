// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The LSA's credential store: what proves an account's password, and the
// account's master key, which only that password unlocks.
//
//   K      = Argon2id(password, salt, AD = context || RID || lower-case name)
//            (RFC 9106; 19 MiB, 2 passes, 1 lane by default; the parameters
//            are stored in the record)
//   Sealed = AES-256-GCM(K, nonce, AD = record header || RID || name,
//                        master key)   (SP 800-38D, 96-bit random nonce)
//
// A password is right exactly when the GCM tag verifies; the master key
// (32 random bytes) is then available for the account's own secrets.
// Changing the password re-seals the same master key; a reset makes a new
// one. Every algorithm is named by its ONO_ALG_* id (crypto agility).
// Records are kept in the LSA's memory for now (no writable system volume
// yet); the layout is fixed so that they can be stored as they are.

#ifndef ONOLSA_CREDSTORE_H
#define ONOLSA_CREDSTORE_H

#include <onoos/ntapi.h>

#define LSA_CREDENTIAL_MAGIC 0x3152434Fu   // "OCR1"
#define LSA_MASTER_KEY_SIZE 32

typedef struct {
    uint32_t Magic;
    uint16_t KdfAlg;              // ONO_ALG_ARGON2ID
    uint16_t AeadAlg;             // ONO_ALG_AES_256_GCM
    uint32_t MemoryKiB, Iterations, Lanes, Reserved;
    uint8_t Salt[16];
    uint8_t Nonce[12];
    uint8_t Sealed[LSA_MASTER_KEY_SIZE + 16];
} LSA_CREDENTIAL;

// A new record for the password. MasterKey: the key to seal (password
// change), or NULL for a new random one.
NTSTATUS LsaCredentialCreate(const char *Name, uint32_t Rid, const void *Secret, size_t SecretLength,
                             const uint8_t *MasterKey, LSA_CREDENTIAL *Credential);
// STATUS_SUCCESS if the password opens the record; MasterKey (optional)
// receives the account's master key. STATUS_LOGON_FAILURE otherwise.
NTSTATUS LsaCredentialVerify(const LSA_CREDENTIAL *Credential, const char *Name, uint32_t Rid, const void *Secret,
                             size_t SecretLength, uint8_t *MasterKey);
// Runs the store's own known-answer and round-trip tests at start-up.
bool LsaCredentialSelfTest(void);

#endif
