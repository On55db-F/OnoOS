// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Encrypted volumes (ONOVOL, include/onoos/volcrypt.h): header creation, key
// slots, unlock, recovery codes and sector encryption. The same code runs in
// the host tool (tools/onovol), the UEFI loader (unlock at boot) and the
// kernel (sector encryption). See docs/DISK-ENCRYPTION.md.

#ifndef ONOOS_CRVOL_H
#define ONOOS_CRVOL_H

#include <onoos/cr.h>
#include <onoos/volcrypt.h>

// What the user offers to unlock a volume. Any subset may be set: every
// slot that the given credentials can open is tried, in slot order.
typedef struct {
    const void    *Passphrase;          // UTF-8 bytes, no terminator needed
    size_t         PassphraseLength;
    const uint8_t *KeyFileDigest;       // 64 bytes, CrVolKeyFileDigest, or NULL
    const uint8_t *RecoverySecretKey;   // X25519MLKEM1024 secret key, or NULL
    size_t         RecoverySecretKeySize;
} CRVOL_CREDENTIALS;

typedef struct {
    uint32_t MemoryKiB, Iterations, Lanes;   // Argon2id; 0 = defaults
} CRVOL_KDF_PARAMS;

typedef enum {
    CRVOL_OK = 0,
    CRVOL_BAD_HEADER,        // not an ONOVOL header, or malformed
    CRVOL_NO_MATCHING_SLOT,  // no slot of a kind the credentials can open
    CRVOL_WRONG_CREDENTIALS, // slots tried, none opened
    CRVOL_HEADER_TAMPERED,   // a slot opened but the header MAC is wrong
    CRVOL_NO_FREE_SLOT,
    CRVOL_CRYPTO_ERROR,      // see the CR_STATUS of the call
} CRVOL_STATUS;

const char *CrVolStatusText(CRVOL_STATUS Status);

// Structural check of one 32 KiB header copy (no key needed).
CRVOL_STATUS CrVolCheckHeader(const uint8_t *Copy, size_t Size);

// Unlocks a volume from its 64 KiB header area (both copies; the primary is
// tried first). On success, Master holds the 512-bit master key, *Copy which
// header copy was used and *Slot which slot opened.
CRVOL_STATUS CrVolUnlock(const uint8_t *Area, size_t AreaSize, const CRVOL_CREDENTIALS *Credentials,
                         uint8_t Master[ONOVOL_MASTER_KEY_SIZE], int *Copy, int *Slot);

// Checks a master key handed over by the loader: one of the two header
// copies must be well-formed and authenticate under it. *Copy = which one.
CRVOL_STATUS CrVolVerifyKey(const uint8_t *Area, size_t AreaSize, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE],
                            int *Copy);

// New header (one 32 KiB copy, to be written twice) with a random volume id
// and master key; no slot yet. Seal it after adding slots.
CRVOL_STATUS CrVolCreateHeader(uint8_t *Copy, uint32_t SectorSize, uint64_t DataOffset, uint64_t DataSize,
                               const char *Label, uint64_t CreationTime, uint32_t Flags,
                               uint8_t Master[ONOVOL_MASTER_KEY_SIZE]);

// Adds a slot of the given type. Passphrase slots use Credentials->Passphrase
// (and KeyFileDigest for two factors), key file slots KeyFileDigest, and
// recovery slots RecoveryPublicKey. Then call CrVolSeal.
CRVOL_STATUS CrVolAddSlot(uint8_t *Copy, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE], int Type,
                          const CRVOL_CREDENTIALS *Credentials, const CRVOL_KDF_PARAMS *Params,
                          const uint8_t *RecoveryPublicKey, size_t RecoveryPublicKeySize, int *SlotOut);
CRVOL_STATUS CrVolRemoveSlot(uint8_t *Copy, int Slot);
// Bumps the generation and recomputes the header MAC.
CRVOL_STATUS CrVolSeal(uint8_t *Copy, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE]);

// SHA-512 of a key file's content.
void CrVolKeyFileDigest(const void *Data, size_t Length, uint8_t Digest[64]);
void CrVolKeyFileId(const uint8_t Digest[64], uint8_t Id[16]);

// Recovery codes (volcrypt.h). Encode writes ONOVOL_RECOVERY_CODE_CHARS + 1
// bytes (terminated). Decode ignores spaces and dashes and forgives case and
// I/L/O; it fails on a wrong length or check.
void CrVolRecoveryEncode(const uint8_t Seed[ONOVOL_RECOVERY_SEED_SIZE], char *Text);
bool CrVolRecoveryDecode(const char *Text, size_t Length, uint8_t Seed[ONOVOL_RECOVERY_SEED_SIZE]);
// The recovery key pair of a code (X25519MLKEM1024).
CR_STATUS CrVolRecoveryKeyPair(const uint8_t Seed[ONOVOL_RECOVERY_SEED_SIZE], uint8_t *PublicKey,
                               uint8_t *SecretKey);
#define CRVOL_RECOVERY_PUBLIC_KEY_SIZE ONO_X25519_ML_KEM_1024_PUBLIC_KEY_SIZE
#define CRVOL_RECOVERY_SECRET_KEY_SIZE ONO_X25519_ML_KEM_1024_SECRET_KEY_SIZE

// Sector encryption. Sector is the index of the data unit from the start of
// the data area; Count sectors of SectorSize bytes, in place.
CR_STATUS CrVolSetKey(CR_XTS_KEY *Key, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE]);
CR_STATUS CrVolEncryptSectors(const CR_XTS_KEY *Key, uint64_t Sector, void *Buffer, uint32_t Count,
                              uint32_t SectorSize);
CR_STATUS CrVolDecryptSectors(const CR_XTS_KEY *Key, uint64_t Sector, void *Buffer, uint32_t Count,
                              uint32_t SectorSize);

#endif
