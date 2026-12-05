// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoOS encrypted volume format ("ONOVOL", docs/DISK-ENCRYPTION.md).
//
// An encrypted volume (a partition, or a whole disk) starts with a 64 KiB
// header area holding two copies of a 32 KiB header (primary at 0, backup at
// 32 KiB); the encrypted data follows at DataOffset (1 MiB by default).
//
// The data is encrypted with XTS-AES-256 under a random 512-bit master key,
// one data unit per sector (tweak = sector index from the start of the data
// area). The master key is never stored as is: each key slot wraps it
// (AES-256 key wrap, RFC 3394) under a key-encryption key derived from one
// credential:
//   - a passphrase                       Argon2id (RFC 9106)
//   - a key file (USB stick)             HKDF-SHA-512 of the file's SHA-512
//   - a passphrase AND a key file        Argon2id with the key file as the
//                                        RFC 9106 secret K (two factors)
//   - a recovery key                     X25519MLKEM1024 encapsulation to a
//                                        recovery public key; the secret key
//                                        comes from a 256-bit recovery code
//                                        written down by the user, or stays
//                                        with an administrator (escrow)
// Every field that names an algorithm is an ONO_ALG_* id (cryptalg.h), so a
// later version can change any algorithm without changing the layout.
//
// The whole header (slots included) is authenticated with HMAC-SHA-512
// under a key derived from the master key: a slot or a parameter changed by
// someone who does not know the master key is detected at unlock.
//
// All integers are little-endian. Structures have no implicit padding.

#ifndef ONOOS_VOLCRYPT_H
#define ONOOS_VOLCRYPT_H

#include <stdint.h>
#include <onoos/cryptalg.h>

#define ONOVOL_MAGIC              "ONOVOLv1"   // 8 bytes, no terminator
#define ONOVOL_VERSION            1
#define ONOVOL_HEADER_SIZE        32768u       // one copy
#define ONOVOL_HEADER_AREA_SIZE   65536u       // primary + backup
#define ONOVOL_DEFAULT_DATA_OFFSET 1048576u
#define ONOVOL_MAX_SLOTS          6
#define ONOVOL_SLOT_SIZE          4096u
#define ONOVOL_SLOT_AREA_OFFSET   4096u
#define ONOVOL_MASTER_KEY_SIZE    64           // XTS-AES-256: K1 || K2
#define ONOVOL_WRAPPED_KEY_SIZE   (ONOVOL_MASTER_KEY_SIZE + 8)
#define ONOVOL_MAC_OFFSET         (ONOVOL_HEADER_SIZE - 64)

// Volume header flags.
#define ONOVOL_FLAG_BOOT_VOLUME   0x00000001u   // unlocked by the loader at boot

// Key slot types.
#define ONOVOL_SLOT_EMPTY               0
#define ONOVOL_SLOT_PASSPHRASE          1
#define ONOVOL_SLOT_KEYFILE             2
#define ONOVOL_SLOT_PASSPHRASE_KEYFILE  3
#define ONOVOL_SLOT_RECOVERY_KEM        4

// Bounds on the Argon2id parameters accepted at unlock (a header cannot make
// the loader allocate more than this, nor ask for trivially weak settings).
#define ONOVOL_ARGON2_MIN_KIB        (64u * 1024u)
#define ONOVOL_ARGON2_MAX_KIB        (2u * 1024u * 1024u)
#define ONOVOL_ARGON2_MAX_ITERATIONS 64u
#define ONOVOL_ARGON2_MAX_LANES      8u
// Defaults for new slots: 256 MiB, 4 passes, 1 lane (about 1 s on a 2020s
// PC; the loader runs on one processor).
#define ONOVOL_ARGON2_DEFAULT_KIB        (256u * 1024u)
#define ONOVOL_ARGON2_DEFAULT_ITERATIONS 4u
#define ONOVOL_ARGON2_DEFAULT_LANES      1u

#define ONOVOL_KEM_CIPHERTEXT_MAX 1600   // X25519MLKEM1024 ciphertext

typedef struct {
    uint16_t Type;                  // ONOVOL_SLOT_*
    uint16_t KdfAlg;                // ONO_ALG_ARGON2ID, ONO_ALG_HKDF_SHA2_512 or a KEM id
    uint16_t WrapAlg;               // ONO_ALG_AES_256_KW
    uint16_t WrappedSize;           // ONOVOL_WRAPPED_KEY_SIZE
    uint32_t MemoryKiB;             // Argon2id m
    uint32_t Iterations;            // Argon2id t
    uint32_t Lanes;                 // Argon2id p
    uint32_t KemCiphertextSize;     // recovery slots
    uint8_t  Salt[32];              // fresh per slot
    uint8_t  KeyId[16];             // which key: key file slots, HMAC-SHA-512(SHA-512(file),
                                    // "OnoOS key file id")[0..16); recovery slots,
                                    // SHA-512(recovery public key)[0..16)
    uint8_t  Wrapped[ONOVOL_WRAPPED_KEY_SIZE];
    uint8_t  KemCiphertext[ONOVOL_KEM_CIPHERTEXT_MAX];
    uint8_t  Reserved[ONOVOL_SLOT_SIZE - 24 - 32 - 16 - ONOVOL_WRAPPED_KEY_SIZE - ONOVOL_KEM_CIPHERTEXT_MAX];
} ONOVOL_SLOT;

typedef struct {
    char     Magic[8];              // ONOVOL_MAGIC
    uint16_t Version;               // ONOVOL_VERSION
    uint16_t HeaderSize;            // sizeof(ONOVOL_HEADER) (the fixed part)
    uint32_t Flags;                 // ONOVOL_FLAG_*
    uint8_t  VolumeId[16];          // random
    uint16_t CipherAlg;             // ONO_ALG_AES_256_XTS
    uint16_t MacAlg;                // ONO_ALG_HMAC_SHA2_512
    uint16_t KdfHashAlg;            // ONO_ALG_HKDF_SHA2_512
    uint16_t SlotCount;             // ONOVOL_MAX_SLOTS
    uint32_t SectorSize;            // data unit: 512 or 4096
    uint32_t SlotAreaOffset;        // ONOVOL_SLOT_AREA_OFFSET
    uint32_t SlotSize;              // ONOVOL_SLOT_SIZE
    uint32_t Reserved0;
    uint64_t DataOffset;            // bytes from the start of the volume
    uint64_t DataSize;              // bytes of encrypted data
    uint64_t CreationTime;          // seconds since 1970 (informational)
    uint64_t Generation;            // bumped at every header change
    char     Label[32];             // UTF-8, informational
    // Anti-rollback minimums (docs/MEASURED-BOOT.md), authenticated by the
    // header MAC: only someone holding the master key can change them. The
    // loader refuses to boot images older than these from this volume and
    // raises them after booting newer ones. Zero: no minimum.
    uint32_t MinLoaderSvn;
    uint32_t MinKernelSvn;
    uint32_t MinDriverSvn;
    uint8_t  Reserved[124];
} ONOVOL_HEADER;                    // 256 bytes; slots follow at SlotAreaOffset,
                                    // the MAC is the last 64 bytes of the copy

_Static_assert(sizeof(ONOVOL_SLOT) == ONOVOL_SLOT_SIZE, "ONOVOL slot size");
_Static_assert(sizeof(ONOVOL_HEADER) == 256, "ONOVOL header size");
_Static_assert(ONOVOL_SLOT_AREA_OFFSET + ONOVOL_MAX_SLOTS * ONOVOL_SLOT_SIZE <= ONOVOL_MAC_OFFSET,
               "ONOVOL slots overlap the MAC");

// Recovery codes: 256 random bits written as 54 Crockford base-32 symbols
// (52 for the data, 2 for a 10-bit SHA-256 check), in 9 groups of 6
// separated by dashes: "XXXXXX-XXXXXX-...". Case and the letters I/L/O
// (read as 1/1/0) are forgiven on input.
#define ONOVOL_RECOVERY_SEED_SIZE  32
#define ONOVOL_RECOVERY_CODE_CHARS (9 * 6 + 8)    // with the dashes, without the terminator

#endif
