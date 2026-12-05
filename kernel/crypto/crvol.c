// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Encrypted volumes (ONOVOL): see include/onoos/volcrypt.h for the format
// and docs/DISK-ENCRYPTION.md for the design.
//
// Rules followed here:
//  - every field of a header copy is checked before it is used, and the
//    Argon2id cost is bounded (a hostile header cannot exhaust memory);
//  - secrets (KEKs, shared secrets, candidate master keys) live in local
//    buffers that are wiped on every path;
//  - the header MAC is compared in constant time, and only after a slot has
//    opened (it needs the master key).

#include <onoos/crvol.h>

#include "monocypher.h"

static const char MacLabel[] = "OnoOS volume header MAC v1";
static const char KeyFileSlotLabel[] = "OnoOS volume key file slot v1";
static const char RecoverySlotLabel[] = "OnoOS volume recovery slot v1";
static const char ArgonAdLabel[] = "OnoOS volume passphrase slot v1";
static const char KeyFileIdLabel[] = "OnoOS key file id";

static void Copy(void *Dst, const void *Src, size_t Length)
{
    uint8_t *D = Dst;
    const uint8_t *S = Src;
    while (Length--)
        *D++ = *S++;
}

static bool SameCt(const void *A, const void *B, size_t Length)
{
    const volatile uint8_t *X = A, *Y = B;
    uint8_t Acc = 0;
    for (size_t i = 0; i < Length; i++)
        Acc |= X[i] ^ Y[i];
    return Acc == 0;
}

static size_t Concat(uint8_t *Out, size_t Max, const char *Label, const void *A, size_t ALength,
                     const void *B, size_t BLength)
{
    size_t L = 0;
    while (Label[L])
        L++;
    if (L + ALength + BLength > Max)
        return 0;
    Copy(Out, Label, L);
    Copy(Out + L, A, ALength);
    Copy(Out + L + ALength, B, BLength);
    return L + ALength + BLength;
}

const char *CrVolStatusText(CRVOL_STATUS Status)
{
    switch (Status) {
    case CRVOL_OK: return "ok";
    case CRVOL_BAD_HEADER: return "not an OnoOS encrypted volume, or its header is damaged";
    case CRVOL_NO_MATCHING_SLOT: return "no key slot can be opened with this kind of credential";
    case CRVOL_WRONG_CREDENTIALS: return "wrong passphrase, key file or recovery key";
    case CRVOL_HEADER_TAMPERED: return "the volume header was modified (authentication failed)";
    case CRVOL_NO_FREE_SLOT: return "no free key slot";
    case CRVOL_CRYPTO_ERROR: return "cryptographic operation failed";
    }
    return "unknown error";
}

// ---------------------------------------------------------------------------
// Header checks
// ---------------------------------------------------------------------------

static bool CheckSlot(const ONOVOL_SLOT *S)
{
    if (S->Type == ONOVOL_SLOT_EMPTY)
        return true;
    if (S->WrapAlg != ONO_ALG_AES_256_KW || S->WrappedSize != ONOVOL_WRAPPED_KEY_SIZE)
        return false;
    switch (S->Type) {
    case ONOVOL_SLOT_PASSPHRASE:
    case ONOVOL_SLOT_PASSPHRASE_KEYFILE:
        return S->KdfAlg == ONO_ALG_ARGON2ID && S->MemoryKiB >= ONOVOL_ARGON2_MIN_KIB &&
               S->MemoryKiB <= ONOVOL_ARGON2_MAX_KIB && S->Iterations >= 1 &&
               S->Iterations <= ONOVOL_ARGON2_MAX_ITERATIONS && S->Lanes >= 1 &&
               S->Lanes <= ONOVOL_ARGON2_MAX_LANES && S->KemCiphertextSize == 0;
    case ONOVOL_SLOT_KEYFILE:
        return S->KdfAlg == ONO_ALG_HKDF_SHA2_512 && S->KemCiphertextSize == 0;
    case ONOVOL_SLOT_RECOVERY_KEM:
        return S->KdfAlg == ONO_ALG_X25519_ML_KEM_1024 &&
               S->KemCiphertextSize == ONO_X25519_ML_KEM_1024_CIPHERTEXT_SIZE;
    default:
        return false;
    }
}

static void ReadSlot(const uint8_t *CopyBase, int Index, ONOVOL_SLOT *S)
{
    Copy(S, CopyBase + ONOVOL_SLOT_AREA_OFFSET + (size_t)Index * ONOVOL_SLOT_SIZE, sizeof(*S));
}

static void WriteSlot(uint8_t *CopyBase, int Index, const ONOVOL_SLOT *S)
{
    Copy(CopyBase + ONOVOL_SLOT_AREA_OFFSET + (size_t)Index * ONOVOL_SLOT_SIZE, S, sizeof(*S));
}

CRVOL_STATUS CrVolCheckHeader(const uint8_t *Base, size_t Size)
{
    if (!Base || Size < ONOVOL_HEADER_SIZE)
        return CRVOL_BAD_HEADER;
    ONOVOL_HEADER H;
    Copy(&H, Base, sizeof(H));
    if (!SameCt(H.Magic, ONOVOL_MAGIC, 8) || H.Version != ONOVOL_VERSION || H.HeaderSize != sizeof(ONOVOL_HEADER) ||
        H.CipherAlg != ONO_ALG_AES_256_XTS || H.MacAlg != ONO_ALG_HMAC_SHA2_512 ||
        H.KdfHashAlg != ONO_ALG_HKDF_SHA2_512 || H.SlotCount != ONOVOL_MAX_SLOTS ||
        H.SlotAreaOffset != ONOVOL_SLOT_AREA_OFFSET || H.SlotSize != ONOVOL_SLOT_SIZE ||
        (H.SectorSize != 512 && H.SectorSize != 4096) || H.DataOffset < ONOVOL_HEADER_AREA_SIZE ||
        H.DataOffset % H.SectorSize || H.DataSize == 0 || H.DataSize % H.SectorSize ||
        H.DataOffset + H.DataSize < H.DataOffset || (H.Flags & ~ONOVOL_FLAG_BOOT_VOLUME))
        return CRVOL_BAD_HEADER;
    for (int i = 0; i < ONOVOL_MAX_SLOTS; i++) {
        ONOVOL_SLOT S;
        ReadSlot(Base, i, &S);
        bool Ok = CheckSlot(&S);
        CrZeroize(&S, sizeof(S));
        if (!Ok)
            return CRVOL_BAD_HEADER;
    }
    return CRVOL_OK;
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

static void MacKey(const uint8_t Master[ONOVOL_MASTER_KEY_SIZE], const uint8_t VolumeId[16], uint8_t Key[64])
{
    CrHkdfSha512(VolumeId, 16, Master, ONOVOL_MASTER_KEY_SIZE, MacLabel, sizeof(MacLabel) - 1, Key, 64);
}

static void HeaderMac(const uint8_t *Base, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE], uint8_t Mac[64])
{
    uint8_t Key[64];
    MacKey(Master, Base + 16, Key);   // VolumeId at offset 16
    CrHmacSha512(Key, sizeof(Key), Base, ONOVOL_MAC_OFFSET, Mac);
    CrZeroize(Key, sizeof(Key));
}

// Key-encryption key of a slot. For recovery slots, Kem holds the shared
// secret (64 bytes).
static CR_STATUS SlotKek(const ONOVOL_SLOT *S, const uint8_t VolumeId[16], const CRVOL_CREDENTIALS *C,
                         const uint8_t *SharedSecret, uint8_t Kek[32])
{
    uint8_t Info[96];
    size_t InfoLength;
    switch (S->Type) {
    case ONOVOL_SLOT_PASSPHRASE:
    case ONOVOL_SLOT_PASSPHRASE_KEYFILE: {
        InfoLength = Concat(Info, sizeof(Info), ArgonAdLabel, VolumeId, 16, NULL, 0);
        bool Two = S->Type == ONOVOL_SLOT_PASSPHRASE_KEYFILE;
        return CrArgon2idEx(C->Passphrase, C->PassphraseLength, S->Salt, sizeof(S->Salt),
                            Two ? C->KeyFileDigest : NULL, Two ? 64 : 0, Info, InfoLength, S->MemoryKiB,
                            S->Iterations, S->Lanes, Kek, 32);
    }
    case ONOVOL_SLOT_KEYFILE:
        InfoLength = Concat(Info, sizeof(Info), KeyFileSlotLabel, VolumeId, 16, NULL, 0);
        return CrHkdfSha512(S->Salt, sizeof(S->Salt), C->KeyFileDigest, 64, Info, InfoLength, Kek, 32);
    case ONOVOL_SLOT_RECOVERY_KEM:
        InfoLength = Concat(Info, sizeof(Info), RecoverySlotLabel, VolumeId, 16, S->KeyId, 16);
        return CrHkdfSha512(S->Salt, sizeof(S->Salt), SharedSecret, 64, Info, InfoLength, Kek, 32);
    default:
        return CR_INVALID_PARAMETER;
    }
}

static bool CanTry(const ONOVOL_SLOT *S, const CRVOL_CREDENTIALS *C, const uint8_t *RecoveryKeyId)
{
    switch (S->Type) {
    case ONOVOL_SLOT_PASSPHRASE:
        return C->Passphrase != NULL;
    case ONOVOL_SLOT_PASSPHRASE_KEYFILE:
        return C->Passphrase != NULL && C->KeyFileDigest != NULL;
    case ONOVOL_SLOT_KEYFILE: {
        if (!C->KeyFileDigest)
            return false;
        uint8_t Id[16];
        CrVolKeyFileId(C->KeyFileDigest, Id);
        return SameCt(Id, S->KeyId, 16);
    }
    case ONOVOL_SLOT_RECOVERY_KEM:
        return RecoveryKeyId != NULL && SameCt(RecoveryKeyId, S->KeyId, 16);
    default:
        return false;
    }
}

static void PublicKeyId(const uint8_t *PublicKey, size_t Size, uint8_t Id[16])
{
    uint8_t D[64];
    CrHash(ONO_ALG_SHA2_512, PublicKey, Size, D, sizeof(D));
    Copy(Id, D, 16);
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

static CRVOL_STATUS UnlockCopy(const uint8_t *Base, const CRVOL_CREDENTIALS *C, uint8_t Master[64], int *SlotOut)
{
    CRVOL_STATUS Result = CrVolCheckHeader(Base, ONOVOL_HEADER_SIZE);
    if (Result != CRVOL_OK)
        return Result;
    const uint8_t *VolumeId = Base + 16;

    // The recovery secret key does not carry its public key in a form we can
    // hash cheaply for every slot: X25519MLKEM1024 secret = ML-KEM sk || X25519 sk,
    // and the ML-KEM sk embeds the ML-KEM public key (FIPS 203: dk = dk_pke ||
    // ek || H(ek) || z). Rebuild the public key from those parts.
    uint8_t RecoveryId[16], *RecoveryIdPtr = NULL;
    if (C->RecoverySecretKey) {
        if (C->RecoverySecretKeySize != CRVOL_RECOVERY_SECRET_KEY_SIZE)
            return CRVOL_CRYPTO_ERROR;
        uint8_t *Pk = CrAllocate(CRVOL_RECOVERY_PUBLIC_KEY_SIZE);
        if (!Pk)
            return CRVOL_CRYPTO_ERROR;
        const size_t DkPke = 384 * 4;   // k = 4 for ML-KEM-1024
        Copy(Pk, C->RecoverySecretKey + DkPke, ONO_ML_KEM_1024_PUBLIC_KEY_SIZE);
        crypto_x25519_public_key(Pk + ONO_ML_KEM_1024_PUBLIC_KEY_SIZE,
                                 C->RecoverySecretKey + ONO_ML_KEM_1024_SECRET_KEY_SIZE);
        PublicKeyId(Pk, CRVOL_RECOVERY_PUBLIC_KEY_SIZE, RecoveryId);
        CrFree(Pk, CRVOL_RECOVERY_PUBLIC_KEY_SIZE);
        RecoveryIdPtr = RecoveryId;
    }

    Result = CRVOL_NO_MATCHING_SLOT;
    for (int i = 0; i < ONOVOL_MAX_SLOTS; i++) {
        ONOVOL_SLOT S;
        ReadSlot(Base, i, &S);
        if (!CanTry(&S, C, RecoveryIdPtr))
            continue;
        uint8_t Kek[32], Shared[64], Candidate[ONOVOL_MASTER_KEY_SIZE];
        CR_STATUS St = CR_OK;
        if (S.Type == ONOVOL_SLOT_RECOVERY_KEM)
            St = CrKemDecapsulate(ONO_ALG_X25519_ML_KEM_1024, C->RecoverySecretKey, C->RecoverySecretKeySize,
                                  S.KemCiphertext, S.KemCiphertextSize, Shared, sizeof(Shared));
        if (St == CR_OK)
            St = SlotKek(&S, VolumeId, C, Shared, Kek);
        if (St == CR_OK)
            St = CrAesKeyUnwrap(Kek, S.Wrapped, ONOVOL_WRAPPED_KEY_SIZE, Candidate);
        CrZeroize(Kek, sizeof(Kek));
        CrZeroize(Shared, sizeof(Shared));
        CrZeroize(&S, sizeof(S));
        if (St == CR_NO_MEMORY || St == CR_NOT_SUPPORTED) {
            Result = CRVOL_CRYPTO_ERROR;
            continue;
        }
        if (St != CR_OK) {
            if (Result != CRVOL_CRYPTO_ERROR)
                Result = CRVOL_WRONG_CREDENTIALS;
            continue;
        }
        // The slot opened: the header must authenticate under this key.
        uint8_t Mac[64];
        HeaderMac(Base, Candidate, Mac);
        bool Good = SameCt(Mac, Base + ONOVOL_MAC_OFFSET, 64);
        CrZeroize(Mac, sizeof(Mac));
        if (!Good) {
            CrZeroize(Candidate, sizeof(Candidate));
            return CRVOL_HEADER_TAMPERED;
        }
        Copy(Master, Candidate, ONOVOL_MASTER_KEY_SIZE);
        CrZeroize(Candidate, sizeof(Candidate));
        *SlotOut = i;
        return CRVOL_OK;
    }
    return Result;
}

CRVOL_STATUS CrVolUnlock(const uint8_t *Area, size_t AreaSize, const CRVOL_CREDENTIALS *Credentials,
                         uint8_t Master[ONOVOL_MASTER_KEY_SIZE], int *CopyUsed, int *Slot)
{
    if (!Area || !Credentials || AreaSize < ONOVOL_HEADER_SIZE)
        return CRVOL_BAD_HEADER;
    int Dummy;
    if (!Slot)
        Slot = &Dummy;
    CRVOL_STATUS First = UnlockCopy(Area, Credentials, Master, Slot);
    if (First == CRVOL_OK) {
        if (CopyUsed)
            *CopyUsed = 0;
        return CRVOL_OK;
    }
    // The backup copy, if the primary is damaged or tampered with (an
    // attacker can rewrite both, but then neither authenticates).
    if (AreaSize >= ONOVOL_HEADER_AREA_SIZE && (First == CRVOL_BAD_HEADER || First == CRVOL_HEADER_TAMPERED)) {
        CRVOL_STATUS Second = UnlockCopy(Area + ONOVOL_HEADER_SIZE, Credentials, Master, Slot);
        if (Second == CRVOL_OK) {
            if (CopyUsed)
                *CopyUsed = 1;
            return CRVOL_OK;
        }
        if (First == CRVOL_BAD_HEADER)
            return Second;
    }
    return First;
}

CRVOL_STATUS CrVolVerifyKey(const uint8_t *Area, size_t AreaSize, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE],
                            int *CopyUsed)
{
    CRVOL_STATUS Result = CRVOL_BAD_HEADER;
    for (int c = 0; c < 2 && (size_t)(c + 1) * ONOVOL_HEADER_SIZE <= AreaSize; c++) {
        const uint8_t *Base = Area + (size_t)c * ONOVOL_HEADER_SIZE;
        if (CrVolCheckHeader(Base, ONOVOL_HEADER_SIZE) != CRVOL_OK)
            continue;
        uint8_t Mac[64];
        HeaderMac(Base, Master, Mac);
        bool Good = SameCt(Mac, Base + ONOVOL_MAC_OFFSET, 64);
        CrZeroize(Mac, sizeof(Mac));
        if (Good) {
            if (CopyUsed)
                *CopyUsed = c;
            return CRVOL_OK;
        }
        Result = CRVOL_HEADER_TAMPERED;
    }
    return Result;
}

// ---------------------------------------------------------------------------
// Creation and slots
// ---------------------------------------------------------------------------

CRVOL_STATUS CrVolCreateHeader(uint8_t *Base, uint32_t SectorSize, uint64_t DataOffset, uint64_t DataSize,
                               const char *Label, uint64_t CreationTime, uint32_t Flags,
                               uint8_t Master[ONOVOL_MASTER_KEY_SIZE])
{
    for (size_t i = 0; i < ONOVOL_HEADER_SIZE; i++)
        Base[i] = 0;
    ONOVOL_HEADER H = { 0 };
    Copy(H.Magic, ONOVOL_MAGIC, 8);
    H.Version = ONOVOL_VERSION;
    H.HeaderSize = sizeof(ONOVOL_HEADER);
    H.Flags = Flags;
    H.CipherAlg = ONO_ALG_AES_256_XTS;
    H.MacAlg = ONO_ALG_HMAC_SHA2_512;
    H.KdfHashAlg = ONO_ALG_HKDF_SHA2_512;
    H.SlotCount = ONOVOL_MAX_SLOTS;
    H.SectorSize = SectorSize;
    H.SlotAreaOffset = ONOVOL_SLOT_AREA_OFFSET;
    H.SlotSize = ONOVOL_SLOT_SIZE;
    H.DataOffset = DataOffset;
    H.DataSize = DataSize;
    H.CreationTime = CreationTime;
    for (size_t i = 0; Label && Label[i] && i < sizeof(H.Label); i++)
        H.Label[i] = Label[i];
    if (CrRandomBytes(H.VolumeId, sizeof(H.VolumeId)) != CR_OK)
        return CRVOL_CRYPTO_ERROR;
    // XTS needs K1 != K2; a random 512-bit key hitting that is negligible,
    // but CrXtsSetKey refuses it anyway, so draw again.
    for (;;) {
        if (CrRandomBytes(Master, ONOVOL_MASTER_KEY_SIZE) != CR_OK)
            return CRVOL_CRYPTO_ERROR;
        if (!SameCt(Master, Master + 32, 32))
            break;
    }
    Copy(Base, &H, sizeof(H));
    return CrVolCheckHeader(Base, ONOVOL_HEADER_SIZE) == CRVOL_OK ? CRVOL_OK : CRVOL_BAD_HEADER;
}

CRVOL_STATUS CrVolAddSlot(uint8_t *Base, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE], int Type,
                          const CRVOL_CREDENTIALS *C, const CRVOL_KDF_PARAMS *Params,
                          const uint8_t *RecoveryPublicKey, size_t RecoveryPublicKeySize, int *SlotOut)
{
    int Index = -1;
    for (int i = 0; i < ONOVOL_MAX_SLOTS && Index < 0; i++) {
        uint16_t T;
        Copy(&T, Base + ONOVOL_SLOT_AREA_OFFSET + (size_t)i * ONOVOL_SLOT_SIZE, sizeof(T));
        if (T == ONOVOL_SLOT_EMPTY)
            Index = i;
    }
    if (Index < 0)
        return CRVOL_NO_FREE_SLOT;

    ONOVOL_SLOT S = { 0 };
    S.Type = (uint16_t)Type;
    S.WrapAlg = ONO_ALG_AES_256_KW;
    S.WrappedSize = ONOVOL_WRAPPED_KEY_SIZE;
    if (CrRandomBytes(S.Salt, sizeof(S.Salt)) != CR_OK)
        return CRVOL_CRYPTO_ERROR;
    uint8_t Shared[64] = { 0 };
    switch (Type) {
    case ONOVOL_SLOT_PASSPHRASE:
    case ONOVOL_SLOT_PASSPHRASE_KEYFILE:
        if (!C || !C->Passphrase || (Type == ONOVOL_SLOT_PASSPHRASE_KEYFILE && !C->KeyFileDigest))
            return CRVOL_NO_MATCHING_SLOT;
        S.KdfAlg = ONO_ALG_ARGON2ID;
        S.MemoryKiB = Params && Params->MemoryKiB ? Params->MemoryKiB : ONOVOL_ARGON2_DEFAULT_KIB;
        S.Iterations = Params && Params->Iterations ? Params->Iterations : ONOVOL_ARGON2_DEFAULT_ITERATIONS;
        S.Lanes = Params && Params->Lanes ? Params->Lanes : ONOVOL_ARGON2_DEFAULT_LANES;
        if (Type == ONOVOL_SLOT_PASSPHRASE_KEYFILE)
            CrVolKeyFileId(C->KeyFileDigest, S.KeyId);
        break;
    case ONOVOL_SLOT_KEYFILE:
        if (!C || !C->KeyFileDigest)
            return CRVOL_NO_MATCHING_SLOT;
        S.KdfAlg = ONO_ALG_HKDF_SHA2_512;
        CrVolKeyFileId(C->KeyFileDigest, S.KeyId);
        break;
    case ONOVOL_SLOT_RECOVERY_KEM:
        if (!RecoveryPublicKey || RecoveryPublicKeySize != CRVOL_RECOVERY_PUBLIC_KEY_SIZE)
            return CRVOL_NO_MATCHING_SLOT;
        S.KdfAlg = ONO_ALG_X25519_ML_KEM_1024;
        S.KemCiphertextSize = ONO_X25519_ML_KEM_1024_CIPHERTEXT_SIZE;
        PublicKeyId(RecoveryPublicKey, RecoveryPublicKeySize, S.KeyId);
        if (CrKemEncapsulate(ONO_ALG_X25519_ML_KEM_1024, RecoveryPublicKey, RecoveryPublicKeySize,
                             S.KemCiphertext, S.KemCiphertextSize, Shared, sizeof(Shared)) != CR_OK)
            return CRVOL_CRYPTO_ERROR;
        break;
    default:
        return CRVOL_NO_MATCHING_SLOT;
    }
    if (!CheckSlot(&S))
        return CRVOL_BAD_HEADER;   // parameters out of the accepted bounds

    uint8_t Kek[32];
    CR_STATUS St = SlotKek(&S, Base + 16, C, Shared, Kek);
    if (St == CR_OK)
        St = CrAesKeyWrap(Kek, Master, ONOVOL_MASTER_KEY_SIZE, S.Wrapped);
    CrZeroize(Kek, sizeof(Kek));
    CrZeroize(Shared, sizeof(Shared));
    if (St != CR_OK)
        return CRVOL_CRYPTO_ERROR;
    WriteSlot(Base, Index, &S);
    CrZeroize(&S, sizeof(S));
    if (SlotOut)
        *SlotOut = Index;
    return CRVOL_OK;
}

CRVOL_STATUS CrVolRemoveSlot(uint8_t *Base, int Slot)
{
    if (Slot < 0 || Slot >= ONOVOL_MAX_SLOTS)
        return CRVOL_BAD_HEADER;
    CrZeroize(Base + ONOVOL_SLOT_AREA_OFFSET + (size_t)Slot * ONOVOL_SLOT_SIZE, ONOVOL_SLOT_SIZE);
    return CRVOL_OK;
}

CRVOL_STATUS CrVolSeal(uint8_t *Base, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE])
{
    if (CrVolCheckHeader(Base, ONOVOL_HEADER_SIZE) != CRVOL_OK)
        return CRVOL_BAD_HEADER;
    ONOVOL_HEADER H;
    Copy(&H, Base, sizeof(H));
    H.Generation++;
    Copy(Base, &H, sizeof(H));
    HeaderMac(Base, Master, Base + ONOVOL_MAC_OFFSET);
    return CRVOL_OK;
}

// ---------------------------------------------------------------------------
// Key files and recovery codes
// ---------------------------------------------------------------------------

void CrVolKeyFileDigest(const void *Data, size_t Length, uint8_t Digest[64])
{
    CrHash(ONO_ALG_SHA2_512, Data, Length, Digest, 64);
}

void CrVolKeyFileId(const uint8_t Digest[64], uint8_t Id[16])
{
    uint8_t Mac[64];
    CrHmacSha512(Digest, 64, KeyFileIdLabel, sizeof(KeyFileIdLabel) - 1, Mac);
    Copy(Id, Mac, 16);
    CrZeroize(Mac, sizeof(Mac));
}

static const char Base32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";   // Crockford

// 10-bit check of the seed: first 10 bits of SHA-256("OnoOS recovery" || seed).
static uint32_t RecoveryCheck(const uint8_t Seed[32])
{
    uint8_t In[14 + 32], D[32];
    Copy(In, "OnoOS recovery", 14);
    Copy(In + 14, Seed, 32);
    CrHash(ONO_ALG_SHA2_256, In, sizeof(In), D, sizeof(D));
    CrZeroize(In, sizeof(In));
    return ((uint32_t)D[0] << 2) | (D[1] >> 6);
}

void CrVolRecoveryEncode(const uint8_t Seed[ONOVOL_RECOVERY_SEED_SIZE], char *Text)
{
    // 256 bits + 4 zero bits = 52 symbols, then the 10-bit check = 2 symbols.
    uint8_t Sym[54];
    uint32_t Acc = 0;
    int Bits = 0, n = 0;
    for (int i = 0; i < 32; i++) {
        Acc = (Acc << 8) | Seed[i];
        Bits += 8;
        while (Bits >= 5) {
            Sym[n++] = (Acc >> (Bits - 5)) & 31;
            Bits -= 5;
        }
    }
    Sym[n++] = (Acc << (5 - Bits)) & 31;   // last 1 bit, padded
    uint32_t Check = RecoveryCheck(Seed);
    Sym[n++] = (Check >> 5) & 31;
    Sym[n++] = Check & 31;
    int o = 0;
    for (int i = 0; i < 54; i++) {
        if (i && i % 6 == 0)
            Text[o++] = '-';
        Text[o++] = Base32[Sym[i]];
    }
    Text[o] = 0;
    CrZeroize(Sym, sizeof(Sym));
}

static int Base32Value(char C)
{
    if (C >= 'a' && C <= 'z')
        C = (char)(C - 'a' + 'A');
    if (C == 'O')
        C = '0';
    if (C == 'I' || C == 'L')
        C = '1';
    for (int i = 0; i < 32; i++)
        if (Base32[i] == C)
            return i;
    return -1;
}

bool CrVolRecoveryDecode(const char *Text, size_t Length, uint8_t Seed[ONOVOL_RECOVERY_SEED_SIZE])
{
    uint8_t Sym[54];
    int n = 0;
    bool Ok = true;
    for (size_t i = 0; i < Length && Text[i]; i++) {
        char C = Text[i];
        if (C == '-' || C == ' ')
            continue;
        int V = Base32Value(C);
        if (V < 0 || n >= 54) {
            Ok = false;
            break;
        }
        Sym[n++] = (uint8_t)V;
    }
    if (!Ok || n != 54 || (Sym[51] & 15) != 0) {   // the 4 padding bits must be zero
        CrZeroize(Sym, sizeof(Sym));
        return false;
    }
    uint32_t Acc = 0;
    int Bits = 0, o = 0;
    for (int i = 0; i < 52; i++) {
        Acc = (Acc << 5) | Sym[i];
        Bits += 5;
        if (Bits >= 8 && o < 32) {
            Seed[o++] = (uint8_t)(Acc >> (Bits - 8));
            Bits -= 8;
        }
    }
    uint32_t Check = ((uint32_t)Sym[52] << 5) | Sym[53];
    CrZeroize(Sym, sizeof(Sym));
    if (o != 32 || RecoveryCheck(Seed) != Check) {
        CrZeroize(Seed, ONOVOL_RECOVERY_SEED_SIZE);
        return false;
    }
    return true;
}

CR_STATUS CrVolRecoveryKeyPair(const uint8_t Seed[ONOVOL_RECOVERY_SEED_SIZE], uint8_t *PublicKey,
                               uint8_t *SecretKey)
{
    return CrKemKeyPairFromSeed(ONO_ALG_X25519_ML_KEM_1024, Seed, PublicKey, CRVOL_RECOVERY_PUBLIC_KEY_SIZE,
                                SecretKey, CRVOL_RECOVERY_SECRET_KEY_SIZE);
}

// ---------------------------------------------------------------------------
// Sectors
// ---------------------------------------------------------------------------

CR_STATUS CrVolSetKey(CR_XTS_KEY *Key, const uint8_t Master[ONOVOL_MASTER_KEY_SIZE])
{
    return CrXtsSetKey(Key, Master);
}

CR_STATUS CrVolEncryptSectors(const CR_XTS_KEY *Key, uint64_t Sector, void *Buffer, uint32_t Count,
                              uint32_t SectorSize)
{
    uint8_t *P = Buffer;
    for (uint32_t i = 0; i < Count; i++) {
        CR_STATUS St = CrXtsEncrypt(Key, Sector + i, P + (size_t)i * SectorSize, P + (size_t)i * SectorSize,
                                    SectorSize);
        if (St != CR_OK)
            return St;
    }
    return CR_OK;
}

CR_STATUS CrVolDecryptSectors(const CR_XTS_KEY *Key, uint64_t Sector, void *Buffer, uint32_t Count,
                              uint32_t SectorSize)
{
    uint8_t *P = Buffer;
    for (uint32_t i = 0; i < Count; i++) {
        CR_STATUS St = CrXtsDecrypt(Key, Sector + i, P + (size_t)i * SectorSize, P + (size_t)i * SectorSize,
                                    SectorSize);
        if (St != CR_OK)
            return St;
    }
    return CR_OK;
}
