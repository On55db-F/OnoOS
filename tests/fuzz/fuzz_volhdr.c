// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// libFuzzer target for the encrypted volume header (kernel/crypto/crvol.c):
// the parser and unlock path that the loader and the kernel run on whatever
// is at the start of a disk partition.
//
// A valid header (key file slot + recovery slot, backup copy identical) is
// built once. Each input is a list of patches: 3 bytes each, a 16-bit
// offset into the 64 KiB header area and a value. The patched area is
// checked and unlocked with the right key file and recovery key (no
// passphrase slot: Argon2id would make every run cost 64 MiB and a second).
// Properties besides ASan/UBSan: an unlock that succeeds returns the real
// master key, and only when the copy it used is unmodified (the header MAC
// must catch every change); CrVolVerifyKey agrees.

#include <onoos/crvol.h>

void abort(void);
void *memcpy(void *Dest, const void *Src, size_t Count);
int memcmp(const void *A, const void *B, size_t Count);

static uint8_t Valid[ONOVOL_HEADER_AREA_SIZE], Area[ONOVOL_HEADER_AREA_SIZE];
static uint8_t Master[64], Digest[64];
static uint8_t RecPk[CRVOL_RECOVERY_PUBLIC_KEY_SIZE], RecSk[CRVOL_RECOVERY_SECRET_KEY_SIZE];
static int Ready;

static void Setup(void)
{
    static const uint8_t KeyFile[64] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t Seed[32] = { 9 };
    CrVolKeyFileDigest(KeyFile, sizeof(KeyFile), Digest);
    CRVOL_CREDENTIALS File = { .KeyFileDigest = Digest };
    if (CrVolCreateHeader(Valid, 512, ONOVOL_DEFAULT_DATA_OFFSET, 1 << 20, "fuzz", 0, 0, Master) != CRVOL_OK ||
        CrVolAddSlot(Valid, Master, ONOVOL_SLOT_KEYFILE, &File, NULL, NULL, 0, NULL) != CRVOL_OK ||
        CrVolRecoveryKeyPair(Seed, RecPk, RecSk) != CR_OK ||
        CrVolAddSlot(Valid, Master, ONOVOL_SLOT_RECOVERY_KEM, NULL, NULL, RecPk, sizeof(RecPk), NULL) != CRVOL_OK ||
        CrVolSeal(Valid, Master) != CRVOL_OK)
        abort();
    memcpy(Valid + ONOVOL_HEADER_SIZE, Valid, ONOVOL_HEADER_SIZE);
    Ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (!Ready)
        Setup();
    memcpy(Area, Valid, sizeof(Area));
    for (size_t i = 0; i + 3 <= Size; i += 3)
        Area[(Data[i] | (Data[i + 1] << 8)) % sizeof(Area)] = Data[i + 2];
    bool Same0 = memcmp(Area, Valid, ONOVOL_HEADER_SIZE) == 0;
    bool Same1 = memcmp(Area + ONOVOL_HEADER_SIZE, Valid + ONOVOL_HEADER_SIZE, ONOVOL_HEADER_SIZE) == 0;

    (void)CrVolCheckHeader(Area, ONOVOL_HEADER_SIZE);
    uint8_t Got[64];
    int Copy = -1, Slot = -1;
    CRVOL_CREDENTIALS Creds[2] = {
        { .KeyFileDigest = Digest },
        { .RecoverySecretKey = RecSk, .RecoverySecretKeySize = sizeof(RecSk) },
    };
    for (int c = 0; c < 2; c++) {
        if (CrVolUnlock(Area, sizeof(Area), &Creds[c], Got, &Copy, &Slot) == CRVOL_OK) {
            if (memcmp(Got, Master, 64) != 0)
                abort();   // a wrong key accepted
            if ((Copy == 0 && !Same0) || (Copy == 1 && !Same1))
                abort();   // a modified header accepted
        }
    }
    if (CrVolVerifyKey(Area, sizeof(Area), Master, &Copy) == CRVOL_OK && ((Copy == 0 && !Same0) || (Copy == 1 && !Same1)))
        abort();
    return 0;
}
