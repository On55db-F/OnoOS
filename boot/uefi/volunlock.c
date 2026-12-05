// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Unlocking of encrypted volumes by the loader (docs/DISK-ENCRYPTION.md).
//
// For every block device the firmware exposes (whole disks and partitions)
// whose first bytes are an ONOVOL header:
//   1. look for a key file \ONOOS\KEYS\<volume id>.KEY on every FAT volume
//      the firmware can read (a USB stick, typically): if one opens a key
//      file slot, done;
//   2. otherwise ask for the passphrase (three attempts; with the key file
//      found above, two-factor slots are tried too). F2 switches to the
//      recovery code, Esc leaves the volume locked.
// The master keys go to the kernel in the loader block (LB_VOLUME_KEY),
// which copies and wipes them. Everything else the loader held (pass-
// phrases, key file digests, recovery secret keys) is wiped here.
//
// Without a TPM there is nothing to "seal" the key to: the secret is
// something the user knows (passphrase), has (key file), or both, and the
// recovery code covers the case where it is lost.

#include "efi.h"
#include "crenv.h"
#include <onoos/crvol.h>
#include <onoos/loaderblock.h>

void *memset(void *Dest, int Value, size_t Count);
void *memcpy(void *Dest, const void *Src, size_t Count);
int memcmp(const void *A, const void *B, size_t Count);

static EFI_SYSTEM_TABLE *gST;
static EFI_BOOT_SERVICES *gBS;

static void Print(const CHAR16 *Text)
{
    gST->ConOut->OutputString(gST->ConOut, (CHAR16 *)Text);
}

static void PrintAscii(const char *Text)
{
    CHAR16 Buffer[128];
    UINTN i = 0;
    while (*Text && i < 127)
        Buffer[i++] = (CHAR16)(uint8_t)*Text++;
    Buffer[i] = 0;
    Print(Buffer);
}

static void Hex(const uint8_t *Data, size_t Length, CHAR16 *Out)
{
    static const char Digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < Length; i++) {
        Out[2 * i] = (CHAR16)Digits[Data[i] >> 4];
        Out[2 * i + 1] = (CHAR16)Digits[Data[i] & 15];
    }
    Out[2 * Length] = 0;
}

// --- key files ---------------------------------------------------------------

// Looks for \ONOOS\KEYS\<id>.KEY on every simple file system; on success
// Digest holds the SHA-512 of the first one found.
static bool FindKeyFile(const uint8_t VolumeId[16], uint8_t Digest[64])
{
    EFI_GUID FsGuid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    CHAR16 Path[64] = L"\\ONOOS\\KEYS\\";
    UINTN Base = 12;
    Hex(VolumeId, 16, Path + Base);
    Path[Base + 32] = '.';
    Path[Base + 33] = 'K';
    Path[Base + 34] = 'E';
    Path[Base + 35] = 'Y';
    Path[Base + 36] = 0;

    UINTN Count = 0;
    EFI_HANDLE *Handles = NULL;
    if (EFI_ERROR(gBS->LocateHandleBuffer(EFI_LOCATE_BY_PROTOCOL, &FsGuid, NULL, &Count, &Handles)))
        return false;
    bool Found = false;
    for (UINTN h = 0; h < Count && !Found; h++) {
        EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
        EFI_FILE_PROTOCOL *Root, *File;
        if (EFI_ERROR(gBS->HandleProtocol(Handles[h], &FsGuid, (void **)&Fs)) || EFI_ERROR(Fs->OpenVolume(Fs, &Root)))
            continue;
        if (!EFI_ERROR(Root->Open(Root, &File, Path, EFI_FILE_MODE_READ, 0))) {
            uint8_t Buffer[4096];
            UINTN Size = sizeof(Buffer);
            // Key files are small (onovol makes 64 bytes); a file that fills
            // the buffer is refused rather than silently truncated.
            if (!EFI_ERROR(File->Read(File, &Size, Buffer)) && Size >= 32 && Size < sizeof(Buffer)) {
                CrVolKeyFileDigest(Buffer, Size, Digest);
                Found = true;
            }
            CrZeroize(Buffer, sizeof(Buffer));
            File->Close(File);
        }
        Root->Close(Root);
    }
    gBS->FreePool(Handles);
    return Found;
}

// --- keyboard ----------------------------------------------------------------

#define SCAN_F2  0x0C
#define SCAN_ESC 0x17

typedef enum { INPUT_TEXT, INPUT_RECOVERY, INPUT_SKIP } INPUT_RESULT;

// Reads a line without echoing it (one '*' per character). Text receives
// UTF-8. F2 and Esc end the input early.
static INPUT_RESULT ReadSecret(char *Text, size_t Capacity, size_t *Length, bool Masked)
{
    size_t N = 0;
    for (;;) {
        EFI_INPUT_KEY Key;
        EFI_STATUS Status = gST->ConIn->ReadKeyStroke(gST->ConIn, &Key);
        if (Status == EFI_NOT_READY) {
            gBS->Stall(10000);
            continue;
        }
        if (EFI_ERROR(Status))
            continue;
        if (Key.ScanCode == SCAN_ESC) {
            CrZeroize(Text, Capacity);
            Print(L"\r\n");
            return INPUT_SKIP;
        }
        if (Key.ScanCode == SCAN_F2) {
            CrZeroize(Text, Capacity);
            Print(L"\r\n");
            return INPUT_RECOVERY;
        }
        CHAR16 C = Key.UnicodeChar;
        if (C == '\r' || C == '\n') {
            Print(L"\r\n");
            *Length = N;
            return INPUT_TEXT;
        }
        if (C == 8) {   // backspace: drop the last UTF-8 sequence
            if (N) {
                do
                    N--;
                while (N && (Text[N] & 0xC0) == 0x80);
                Print(L"\b \b");
            }
            continue;
        }
        if (C < 0x20)
            continue;
        uint8_t U[3];
        size_t L;
        if (C < 0x80) {
            U[0] = (uint8_t)C;
            L = 1;
        } else if (C < 0x800) {
            U[0] = (uint8_t)(0xC0 | (C >> 6));
            U[1] = (uint8_t)(0x80 | (C & 0x3F));
            L = 2;
        } else {
            U[0] = (uint8_t)(0xE0 | (C >> 12));
            U[1] = (uint8_t)(0x80 | ((C >> 6) & 0x3F));
            U[2] = (uint8_t)(0x80 | (C & 0x3F));
            L = 3;
        }
        if (N + L > Capacity)
            continue;
        for (size_t i = 0; i < L; i++)
            Text[N++] = (char)U[i];
        if (Masked) {
            Print(L"*");
        } else {
            CHAR16 Echo[2] = { C, 0 };
            Print(Echo);
        }
    }
}

// --- volumes -----------------------------------------------------------------

static bool Unlock(const uint8_t *Area, const CRVOL_CREDENTIALS *C, uint8_t Master[64])
{
    int Copy = 0, Slot = 0;
    CRVOL_STATUS St = CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, C, Master, &Copy, &Slot);
    if (St == CRVOL_OK) {
        Print(L"  unlocked");
        if (Copy)
            Print(L" (primary header damaged, backup copy used)");
        Print(L"\r\n");
        return true;
    }
    Print(L"  ");
    PrintAscii(CrVolStatusText(St));
    Print(L"\r\n");
    return false;
}

static bool UnlockInteractive(const uint8_t *Area, const uint8_t *KeyDigest, uint8_t Master[64])
{
    char *Text = CrAllocate(256);
    if (!Text)
        return false;
    bool Done = false, Recovery = false;
    for (int Attempt = 0; Attempt < 3 && !Done; Attempt++) {
        size_t Length = 0;
        if (!Recovery) {
            Print(L"  Passphrase (F2: recovery code, Esc: leave locked): ");
            INPUT_RESULT R = ReadSecret(Text, 256, &Length, true);
            if (R == INPUT_SKIP)
                break;
            if (R == INPUT_RECOVERY) {
                Recovery = true;
                Attempt--;
                continue;
            }
            CRVOL_CREDENTIALS C = { .Passphrase = Text, .PassphraseLength = Length, .KeyFileDigest = KeyDigest };
            Print(L"  deriving the key (Argon2id)...\r\n");
            Done = Unlock(Area, &C, Master);
        } else {
            Print(L"  Recovery code: ");
            if (ReadSecret(Text, 256, &Length, false) != INPUT_TEXT)
                break;
            uint8_t Seed[ONOVOL_RECOVERY_SEED_SIZE];
            if (!CrVolRecoveryDecode(Text, Length, Seed)) {
                Print(L"  not a valid recovery code (check the groups of six characters)\r\n");
                continue;
            }
            uint8_t *Pk = CrAllocate(CRVOL_RECOVERY_PUBLIC_KEY_SIZE), *Sk = CrAllocate(CRVOL_RECOVERY_SECRET_KEY_SIZE);
            if (Pk && Sk && CrVolRecoveryKeyPair(Seed, Pk, Sk) == CR_OK) {
                CRVOL_CREDENTIALS C = { .RecoverySecretKey = Sk, .RecoverySecretKeySize = CRVOL_RECOVERY_SECRET_KEY_SIZE };
                Done = Unlock(Area, &C, Master);
            }
            CrZeroize(Seed, sizeof(Seed));
            CrFree(Pk, CRVOL_RECOVERY_PUBLIC_KEY_SIZE);
            CrFree(Sk, CRVOL_RECOVERY_SECRET_KEY_SIZE);
        }
        CrZeroize(Text, 256);
        if (!Done)
            gBS->Stall(1000000);   // one more second per failed attempt
    }
    CrFree(Text, 256);
    return Done;
}

void OnoUnlockVolumes(EFI_SYSTEM_TABLE *SystemTable, LOADER_BLOCK *Lb)
{
    gST = SystemTable;
    gBS = SystemTable->BootServices;
    Lb->VolumeKeys = 0;
    Lb->VolumeKeyCount = 0;

    // Firmware may have connected only the boot device: connect every
    // controller (like the shell's "connect -r") so that all disks,
    // partitions and USB sticks get their Block I/O and file systems.
    UINTN All = 0;
    EFI_HANDLE *AllHandles = NULL;
    if (!EFI_ERROR(gBS->LocateHandleBuffer(EFI_LOCATE_ALL_HANDLES, NULL, NULL, &All, &AllHandles))) {
        for (UINTN i = 0; i < All; i++)
            gBS->ConnectController(AllHandles[i], NULL, NULL, 1);
        gBS->FreePool(AllHandles);
    }

    EFI_GUID BlockGuid = EFI_BLOCK_IO_PROTOCOL_GUID;
    UINTN Count = 0;
    EFI_HANDLE *Handles = NULL;
    if (EFI_ERROR(gBS->LocateHandleBuffer(EFI_LOCATE_BY_PROTOCOL, &BlockGuid, NULL, &Count, &Handles)))
        return;

    EFI_PHYSICAL_ADDRESS KeysPa = 0;
    LB_VOLUME_KEY *Keys = NULL;
    uint8_t *Area = NULL;
    EFI_PHYSICAL_ADDRESS AreaPa = 0;
    UINTN AreaPages = ONOVOL_HEADER_AREA_SIZE / 4096;
    if (EFI_ERROR(gBS->AllocatePages(AllocateAnyPages, EfiLoaderData, AreaPages, &AreaPa)))
        goto Out;
    Area = (uint8_t *)(UINTN)AreaPa;   // page aligned: satisfies any IoAlign

    for (UINTN h = 0; h < Count && Lb->VolumeKeyCount < LB_MAX_VOLUME_KEYS; h++) {
        EFI_BLOCK_IO_PROTOCOL *Bio;
        if (EFI_ERROR(gBS->HandleProtocol(Handles[h], &BlockGuid, (void **)&Bio)))
            continue;
        EFI_BLOCK_IO_MEDIA *M = Bio->Media;
        if (!M->MediaPresent || M->BlockSize == 0 || ONOVOL_HEADER_AREA_SIZE % M->BlockSize ||
            (M->LastBlock + 1) * (uint64_t)M->BlockSize < ONOVOL_DEFAULT_DATA_OFFSET)
            continue;
        if (EFI_ERROR(Bio->ReadBlocks(Bio, M->MediaId, 0, ONOVOL_HEADER_AREA_SIZE, Area)))
            continue;
        if (memcmp(Area, ONOVOL_MAGIC, 8) != 0)
            continue;

        ONOVOL_HEADER H;
        memcpy(&H, Area, sizeof(H));
        bool Seen = false;
        for (uint32_t k = 0; k < Lb->VolumeKeyCount; k++)
            Seen |= memcmp(Keys[k].VolumeId, H.VolumeId, 16) == 0;
        if (Seen)
            continue;

        CHAR16 Id[33];
        Hex(H.VolumeId, 16, Id);
        H.Label[31] = 0;
        Print(L"\r\nEncrypted volume ");
        Print(Id);
        if (H.Label[0]) {
            Print(L" \"");
            PrintAscii(H.Label);
            Print(L"\"");
        }
        Print(L"\r\n");
        if (CrVolCheckHeader(Area, ONOVOL_HEADER_SIZE) != CRVOL_OK &&
            CrVolCheckHeader(Area + ONOVOL_HEADER_SIZE, ONOVOL_HEADER_SIZE) != CRVOL_OK) {
            Print(L"  damaged header: left locked\r\n");
            continue;
        }
        if (!Keys) {
            if (EFI_ERROR(gBS->AllocatePages(AllocateAnyPages, EfiLoaderData, 1, &KeysPa)))
                break;
            Keys = (LB_VOLUME_KEY *)(UINTN)KeysPa;
            memset(Keys, 0, 4096);
        }

        uint8_t Digest[64], Master[64];
        bool HaveKeyFile = FindKeyFile(H.VolumeId, Digest), Done = false;
        if (HaveKeyFile) {
            Print(L"  key file found\r\n");
            CRVOL_CREDENTIALS C = { .KeyFileDigest = Digest };
            int Copy, Slot;
            Done = CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &C, Master, &Copy, &Slot) == CRVOL_OK;
            if (Done)
                Print(L"  unlocked with the key file\r\n");
        }
        if (!Done)
            Done = UnlockInteractive(Area, HaveKeyFile ? Digest : NULL, Master);
        CrZeroize(Digest, sizeof(Digest));
        if (Done) {
            LB_VOLUME_KEY *K = &Keys[Lb->VolumeKeyCount++];
            memcpy(K->VolumeId, H.VolumeId, 16);
            memcpy(K->MasterKey, Master, 64);
        } else {
            Print(L"  left locked\r\n");
        }
        CrZeroize(Master, sizeof(Master));
    }
    if (Lb->VolumeKeyCount)
        Lb->VolumeKeys = KeysPa;
    else if (Keys)
        gBS->FreePages(KeysPa, 1);
Out:
    if (Area) {
        CrZeroize(Area, ONOVOL_HEADER_AREA_SIZE);
        gBS->FreePages(AreaPa, AreaPages);
    }
    gBS->FreePool(Handles);
}
