// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onovol: creates and manages OnoOS encrypted volumes (docs/DISK-ENCRYPTION.md)
// on the build host. Uses the same code as the loader and the kernel
// (kernel/crypto/crvol.c).
//
//   onovol keyfile FILE                       new 64-byte random key file
//   onovol recovery-keygen CODE.txt PUBLIC.pub  escrow recovery key pair: the
//                                             code (secret, keep offline) and
//                                             the public key to give to format
//   onovol format IMAGE --data PLAIN | --size BYTES
//          [--sector 512|4096] [--label TEXT] [--boot] [--argon2 KIB,T,P]
//          [--passphrase-file F] [--keyfile K] [--two-factor]
//          [--recovery-code-out FILE] [--recovery-public PUB]
//   onovol info IMAGE
//   onovol unlock IMAGE CREDENTIALS [--decrypt-to PLAIN]
//   onovol add-slot IMAGE CREDENTIALS NEW-CREDENTIAL
//   onovol remove-slot IMAGE N CREDENTIALS
//
// CREDENTIALS: --passphrase-file F | --passphrase-prompt, --keyfile K,
// --recovery-code-file F | --recovery-code-prompt.
// NEW-CREDENTIAL: --new-passphrase-file F [--new-keyfile K (two factors)],
// --new-keyfile K, --new-recovery-code-out F, --new-recovery-public PUB.
//
// format needs at least one credential; it always prints a reminder when no
// recovery slot was asked for (without TPM, a forgotten passphrase is a lost
// disk).

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <onoos/crvol.h>

static void Die(const char *Format, ...)
{
    va_list Args;
    va_start(Args, Format);
    fprintf(stderr, "onovol: ");
    vfprintf(stderr, Format, Args);
    fputc('\n', stderr);
    va_end(Args);
    exit(1);
}

static uint8_t *ReadAll(const char *Path, size_t *Size)
{
    FILE *F = fopen(Path, "rb");
    if (!F)
        Die("%s: %s", Path, strerror(errno));
    size_t Cap = 1 << 16, N = 0;
    uint8_t *B = malloc(Cap);
    for (;;) {
        if (N == Cap)
            B = realloc(B, Cap *= 2);
        size_t R = fread(B + N, 1, Cap - N, F);
        if (!R)
            break;
        N += R;
    }
    fclose(F);
    *Size = N;
    return B;
}

static void WriteSecretFile(const char *Path, const void *Data, size_t Size)
{
    int Fd = open(Path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (Fd < 0 || write(Fd, Data, Size) != (ssize_t)Size || close(Fd) != 0)
        Die("%s: %s", Path, strerror(errno));
}

static void WipeFree(void *P, size_t N)
{
    if (P) {
        CrZeroize(P, N);
        free(P);
    }
}

// A passphrase from a file: its first line, without the line end.
static char *PassphraseFromFile(const char *Path, size_t *Length)
{
    size_t N;
    char *B = (char *)ReadAll(Path, &N);
    size_t L = 0;
    while (L < N && B[L] != '\n' && B[L] != '\r')
        L++;
    *Length = L;
    return B;
}

static char *Prompt(const char *What, size_t *Length)
{
    FILE *Tty = fopen("/dev/tty", "r+");
    if (!Tty)
        Die("no terminal to ask for the %s; use a file option", What);
    struct termios Old, New;
    tcgetattr(fileno(Tty), &Old);
    New = Old;
    New.c_lflag &= ~(tcflag_t)ECHO;
    tcsetattr(fileno(Tty), TCSAFLUSH, &New);
    fprintf(Tty, "%s: ", What);
    fflush(Tty);
    char *Line = calloc(1, 1024);
    if (!fgets(Line, 1024, Tty))
        Line[0] = 0;
    tcsetattr(fileno(Tty), TCSAFLUSH, &Old);
    fputc('\n', Tty);
    fclose(Tty);
    *Length = strcspn(Line, "\r\n");
    return Line;
}

typedef struct {
    char *Passphrase;
    size_t PassphraseLength;
    uint8_t KeyFileDigest[64];
    bool HaveKeyFile;
    uint8_t *RecoverySk;
} CREDS;

static void LoadKeyFile(const char *Path, uint8_t Digest[64])
{
    size_t N;
    uint8_t *K = ReadAll(Path, &N);
    if (N < 32)
        Die("%s: a key file must hold at least 32 bytes (onovol keyfile makes one)", Path);
    CrVolKeyFileDigest(K, N, Digest);
    WipeFree(K, N);
}

static void RecoveryFromCode(const char *Text, size_t Length, CREDS *C)
{
    uint8_t Seed[32];
    if (!CrVolRecoveryDecode(Text, Length, Seed))
        Die("not a valid recovery code (wrong length or check)");
    uint8_t *Pk = malloc(CRVOL_RECOVERY_PUBLIC_KEY_SIZE);
    C->RecoverySk = malloc(CRVOL_RECOVERY_SECRET_KEY_SIZE);
    if (CrVolRecoveryKeyPair(Seed, Pk, C->RecoverySk) != CR_OK)
        Die("recovery key derivation failed");
    CrZeroize(Seed, sizeof(Seed));
    free(Pk);
}

// Parses one credential option at Argv[*i]; returns false if it is not one.
static bool ParseCredential(int Argc, char **Argv, int *i, CREDS *C)
{
    const char *A = Argv[*i];
    if (!strcmp(A, "--passphrase-file") && *i + 1 < Argc) {
        C->Passphrase = PassphraseFromFile(Argv[++*i], &C->PassphraseLength);
    } else if (!strcmp(A, "--passphrase-prompt")) {
        C->Passphrase = Prompt("Passphrase", &C->PassphraseLength);
    } else if (!strcmp(A, "--keyfile") && *i + 1 < Argc) {
        LoadKeyFile(Argv[++*i], C->KeyFileDigest);
        C->HaveKeyFile = true;
    } else if (!strcmp(A, "--recovery-code-file") && *i + 1 < Argc) {
        size_t N;
        char *T = PassphraseFromFile(Argv[++*i], &N);
        RecoveryFromCode(T, N, C);
        WipeFree(T, N);
    } else if (!strcmp(A, "--recovery-code-prompt")) {
        size_t N;
        char *T = Prompt("Recovery code", &N);
        RecoveryFromCode(T, N, C);
        WipeFree(T, 1024);
    } else {
        return false;
    }
    return true;
}

static CRVOL_CREDENTIALS ToCr(const CREDS *C)
{
    CRVOL_CREDENTIALS R = { 0 };
    R.Passphrase = C->Passphrase;
    R.PassphraseLength = C->PassphraseLength;
    R.KeyFileDigest = C->HaveKeyFile ? C->KeyFileDigest : NULL;
    R.RecoverySecretKey = C->RecoverySk;
    R.RecoverySecretKeySize = C->RecoverySk ? CRVOL_RECOVERY_SECRET_KEY_SIZE : 0;
    return R;
}

static void FreeCreds(CREDS *C)
{
    WipeFree(C->Passphrase, C->PassphraseLength);
    WipeFree(C->RecoverySk, CRVOL_RECOVERY_SECRET_KEY_SIZE);
    CrZeroize(C, sizeof(*C));
}

// --- image I/O -------------------------------------------------------------

static uint8_t *ReadArea(FILE *F)
{
    uint8_t *A = calloc(1, ONOVOL_HEADER_AREA_SIZE);
    if (fseeko(F, 0, SEEK_SET) || fread(A, 1, ONOVOL_HEADER_AREA_SIZE, F) != ONOVOL_HEADER_AREA_SIZE)
        Die("cannot read the volume header");
    return A;
}

static void WriteHeaderCopies(FILE *F, const uint8_t *Copy)
{
    if (fseeko(F, 0, SEEK_SET) || fwrite(Copy, 1, ONOVOL_HEADER_SIZE, F) != ONOVOL_HEADER_SIZE ||
        fwrite(Copy, 1, ONOVOL_HEADER_SIZE, F) != ONOVOL_HEADER_SIZE || fflush(F))
        Die("cannot write the volume header");
}

static void HeaderOf(const uint8_t *Copy, ONOVOL_HEADER *H)
{
    memcpy(H, Copy, sizeof(*H));
}

static void Unlock(const uint8_t *Area, CREDS *C, uint8_t Master[64], int *Copy, int *Slot)
{
    CRVOL_CREDENTIALS Cr = ToCr(C);
    if (!Cr.Passphrase && !Cr.KeyFileDigest && !Cr.RecoverySecretKey)
        Die("no credential given (--passphrase-file, --keyfile, --recovery-code-file, ...)");
    CRVOL_STATUS St = CrVolUnlock(Area, ONOVOL_HEADER_AREA_SIZE, &Cr, Master, Copy, Slot);
    if (St != CRVOL_OK)
        Die("cannot unlock: %s", CrVolStatusText(St));
}

static void AddRecoveryFromCode(uint8_t *Copy, const uint8_t Master[64], const char *CodeOut)
{
    uint8_t Seed[32];
    char Code[ONOVOL_RECOVERY_CODE_CHARS + 1];
    uint8_t *Pk = malloc(CRVOL_RECOVERY_PUBLIC_KEY_SIZE), *Sk = malloc(CRVOL_RECOVERY_SECRET_KEY_SIZE);
    if (CrRandomBytes(Seed, sizeof(Seed)) != CR_OK || CrVolRecoveryKeyPair(Seed, Pk, Sk) != CR_OK)
        Die("recovery key generation failed");
    CrVolRecoveryEncode(Seed, Code);
    CRVOL_STATUS St = CrVolAddSlot(Copy, Master, ONOVOL_SLOT_RECOVERY_KEM, NULL, NULL, Pk,
                                   CRVOL_RECOVERY_PUBLIC_KEY_SIZE, NULL);
    if (St != CRVOL_OK)
        Die("recovery slot: %s", CrVolStatusText(St));
    char Line[sizeof(Code) + 1];
    int N = snprintf(Line, sizeof(Line), "%s\n", Code);
    WriteSecretFile(CodeOut, Line, (size_t)N);
    fprintf(stderr, "onovol: recovery code written to %s. Print it or write it down, keep it away from the\n"
                    "        computer, then delete the file. Anyone holding it can unlock the volume.\n", CodeOut);
    CrZeroize(Seed, sizeof(Seed));
    CrZeroize(Code, sizeof(Code));
    CrZeroize(Line, sizeof(Line));
    WipeFree(Sk, CRVOL_RECOVERY_SECRET_KEY_SIZE);
    free(Pk);
}

static void AddRecoveryFromPublic(uint8_t *Copy, const uint8_t Master[64], const char *PubPath)
{
    size_t N;
    uint8_t *Pk = ReadAll(PubPath, &N);
    if (N != CRVOL_RECOVERY_PUBLIC_KEY_SIZE)
        Die("%s: not an onovol recovery public key (%zu bytes)", PubPath, N);
    CRVOL_STATUS St = CrVolAddSlot(Copy, Master, ONOVOL_SLOT_RECOVERY_KEM, NULL, NULL, Pk, N, NULL);
    if (St != CRVOL_OK)
        Die("recovery slot: %s", CrVolStatusText(St));
    free(Pk);
}

static void AddSecretSlot(uint8_t *Copy, const uint8_t Master[64], CREDS *New, const CRVOL_KDF_PARAMS *P,
                          bool TwoFactor)
{
    CRVOL_CREDENTIALS Cr = ToCr(New);
    int Type = Cr.Passphrase ? (TwoFactor ? ONOVOL_SLOT_PASSPHRASE_KEYFILE : ONOVOL_SLOT_PASSPHRASE)
                             : ONOVOL_SLOT_KEYFILE;
    if (TwoFactor && (!Cr.Passphrase || !Cr.KeyFileDigest))
        Die("--two-factor needs both a passphrase and a key file");
    int Slot;
    CRVOL_STATUS St = CrVolAddSlot(Copy, Master, Type, &Cr, P, NULL, 0, &Slot);
    if (St != CRVOL_OK)
        Die("key slot: %s", CrVolStatusText(St));
    // A key file given with a passphrase but not as a second factor gets
    // its own slot.
    if (!TwoFactor && Cr.Passphrase && Cr.KeyFileDigest) {
        St = CrVolAddSlot(Copy, Master, ONOVOL_SLOT_KEYFILE, &Cr, P, NULL, 0, NULL);
        if (St != CRVOL_OK)
            Die("key file slot: %s", CrVolStatusText(St));
    }
}

static int CryptData(FILE *Image, const ONOVOL_HEADER *H, const uint8_t Master[64], FILE *Plain, bool Encrypt,
                     uint64_t Size)
{
    CR_XTS_KEY *K = aligned_alloc(16, sizeof(CR_XTS_KEY));
    if (CrVolSetKey(K, Master) != CR_OK)
        Die("cannot set the XTS-AES-256 key");
    const uint32_t Chunk = 256;   // sectors per I/O
    uint8_t *Buf = malloc((size_t)Chunk * H->SectorSize);
    uint64_t Sectors = H->DataSize / H->SectorSize;
    for (uint64_t s = 0; s < Sectors; s += Chunk) {
        uint32_t N = (uint32_t)(Sectors - s < Chunk ? Sectors - s : Chunk);
        size_t Bytes = (size_t)N * H->SectorSize;
        if (Encrypt) {
            memset(Buf, 0, Bytes);
            if (Plain)
                (void)!fread(Buf, 1, Bytes, Plain);
            CrVolEncryptSectors(K, s, Buf, N, H->SectorSize);
            if (fseeko(Image, (off_t)(H->DataOffset + s * H->SectorSize), SEEK_SET) ||
                fwrite(Buf, 1, Bytes, Image) != Bytes)
                Die("write error");
        } else {
            if (fseeko(Image, (off_t)(H->DataOffset + s * H->SectorSize), SEEK_SET) ||
                fread(Buf, 1, Bytes, Image) != Bytes)
                Die("the image is shorter than the volume");
            CrVolDecryptSectors(K, s, Buf, N, H->SectorSize);
            uint64_t Keep = Size - s * H->SectorSize < Bytes ? Size - s * H->SectorSize : Bytes;
            if (Plain && fwrite(Buf, 1, (size_t)Keep, Plain) != Keep)
                Die("write error");
        }
    }
    CrZeroize(Buf, (size_t)Chunk * H->SectorSize);
    free(Buf);
    CrXtsWipeKey(K);
    free(K);
    return 0;
}

// --- commands ----------------------------------------------------------------

static int CmdFormat(int Argc, char **Argv)
{
    if (Argc < 3)
        Die("format IMAGE (--data PLAIN | --size BYTES) [options]");
    const char *Image = Argv[2], *Data = NULL, *Label = "", *CodeOut = NULL, *RecPub = NULL;
    uint64_t Size = 0;
    uint32_t Sector = 512, Flags = 0;
    bool TwoFactor = false;
    CRVOL_KDF_PARAMS P = { 0 };
    CREDS C = { 0 };
    for (int i = 3; i < Argc; i++) {
        if (ParseCredential(Argc, Argv, &i, &C))
            continue;
        if (!strcmp(Argv[i], "--data") && i + 1 < Argc)
            Data = Argv[++i];
        else if (!strcmp(Argv[i], "--size") && i + 1 < Argc)
            Size = strtoull(Argv[++i], NULL, 0);
        else if (!strcmp(Argv[i], "--sector") && i + 1 < Argc)
            Sector = (uint32_t)strtoul(Argv[++i], NULL, 0);
        else if (!strcmp(Argv[i], "--label") && i + 1 < Argc)
            Label = Argv[++i];
        else if (!strcmp(Argv[i], "--boot"))
            Flags |= ONOVOL_FLAG_BOOT_VOLUME;
        else if (!strcmp(Argv[i], "--two-factor"))
            TwoFactor = true;
        else if (!strcmp(Argv[i], "--argon2") && i + 1 < Argc) {
            if (sscanf(Argv[++i], "%u,%u,%u", &P.MemoryKiB, &P.Iterations, &P.Lanes) != 3)
                Die("--argon2 KIB,ITERATIONS,LANES");
        } else if (!strcmp(Argv[i], "--recovery-code-out") && i + 1 < Argc)
            CodeOut = Argv[++i];
        else if (!strcmp(Argv[i], "--recovery-public") && i + 1 < Argc)
            RecPub = Argv[++i];
        else
            Die("format: unknown option %s", Argv[i]);
    }
    if (!C.Passphrase && !C.HaveKeyFile)
        Die("format needs a passphrase or a key file");
    if (C.RecoverySk)
        Die("format: use --recovery-code-out or --recovery-public to add a recovery slot");
    FILE *Plain = NULL;
    if (Data) {
        struct stat St;
        if (stat(Data, &St))
            Die("%s: %s", Data, strerror(errno));
        Size = (uint64_t)St.st_size;
        Plain = fopen(Data, "rb");
    }
    if (!Size)
        Die("format needs --data or --size");
    uint64_t DataSize = (Size + Sector - 1) / Sector * Sector;

    uint8_t *Copy = calloc(1, ONOVOL_HEADER_SIZE), Master[64];
    CRVOL_STATUS St = CrVolCreateHeader(Copy, Sector, ONOVOL_DEFAULT_DATA_OFFSET, DataSize, Label,
                                        (uint64_t)time(NULL), Flags, Master);
    if (St != CRVOL_OK)
        Die("header: %s", CrVolStatusText(St));
    AddSecretSlot(Copy, Master, &C, &P, TwoFactor);
    if (CodeOut)
        AddRecoveryFromCode(Copy, Master, CodeOut);
    if (RecPub)
        AddRecoveryFromPublic(Copy, Master, RecPub);
    if (CrVolSeal(Copy, Master) != CRVOL_OK)
        Die("seal failed");

    FILE *F = fopen(Image, "w+b");
    if (!F)
        Die("%s: %s", Image, strerror(errno));
    uint8_t Zero[4096] = { 0 };
    for (uint64_t o = 0; o < ONOVOL_DEFAULT_DATA_OFFSET; o += sizeof(Zero))
        fwrite(Zero, 1, sizeof(Zero), F);
    WriteHeaderCopies(F, Copy);
    ONOVOL_HEADER H;
    HeaderOf(Copy, &H);
    CryptData(F, &H, Master, Plain, true, Size);
    if (fclose(F))
        Die("%s: %s", Image, strerror(errno));
    if (Plain)
        fclose(Plain);
    CrZeroize(Master, sizeof(Master));
    if (!CodeOut && !RecPub)
        fprintf(stderr, "onovol: WARNING: no recovery slot. Without a TPM there is no other way back in:\n"
                        "        a forgotten passphrase or a lost key file means the data is lost.\n"
                        "        Add one with: onovol add-slot %s <credential> --new-recovery-code-out FILE\n",
                Image);
    printf("onovol: %s: %llu bytes of XTS-AES-256 data at offset %u\n", Image, (unsigned long long)DataSize,
           ONOVOL_DEFAULT_DATA_OFFSET);
    FreeCreds(&C);
    free(Copy);
    return 0;
}

static const char *SlotName(int Type)
{
    switch (Type) {
    case ONOVOL_SLOT_PASSPHRASE: return "passphrase (Argon2id)";
    case ONOVOL_SLOT_KEYFILE: return "key file";
    case ONOVOL_SLOT_PASSPHRASE_KEYFILE: return "passphrase + key file (Argon2id)";
    case ONOVOL_SLOT_RECOVERY_KEM: return "recovery key (X25519MLKEM1024)";
    default: return "?";
    }
}

static int CmdInfo(int Argc, char **Argv)
{
    if (Argc != 3)
        Die("info IMAGE");
    FILE *F = fopen(Argv[2], "rb");
    if (!F)
        Die("%s: %s", Argv[2], strerror(errno));
    uint8_t *A = ReadArea(F);
    for (int c = 0; c < 2; c++) {
        const uint8_t *Copy = A + c * ONOVOL_HEADER_SIZE;
        CRVOL_STATUS St = CrVolCheckHeader(Copy, ONOVOL_HEADER_SIZE);
        printf("header copy %d: %s\n", c, St == CRVOL_OK ? "well-formed (authenticated at unlock)"
                                                        : CrVolStatusText(St));
        if (St != CRVOL_OK || c)
            continue;
        ONOVOL_HEADER H;
        HeaderOf(Copy, &H);
        printf("  label        %.32s\n  volume id    ", H.Label);
        for (int i = 0; i < 16; i++)
            printf("%02x", H.VolumeId[i]);
        printf("\n  cipher       XTS-AES-256, %u-byte sectors\n  data         %llu bytes at offset %llu\n"
               "  flags        %s\n  generation   %llu\n",
               H.SectorSize, (unsigned long long)H.DataSize, (unsigned long long)H.DataOffset,
               H.Flags & ONOVOL_FLAG_BOOT_VOLUME ? "boot volume" : "-", (unsigned long long)H.Generation);
        printf("  minimum SVN  loader %u, kernel %u, driver %u (anti-rollback)\n", H.MinLoaderSvn, H.MinKernelSvn,
               H.MinDriverSvn);
        for (int i = 0; i < ONOVOL_MAX_SLOTS; i++) {
            ONOVOL_SLOT S;
            memcpy(&S, Copy + ONOVOL_SLOT_AREA_OFFSET + (size_t)i * ONOVOL_SLOT_SIZE, sizeof(S));
            if (S.Type == ONOVOL_SLOT_EMPTY)
                continue;
            printf("  slot %d       %s", i, SlotName(S.Type));
            if (S.KdfAlg == ONO_ALG_ARGON2ID)
                printf(", m=%u KiB t=%u p=%u", S.MemoryKiB, S.Iterations, S.Lanes);
            printf("\n");
        }
    }
    free(A);
    fclose(F);
    return 0;
}

static int CmdUnlock(int Argc, char **Argv)
{
    if (Argc < 3)
        Die("unlock IMAGE CREDENTIALS [--decrypt-to PLAIN]");
    CREDS C = { 0 };
    const char *Out = NULL;
    for (int i = 3; i < Argc; i++) {
        if (ParseCredential(Argc, Argv, &i, &C))
            continue;
        if (!strcmp(Argv[i], "--decrypt-to") && i + 1 < Argc)
            Out = Argv[++i];
        else
            Die("unlock: unknown option %s", Argv[i]);
    }
    FILE *F = fopen(Argv[2], "rb");
    if (!F)
        Die("%s: %s", Argv[2], strerror(errno));
    uint8_t *A = ReadArea(F), Master[64];
    int Copy, Slot;
    Unlock(A, &C, Master, &Copy, &Slot);
    printf("onovol: unlocked with slot %d (%s header copy)\n", Slot, Copy ? "backup" : "primary");
    if (Out) {
        ONOVOL_HEADER H;
        HeaderOf(A + Copy * ONOVOL_HEADER_SIZE, &H);
        FILE *P = fopen(Out, "wb");
        if (!P)
            Die("%s: %s", Out, strerror(errno));
        CryptData(F, &H, Master, P, false, H.DataSize);
        fclose(P);
    }
    CrZeroize(Master, sizeof(Master));
    FreeCreds(&C);
    free(A);
    fclose(F);
    return 0;
}

static int CmdAddSlot(int Argc, char **Argv)
{
    if (Argc < 3)
        Die("add-slot IMAGE CREDENTIALS NEW-CREDENTIAL");
    CREDS C = { 0 }, New = { 0 };
    const char *CodeOut = NULL, *RecPub = NULL;
    bool TwoFactor = false;
    CRVOL_KDF_PARAMS P = { 0 };
    for (int i = 3; i < Argc; i++) {
        if (ParseCredential(Argc, Argv, &i, &C))
            continue;
        if (!strcmp(Argv[i], "--new-passphrase-file") && i + 1 < Argc)
            New.Passphrase = PassphraseFromFile(Argv[++i], &New.PassphraseLength);
        else if (!strcmp(Argv[i], "--new-passphrase-prompt"))
            New.Passphrase = Prompt("New passphrase", &New.PassphraseLength);
        else if (!strcmp(Argv[i], "--new-keyfile") && i + 1 < Argc) {
            LoadKeyFile(Argv[++i], New.KeyFileDigest);
            New.HaveKeyFile = true;
        } else if (!strcmp(Argv[i], "--two-factor"))
            TwoFactor = true;
        else if (!strcmp(Argv[i], "--argon2") && i + 1 < Argc) {
            if (sscanf(Argv[++i], "%u,%u,%u", &P.MemoryKiB, &P.Iterations, &P.Lanes) != 3)
                Die("--argon2 KIB,ITERATIONS,LANES");
        } else if (!strcmp(Argv[i], "--new-recovery-code-out") && i + 1 < Argc)
            CodeOut = Argv[++i];
        else if (!strcmp(Argv[i], "--new-recovery-public") && i + 1 < Argc)
            RecPub = Argv[++i];
        else
            Die("add-slot: unknown option %s", Argv[i]);
    }
    if (!New.Passphrase && !New.HaveKeyFile && !CodeOut && !RecPub)
        Die("add-slot: no new credential");
    FILE *F = fopen(Argv[2], "r+b");
    if (!F)
        Die("%s: %s", Argv[2], strerror(errno));
    uint8_t *A = ReadArea(F), Master[64];
    int Copy, Slot;
    Unlock(A, &C, Master, &Copy, &Slot);
    uint8_t *Hdr = A + Copy * ONOVOL_HEADER_SIZE;
    if (New.Passphrase || New.HaveKeyFile)
        AddSecretSlot(Hdr, Master, &New, &P, TwoFactor);
    if (CodeOut)
        AddRecoveryFromCode(Hdr, Master, CodeOut);
    if (RecPub)
        AddRecoveryFromPublic(Hdr, Master, RecPub);
    if (CrVolSeal(Hdr, Master) != CRVOL_OK)
        Die("seal failed");
    WriteHeaderCopies(F, Hdr);
    CrZeroize(Master, sizeof(Master));
    FreeCreds(&C);
    FreeCreds(&New);
    free(A);
    fclose(F);
    printf("onovol: key slot added\n");
    return 0;
}

static int CmdRemoveSlot(int Argc, char **Argv)
{
    if (Argc < 4)
        Die("remove-slot IMAGE N CREDENTIALS");
    int Victim = atoi(Argv[3]);
    CREDS C = { 0 };
    for (int i = 4; i < Argc; i++)
        if (!ParseCredential(Argc, Argv, &i, &C))
            Die("remove-slot: unknown option %s", Argv[i]);
    FILE *F = fopen(Argv[2], "r+b");
    if (!F)
        Die("%s: %s", Argv[2], strerror(errno));
    uint8_t *A = ReadArea(F), Master[64];
    int Copy, Slot;
    Unlock(A, &C, Master, &Copy, &Slot);
    uint8_t *Hdr = A + Copy * ONOVOL_HEADER_SIZE;
    int Used = 0;
    for (int i = 0; i < ONOVOL_MAX_SLOTS; i++) {
        uint16_t T;
        memcpy(&T, Hdr + ONOVOL_SLOT_AREA_OFFSET + (size_t)i * ONOVOL_SLOT_SIZE, 2);
        Used += T != ONOVOL_SLOT_EMPTY;
    }
    if (Used <= 1)
        Die("refusing to remove the last key slot");
    if (CrVolRemoveSlot(Hdr, Victim) != CRVOL_OK || CrVolSeal(Hdr, Master) != CRVOL_OK)
        Die("cannot remove slot %d", Victim);
    WriteHeaderCopies(F, Hdr);
    CrZeroize(Master, sizeof(Master));
    FreeCreds(&C);
    free(A);
    fclose(F);
    printf("onovol: slot %d removed\n", Victim);
    return 0;
}

static int CmdKeyFile(int Argc, char **Argv)
{
    if (Argc != 3)
        Die("keyfile FILE");
    uint8_t K[64];
    if (CrRandomBytes(K, sizeof(K)) != CR_OK)
        Die("no entropy");
    WriteSecretFile(Argv[2], K, sizeof(K));
    CrZeroize(K, sizeof(K));
    return 0;
}

static int CmdRecoveryKeygen(int Argc, char **Argv)
{
    if (Argc != 4)
        Die("recovery-keygen CODE.txt PUBLIC.pub");
    uint8_t Seed[32];
    char Code[ONOVOL_RECOVERY_CODE_CHARS + 2];
    uint8_t *Pk = malloc(CRVOL_RECOVERY_PUBLIC_KEY_SIZE), *Sk = malloc(CRVOL_RECOVERY_SECRET_KEY_SIZE);
    if (CrRandomBytes(Seed, sizeof(Seed)) != CR_OK || CrVolRecoveryKeyPair(Seed, Pk, Sk) != CR_OK)
        Die("key generation failed");
    CrVolRecoveryEncode(Seed, Code);
    strcat(Code, "\n");
    WriteSecretFile(Argv[2], Code, strlen(Code));
    FILE *F = fopen(Argv[3], "wb");
    if (!F || fwrite(Pk, 1, CRVOL_RECOVERY_PUBLIC_KEY_SIZE, F) != CRVOL_RECOVERY_PUBLIC_KEY_SIZE || fclose(F))
        Die("%s: %s", Argv[3], strerror(errno));
    CrZeroize(Seed, sizeof(Seed));
    CrZeroize(Code, sizeof(Code));
    WipeFree(Sk, CRVOL_RECOVERY_SECRET_KEY_SIZE);
    free(Pk);
    return 0;
}

int main(int Argc, char **Argv)
{
    if (Argc < 2)
        Die("usage: onovol keyfile|recovery-keygen|format|info|unlock|add-slot|remove-slot ... (see tools/onovol/onovol.c)");
    if (!strcmp(Argv[1], "format"))
        return CmdFormat(Argc, Argv);
    if (!strcmp(Argv[1], "info"))
        return CmdInfo(Argc, Argv);
    if (!strcmp(Argv[1], "unlock"))
        return CmdUnlock(Argc, Argv);
    if (!strcmp(Argv[1], "add-slot"))
        return CmdAddSlot(Argc, Argv);
    if (!strcmp(Argv[1], "remove-slot"))
        return CmdRemoveSlot(Argc, Argv);
    if (!strcmp(Argv[1], "keyfile"))
        return CmdKeyFile(Argc, Argv);
    if (!strcmp(Argv[1], "recovery-keygen"))
        return CmdRecoveryKeygen(Argc, Argv);
    Die("unknown command %s", Argv[1]);
}
