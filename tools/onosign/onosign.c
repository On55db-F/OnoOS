// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onosign: host tool that creates OnoOS signing keys and signs PE32+ images
// (format in include/onoos/imagesig.h, docs/CODE-INTEGRITY.md). It reuses
// the kernel's own SHA-2, Ed25519 and verification sources, so what it
// writes is exactly what the loader and the kernel check.
//
//   onosign keygen SECRET.key PUBLIC.pub
//   onosign pubkey SECRET.key PUBLIC.pub
//   onosign trust-header OUT.h [PUBLIC.pub...] [--test PUBLIC.pub...]
//   onosign sign --key SECRET.key --usage kernel|driver[,..] [--time SECONDS] IN [OUT]
//   onosign verify --pub PUBLIC.pub --usage kernel|driver FILE
//   onosign digest FILE
//
// Secret keys are 32 random bytes (RFC 8032 seed) stored as hex in a file
// readable only by its owner. NEVER commit a secret key: CI builds generate a
// throw-away test key in the build tree.

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <onoos/imgverify.h>

static const char SecretTag[] = "onosign-ed25519-secret-v1";
static const char PublicTag[] = "onosign-ed25519-public-v1";

static void Die(const char *Fmt, const char *Arg)
{
    fprintf(stderr, "onosign: ");
    fprintf(stderr, Fmt, Arg);
    fprintf(stderr, "\n");
    exit(1);
}

static void Wipe(void *P, size_t N)
{
    volatile unsigned char *V = P;
    while (N--)
        *V++ = 0;
}

static unsigned char *ReadAll(const char *Path, size_t *Size, size_t Extra)
{
    FILE *F = fopen(Path, "rb");
    if (!F)
        Die("cannot open %s", Path);
    if (fseek(F, 0, SEEK_END) != 0)
        Die("cannot seek %s", Path);
    long Len = ftell(F);
    if (Len < 0 || (unsigned long)Len > 0x7FFFFFFFul)
        Die("bad file size: %s", Path);
    rewind(F);
    unsigned char *Buf = calloc(1, (size_t)Len + Extra + 1);
    if (!Buf || fread(Buf, 1, (size_t)Len, F) != (size_t)Len)
        Die("cannot read %s", Path);
    fclose(F);
    *Size = (size_t)Len;
    return Buf;
}

static void WriteAll(const char *Path, const void *Data, size_t Size, mode_t Mode)
{
    char Tmp[4096];
    snprintf(Tmp, sizeof(Tmp), "%s.tmp%ld", Path, (long)getpid());
    int Fd = open(Tmp, O_WRONLY | O_CREAT | O_TRUNC, Mode);
    if (Fd < 0)
        Die("cannot create %s", Tmp);
    const unsigned char *P = Data;
    while (Size) {
        ssize_t N = write(Fd, P, Size);
        if (N <= 0)
            Die("cannot write %s", Tmp);
        P += N;
        Size -= (size_t)N;
    }
    if (fsync(Fd) != 0 || close(Fd) != 0 || rename(Tmp, Path) != 0)
        Die("cannot finish writing %s", Path);
}

static void ReadKeyFile(const char *Path, const char *Tag, unsigned char Out[32])
{
    size_t Size;
    char *Text = (char *)ReadAll(Path, &Size, 0);
    size_t TagLen = strlen(Tag);
    if (Size < TagLen + 1 + 64 || strncmp(Text, Tag, TagLen) != 0 || Text[TagLen] != ' ')
        Die("%s is not the expected key file", Path);
    for (int i = 0; i < 32; i++) {
        unsigned V;
        if (sscanf(Text + TagLen + 1 + 2 * i, "%2x", &V) != 1)
            Die("bad hex in %s", Path);
        Out[i] = (unsigned char)V;
    }
    Wipe(Text, Size);
    free(Text);
}

static void WriteKeyFile(const char *Path, const char *Tag, const unsigned char Key[32], mode_t Mode)
{
    char Text[128];
    int N = snprintf(Text, sizeof(Text), "%s ", Tag);
    for (int i = 0; i < 32; i++)
        N += snprintf(Text + N, sizeof(Text) - (size_t)N, "%02x", Key[i]);
    N += snprintf(Text + N, sizeof(Text) - (size_t)N, "\n");
    WriteAll(Path, Text, (size_t)N, Mode);
    Wipe(Text, sizeof(Text));
}

static uint32_t ParseUsage(const char *S)
{
    uint32_t U = 0;
    char Buf[64];
    snprintf(Buf, sizeof(Buf), "%s", S);
    for (char *Tok = strtok(Buf, ","); Tok; Tok = strtok(NULL, ",")) {
        if (!strcmp(Tok, "kernel"))
            U |= ONOSIG_USAGE_KERNEL;
        else if (!strcmp(Tok, "driver"))
            U |= ONOSIG_USAGE_DRIVER;
        else
            Die("unknown usage: %s (kernel, driver)", Tok);
    }
    return U;
}

static void Put16(unsigned char *P, uint16_t V) { P[0] = (unsigned char)V; P[1] = (unsigned char)(V >> 8); }
static void Put32(unsigned char *P, uint32_t V) { Put16(P, (uint16_t)V); Put16(P + 2, (uint16_t)(V >> 16)); }
static void Put64(unsigned char *P, uint64_t V) { Put32(P, (uint32_t)V); Put32(P + 4, (uint32_t)(V >> 32)); }
static uint32_t Get32(const unsigned char *P) { return P[0] | (P[1] << 8) | (P[2] << 16) | ((uint32_t)P[3] << 24); }

static int CmdKeygen(const char *SecretPath, const char *PublicPath)
{
    unsigned char Seed[32], Pub[32];
    int Fd = open("/dev/urandom", O_RDONLY);
    if (Fd < 0 || read(Fd, Seed, sizeof(Seed)) != (ssize_t)sizeof(Seed))
        Die("cannot read %s", "/dev/urandom");
    close(Fd);
    RtlEd25519PublicKey(Seed, Pub);
    WriteKeyFile(SecretPath, SecretTag, Seed, 0600);
    WriteKeyFile(PublicPath, PublicTag, Pub, 0644);
    Wipe(Seed, sizeof(Seed));
    return 0;
}

static int CmdPubkey(const char *SecretPath, const char *PublicPath)
{
    unsigned char Seed[32], Pub[32];
    ReadKeyFile(SecretPath, SecretTag, Seed);
    RtlEd25519PublicKey(Seed, Pub);
    Wipe(Seed, sizeof(Seed));
    WriteKeyFile(PublicPath, PublicTag, Pub, 0644);
    return 0;
}

static int CmdTrustHeader(int Argc, char **Argv)
{
    // Argv[0] = output, then public key files; keys after --test are test keys.
    if (Argc < 2)
        Die("%s", "usage: onosign trust-header OUT.h [PUBLIC.pub...] [--test PUBLIC.pub...]");
    const char *Out = Argv[0];
    int Test = 0, AnyTest = 0;
    char Text[16384];
    size_t N = 0;
    N += (size_t)snprintf(Text + N, sizeof(Text) - N,
        "// Generated by tools/onosign: keys the kernel and the loader trust.\n"
        "// Do not edit and do not commit (it lives in the build tree).\n"
        "#include <onoos/imgverify.h>\n\n"
        "static const IMGSIG_TRUSTED_KEY OnoTrustedKeys[] = {\n");
    int Count = 0;
    for (int i = 1; i < Argc; i++) {
        if (!strcmp(Argv[i], "--test")) {
            Test = 1;
            continue;
        }
        unsigned char Pub[32], Id[16];
        ReadKeyFile(Argv[i], PublicTag, Pub);
        RtlImageKeyId(Pub, Id);
        const char *Base = strrchr(Argv[i], '/');
        Base = Base ? Base + 1 : Argv[i];
        N += (size_t)snprintf(Text + N, sizeof(Text) - N, "    { \"%s (", Base);
        for (int b = 0; b < 8; b++)
            N += (size_t)snprintf(Text + N, sizeof(Text) - N, "%02x", Id[b]);
        N += (size_t)snprintf(Text + N, sizeof(Text) - N, ")\",\n      {");
        for (int b = 0; b < 32; b++)
            N += (size_t)snprintf(Text + N, sizeof(Text) - N, "%s0x%02x", b ? ", " : " ", Pub[b]);
        N += (size_t)snprintf(Text + N, sizeof(Text) - N, " },\n      ONOSIG_USAGE_ALL, %s },\n",
                              Test ? "IMGSIG_KEY_TEST" : "0");
        AnyTest |= Test;
        Count++;
        if (N > sizeof(Text) - 512)
            Die("%s", "too many keys");
    }
    if (!Count)
        Die("%s", "no public key given");
    N += (size_t)snprintf(Text + N, sizeof(Text) - N, "};\n\n#define ONOOS_TEST_SIGNING %d\n", AnyTest);
    WriteAll(Out, Text, N, 0644);
    return 0;
}

static int CmdSign(const char *KeyPath, uint32_t Usage, uint64_t Time, const char *In, const char *Out)
{
    size_t Size;
    // Room for padding + one more certificate entry.
    unsigned char *F = ReadAll(In, &Size, 8 + ONOOS_IMAGE_SIGNATURE_ENTRY_SIZE);
    IMGSIG_LAYOUT L;
    if (RtlImageSignatureLayout(F, Size, &L) != IMGSIG_OK)
        Die("%s: not a PE32+ image with a well-formed certificate table", In);

    // Keep other vendors' certificates, drop earlier OnoOS signatures.
    static const unsigned char Guid[16] = { ONOOS_IMAGE_SIGNATURE_GUID_BYTES };
    unsigned char *Kept = malloc(L.CertSize + 1);
    size_t KeptLen = 0;
    if (L.CertOffset) {
        size_t Off = L.CertOffset, End = (size_t)L.CertOffset + L.CertSize;
        while (Off + 8 <= End) {
            uint32_t Len = Get32(F + Off);
            if (Len < 8 || Len > End - Off)
                Die("%s: bad certificate table", In);
            uint32_t Padded = (Len + 7u) & ~7u;
            if (Padded > End - Off)
                Padded = (uint32_t)(End - Off);
            int Ours = Len >= 24 && F[Off + 6] == (WIN_CERT_TYPE_EFI_GUID & 0xFF) &&
                       F[Off + 7] == (WIN_CERT_TYPE_EFI_GUID >> 8) && !memcmp(F + Off + 8, Guid, 16);
            if (!Ours) {
                memcpy(Kept + KeptLen, F + Off, Padded);
                KeptLen += Padded;
            }
            Off += Padded;
        }
        Size = L.CertOffset;           // cut the old table
    }
    while (Size & 7)
        F[Size++] = 0;                 // the padding is part of the signed bytes
    Put32(F + L.SecurityDirOffset, 0);
    Put32(F + L.SecurityDirOffset + 4, 0);

    uint8_t Digest[32];
    if (RtlImageDigest(F, Size, Digest) != IMGSIG_OK)
        Die("%s: cannot hash the image", In);

    unsigned char Seed[32], Pub[32];
    ReadKeyFile(KeyPath, SecretTag, Seed);
    RtlEd25519PublicKey(Seed, Pub);

    unsigned char Entry[ONOOS_IMAGE_SIGNATURE_ENTRY_SIZE];
    memset(Entry, 0, sizeof(Entry));
    Put32(Entry, (uint32_t)sizeof(Entry));
    Put16(Entry + 4, WIN_CERT_REVISION_2_0);
    Put16(Entry + 6, WIN_CERT_TYPE_EFI_GUID);
    memcpy(Entry + 8, Guid, 16);
    unsigned char *S = Entry + 24;
    memcpy(S, ONOOS_IMAGE_SIGNATURE_MAGIC, 8);
    Put32(S + 8, ONOOS_IMAGE_SIGNATURE_VERSION);
    Put32(S + 12, Usage);
    RtlImageKeyId(Pub, S + 16);
    memcpy(S + 32, Digest, 32);
    Put64(S + 64, Time);
    RtlEd25519Sign(Seed, S, ONOOS_IMAGE_SIGNATURE_SIGNED_SIZE, S + ONOOS_IMAGE_SIGNATURE_SIGNED_SIZE);
    Wipe(Seed, sizeof(Seed));

    // New table: kept entries, then ours.
    unsigned char *Result = malloc(Size + KeptLen + sizeof(Entry));
    memcpy(Result, F, Size);
    memcpy(Result + Size, Kept, KeptLen);
    memcpy(Result + Size + KeptLen, Entry, sizeof(Entry));
    Put32(Result + L.SecurityDirOffset, (uint32_t)Size);
    Put32(Result + L.SecurityDirOffset + 4, (uint32_t)(KeptLen + sizeof(Entry)));
    size_t Total = Size + KeptLen + sizeof(Entry);

    // Self-check with the verifier the kernel uses.
    IMGSIG_TRUSTED_KEY Key = { "signer", { 0 }, ONOSIG_USAGE_ALL, 0 };
    memcpy(Key.PublicKey, Pub, 32);
    IMGSIG_RESULT R;
    for (uint32_t Bit = 1; Bit <= ONOSIG_USAGE_ALL; Bit <<= 1)
        if ((Usage & Bit) && RtlImageSignatureVerify(Result, Total, Bit, &Key, 1, NULL, 0, &R) != IMGSIG_OK)
            Die("%s: the new signature does not verify (internal error)", In);

    struct stat St;
    mode_t Mode = stat(In, &St) == 0 ? (St.st_mode & 0777) : 0644;
    WriteAll(Out ? Out : In, Result, Total, Mode);
    free(Result);
    free(Kept);
    free(F);
    return 0;
}

static int CmdVerify(const char *PubPath, uint32_t Usage, const char *Path)
{
    size_t Size;
    unsigned char *F = ReadAll(Path, &Size, 0);
    IMGSIG_TRUSTED_KEY Key = { "key", { 0 }, ONOSIG_USAGE_ALL, 0 };
    ReadKeyFile(PubPath, PublicTag, Key.PublicKey);
    IMGSIG_RESULT R;
    IMGSIG_STATUS S = RtlImageSignatureVerify(F, Size, Usage, &Key, 1, NULL, 0, &R);
    printf("%s: %s\n", Path, RtlImageSignatureStatusText(S));
    free(F);
    return S == IMGSIG_OK ? 0 : 1;
}

static int CmdDigest(const char *Path)
{
    size_t Size;
    unsigned char *F = ReadAll(Path, &Size, 0);
    uint8_t D[32];
    if (RtlImageDigest(F, Size, D) != IMGSIG_OK)
        Die("%s: not a PE32+ image", Path);
    for (int i = 0; i < 32; i++)
        printf("%02x", D[i]);
    printf("  %s\n", Path);
    free(F);
    return 0;
}

static void Usage(void)
{
    fprintf(stderr,
        "usage: onosign keygen SECRET.key PUBLIC.pub\n"
        "       onosign pubkey SECRET.key PUBLIC.pub\n"
        "       onosign trust-header OUT.h [PUBLIC.pub...] [--test PUBLIC.pub...]\n"
        "       onosign sign --key SECRET.key --usage kernel|driver[,...] [--time SECONDS] IN [OUT]\n"
        "       onosign verify --pub PUBLIC.pub --usage kernel|driver FILE\n"
        "       onosign digest FILE\n");
    exit(2);
}

int main(int Argc, char **Argv)
{
    if (Argc < 2)
        Usage();
    const char *Cmd = Argv[1];
    if (!strcmp(Cmd, "keygen") && Argc == 4)
        return CmdKeygen(Argv[2], Argv[3]);
    if (!strcmp(Cmd, "pubkey") && Argc == 4)
        return CmdPubkey(Argv[2], Argv[3]);
    if (!strcmp(Cmd, "trust-header"))
        return CmdTrustHeader(Argc - 2, Argv + 2);
    if (!strcmp(Cmd, "digest") && Argc == 3)
        return CmdDigest(Argv[2]);

    const char *Key = NULL, *Pub = NULL, *Files[2] = { NULL, NULL };
    uint32_t Use = 0;
    int NFiles = 0;
    uint64_t Time = 0;
    const char *Epoch = getenv("SOURCE_DATE_EPOCH");
    Time = Epoch ? strtoull(Epoch, NULL, 10) : (uint64_t)time(NULL);
    for (int i = 2; i < Argc; i++) {
        if (!strcmp(Argv[i], "--key") && i + 1 < Argc)
            Key = Argv[++i];
        else if (!strcmp(Argv[i], "--pub") && i + 1 < Argc)
            Pub = Argv[++i];
        else if (!strcmp(Argv[i], "--usage") && i + 1 < Argc)
            Use = ParseUsage(Argv[++i]);
        else if (!strcmp(Argv[i], "--time") && i + 1 < Argc)
            Time = strtoull(Argv[++i], NULL, 10);
        else if (Argv[i][0] != '-' && NFiles < 2)
            Files[NFiles++] = Argv[i];
        else
            Usage();
    }
    if (!strcmp(Cmd, "sign") && Key && Use && NFiles >= 1)
        return CmdSign(Key, Use, Time, Files[0], Files[1]);
    if (!strcmp(Cmd, "verify") && Pub && Use && NFiles == 1)
        return CmdVerify(Pub, Use, Files[0]);
    Usage();
    return 2;
}
