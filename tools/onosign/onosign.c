// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onosign: host tool that creates OnoOS signers and signs PE32+ images with
// hybrid signatures (format in include/onoos/imagesig.h, docs/CODE-INTEGRITY.md).
// It uses the kernel's own crypto provider and verifier, so what it writes is
// exactly what the shim, the loader and the kernel check.
//
//   onosign keygen [--algs ed25519,ml-dsa-65] SECRET.key PUBLIC.pub
//   onosign pubkey SECRET.key PUBLIC.pub
//   onosign trust-header OUT.h [PUBLIC.pub...] [--test PUBLIC.pub...]
//   onosign sign --key SECRET.key --usage kernel|driver|bootloader[,..] [--time SECONDS] [--svn N]
//                [--only ALG] IN [OUT]
//   onosign verify --pub PUBLIC.pub --usage kernel|driver|bootloader FILE
//   onosign digest FILE
//
// A signer is a set of keys of different algorithms; the default is Ed25519 +
// ML-DSA-65, and every key signs. A secret key file holds one 32-byte seed per
// algorithm, as hex, readable only by its owner. NEVER commit a secret key:
// CI builds generate a throw-away test signer in the build tree.
//
// --only ALG signs with that one key of the signer (tests only: the verifier
// must refuse such an incomplete signature).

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

static const char SecretTag[] = "onosign-signer-secret-v2";
static const char PublicTag[] = "onosign-signer-public-v2";
static const char Context[] = ONOOS_IMAGE_SIGNATURE_CONTEXT;

#define MAX_KEYS 4

static const struct { const char *Name; uint16_t Alg; bool PostQuantum; } AlgNames[] = {
    { "ed25519", ONO_ALG_ED25519, false },
    { "ml-dsa-65", ONO_ALG_ML_DSA_65, true },
    { "ml-dsa-87", ONO_ALG_ML_DSA_87, true },
};

typedef struct {
    uint16_t Alg;
    uint8_t Seed[32];
    uint8_t *Public;
    uint32_t PublicSize;
    uint8_t *Secret;          // expanded secret key (ML-DSA), or the seed (Ed25519)
    uint32_t SecretSize;
} KEY;

typedef struct {
    uint32_t Count;
    KEY Keys[MAX_KEYS];
} SIGNER;

static void Die(const char *Fmt, const char *Arg)
{
    fprintf(stderr, "onosign: ");
    fprintf(stderr, Fmt, Arg);
    fprintf(stderr, "\n");
    exit(1);
}

static const char *AlgName(uint16_t Alg)
{
    for (size_t i = 0; i < sizeof(AlgNames) / sizeof(AlgNames[0]); i++)
        if (AlgNames[i].Alg == Alg)
            return AlgNames[i].Name;
    return "?";
}

static uint16_t AlgByName(const char *Name)
{
    for (size_t i = 0; i < sizeof(AlgNames) / sizeof(AlgNames[0]); i++)
        if (!strcmp(AlgNames[i].Name, Name))
            return AlgNames[i].Alg;
    Die("unknown signature algorithm: %s (ed25519, ml-dsa-65, ml-dsa-87)", Name);
    return 0;
}

static bool IsPostQuantum(uint16_t Alg)
{
    for (size_t i = 0; i < sizeof(AlgNames) / sizeof(AlgNames[0]); i++)
        if (AlgNames[i].Alg == Alg)
            return AlgNames[i].PostQuantum;
    return false;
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

static FILE *CreateTemp(const char *Path, char *Tmp, size_t TmpSize, mode_t Mode)
{
    snprintf(Tmp, TmpSize, "%s.tmp%ld", Path, (long)getpid());
    int Fd = open(Tmp, O_WRONLY | O_CREAT | O_TRUNC, Mode);
    if (Fd < 0)
        Die("cannot create %s", Tmp);
    FILE *F = fdopen(Fd, "wb");
    if (!F)
        Die("cannot create %s", Tmp);
    return F;
}

static void FinishTemp(FILE *F, const char *Tmp, const char *Path)
{
    if (fflush(F) != 0 || fsync(fileno(F)) != 0 || fclose(F) != 0 || rename(Tmp, Path) != 0)
        Die("cannot finish writing %s", Path);
}

static void WriteAll(const char *Path, const void *Data, size_t Size, mode_t Mode)
{
    char Tmp[4096];
    FILE *F = CreateTemp(Path, Tmp, sizeof(Tmp), Mode);
    if (fwrite(Data, 1, Size, F) != Size)
        Die("cannot write %s", Tmp);
    FinishTemp(F, Tmp, Path);
}

static void ParseHex(const char *Text, size_t TextLen, uint8_t *Out, size_t N, const char *Path)
{
    if (TextLen != 2 * N)
        Die("bad key length in %s", Path);
    for (size_t i = 0; i < N; i++) {
        unsigned V;
        if (sscanf(Text + 2 * i, "%2x", &V) != 1)
            Die("bad hex in %s", Path);
        Out[i] = (uint8_t)V;
    }
}

static void FreeSigner(SIGNER *S)
{
    for (uint32_t i = 0; i < S->Count; i++) {
        CrFree(S->Keys[i].Public, S->Keys[i].PublicSize);
        CrFree(S->Keys[i].Secret, S->Keys[i].SecretSize);
    }
    CrZeroize(S, sizeof(*S));
}

static void AddKey(SIGNER *S, uint16_t Alg, const char *Path)
{
    if (S->Count == MAX_KEYS)
        Die("too many keys in %s", Path);
    for (uint32_t i = 0; i < S->Count; i++)
        if (S->Keys[i].Alg == Alg)
            Die("the same algorithm twice in %s", Path);
    const CR_ALG_INFO *I = CrGetAlgorithmInfo(Alg);
    KEY *K = &S->Keys[S->Count++];
    K->Alg = Alg;
    K->PublicSize = I->PublicKeySize;
    K->SecretSize = I->SecretKeySize;
    K->Public = CrAllocate(K->PublicSize);
    K->Secret = CrAllocate(K->SecretSize);
    if (!K->Public || !K->Secret)
        Die("%s", "out of memory");
}

// Reads a signer file: "TAG\n" then "alg hex\n" lines. Secret files hold
// seeds (and get expanded), public files hold public keys.
static void ReadSigner(const char *Path, bool Secret, SIGNER *S)
{
    memset(S, 0, sizeof(*S));
    size_t Size;
    char *Text = (char *)ReadAll(Path, &Size, 0);
    const char *Tag = Secret ? SecretTag : PublicTag;
    size_t TagLen = strlen(Tag);
    if (Size < TagLen + 1 || strncmp(Text, Tag, TagLen) != 0 || Text[TagLen] != '\n')
        Die("%s is not the expected onosign v2 key file", Path);
    char *Line = Text + TagLen + 1;
    while (*Line) {
        char *Nl = strchr(Line, '\n');
        if (!Nl)
            Die("%s: missing newline at the end", Path);
        *Nl = 0;
        char *Sp = strchr(Line, ' ');
        if (!Sp)
            Die("%s: bad line", Path);
        *Sp = 0;
        uint16_t Alg = AlgByName(Line);
        AddKey(S, Alg, Path);
        KEY *K = &S->Keys[S->Count - 1];
        if (Secret) {
            ParseHex(Sp + 1, strlen(Sp + 1), K->Seed, 32, Path);
            if (CrSignatureKeyPairFromSeed(Alg, K->Seed, K->Public, K->PublicSize, K->Secret, K->SecretSize) != CR_OK)
                Die("%s: key expansion failed", Path);
        } else {
            ParseHex(Sp + 1, strlen(Sp + 1), K->Public, K->PublicSize, Path);
        }
        Line = Nl + 1;
    }
    CrZeroize(Text, Size);
    free(Text);
    if (!S->Count)
        Die("%s: no key", Path);
}

static void WriteSigner(const char *Path, const SIGNER *S, bool Secret)
{
    char Tmp[4096];
    FILE *F = CreateTemp(Path, Tmp, sizeof(Tmp), Secret ? 0600 : 0644);
    fprintf(F, "%s\n", Secret ? SecretTag : PublicTag);
    for (uint32_t i = 0; i < S->Count; i++) {
        const KEY *K = &S->Keys[i];
        fprintf(F, "%s ", AlgName(K->Alg));
        const uint8_t *B = Secret ? K->Seed : K->Public;
        uint32_t N = Secret ? 32 : K->PublicSize;
        for (uint32_t b = 0; b < N; b++)
            fprintf(F, "%02x", B[b]);
        fprintf(F, "\n");
    }
    FinishTemp(F, Tmp, Path);
}

static void PublicKeys(const SIGNER *S, IMGSIG_PUBLIC_KEY *Out)
{
    for (uint32_t i = 0; i < S->Count; i++) {
        Out[i].Algorithm = S->Keys[i].Alg;
        Out[i].Size = (uint16_t)S->Keys[i].PublicSize;
        Out[i].PublicKey = S->Keys[i].Public;
        RtlImageKeyId(Out[i].Algorithm, Out[i].PublicKey, Out[i].Size, Out[i].KeyId);
    }
}

static uint32_t ParseUsage(const char *Text)
{
    uint32_t U = 0;
    char Buf[64];
    snprintf(Buf, sizeof(Buf), "%s", Text);
    for (char *Tok = strtok(Buf, ","); Tok; Tok = strtok(NULL, ",")) {
        if (!strcmp(Tok, "kernel"))
            U |= ONOSIG_USAGE_KERNEL;
        else if (!strcmp(Tok, "driver"))
            U |= ONOSIG_USAGE_DRIVER;
        else if (!strcmp(Tok, "bootloader"))
            U |= ONOSIG_USAGE_BOOTLOADER;
        else
            Die("unknown usage: %s (kernel, driver, bootloader)", Tok);
    }
    return U;
}

static void Put16(unsigned char *P, uint16_t V) { P[0] = (unsigned char)V; P[1] = (unsigned char)(V >> 8); }
static void Put32(unsigned char *P, uint32_t V) { Put16(P, (uint16_t)V); Put16(P + 2, (uint16_t)(V >> 16)); }
static void Put64(unsigned char *P, uint64_t V) { Put32(P, (uint32_t)V); Put32(P + 4, (uint32_t)(V >> 32)); }
static uint32_t Get32(const unsigned char *P) { return P[0] | (P[1] << 8) | (P[2] << 16) | ((uint32_t)P[3] << 24); }

static int CmdKeygen(const char *Algs, const char *SecretPath, const char *PublicPath)
{
    SIGNER S;
    memset(&S, 0, sizeof(S));
    char Buf[128];
    snprintf(Buf, sizeof(Buf), "%s", Algs);
    for (char *Tok = strtok(Buf, ","); Tok; Tok = strtok(NULL, ",")) {
        uint16_t Alg = AlgByName(Tok);
        AddKey(&S, Alg, "--algs");
        KEY *K = &S.Keys[S.Count - 1];
        if (CrRandomBytes(K->Seed, 32) != CR_OK)
            Die("%s", "no entropy");
        if (CrSignatureKeyPairFromSeed(Alg, K->Seed, K->Public, K->PublicSize, K->Secret, K->SecretSize) != CR_OK)
            Die("%s", "key generation failed");
    }
    WriteSigner(SecretPath, &S, true);
    WriteSigner(PublicPath, &S, false);
    FreeSigner(&S);
    return 0;
}

static int CmdPubkey(const char *SecretPath, const char *PublicPath)
{
    SIGNER S;
    ReadSigner(SecretPath, true, &S);
    WriteSigner(PublicPath, &S, false);
    FreeSigner(&S);
    return 0;
}

static int CmdTrustHeader(int Argc, char **Argv)
{
    // Argv[0] = output, then public key files; keys after --test are test signers.
    if (Argc < 2)
        Die("%s", "usage: onosign trust-header OUT.h [PUBLIC.pub...] [--test PUBLIC.pub...]");
    const char *Out = Argv[0];
    char Tmp[4096];
    FILE *F = CreateTemp(Out, Tmp, sizeof(Tmp), 0644);
    fprintf(F, "// Generated by tools/onosign: signers the shim, the loader and the kernel trust.\n"
               "// Do not edit and do not commit (it lives in the build tree).\n"
               "#include <onoos/imgverify.h>\n\n");
    int Test = 0, AnyTest = 0, Count = 0;
    char Entries[8192];
    size_t N = 0;
    for (int i = 1; i < Argc; i++) {
        if (!strcmp(Argv[i], "--test")) {
            Test = 1;
            continue;
        }
        SIGNER S;
        ReadSigner(Argv[i], false, &S);
        // Policy: a trusted signer is always hybrid (classical + post-quantum).
        bool Classical = false, Pq = false;
        for (uint32_t k = 0; k < S.Count; k++) {
            Pq |= IsPostQuantum(S.Keys[k].Alg);
            Classical |= !IsPostQuantum(S.Keys[k].Alg);
        }
        if (!Classical || !Pq)
            Die("%s: a trusted signer needs a classical AND a post-quantum key", Argv[i]);
        IMGSIG_PUBLIC_KEY Keys[MAX_KEYS];
        PublicKeys(&S, Keys);
        uint8_t Id[32];
        RtlImageSignerId(Keys, S.Count, Id);
        for (uint32_t k = 0; k < S.Count; k++) {
            fprintf(F, "static const uint8_t OnoSigner%dKey%u[%u] = {", Count, k, S.Keys[k].PublicSize);
            for (uint32_t b = 0; b < S.Keys[k].PublicSize; b++)
                fprintf(F, "%s0x%02x", b == 0 ? "\n    " : b % 16 ? ", " : ",\n    ", S.Keys[k].Public[b]);
            fprintf(F, "\n};\n");
        }
        fprintf(F, "static const IMGSIG_PUBLIC_KEY OnoSigner%dKeys[] = {\n", Count);
        for (uint32_t k = 0; k < S.Count; k++) {
            fprintf(F, "    { 0x%04x, %u, OnoSigner%dKey%u, {", Keys[k].Algorithm, Keys[k].Size, Count, k);
            for (int b = 0; b < 16; b++)
                fprintf(F, "%s0x%02x", b ? ", " : " ", Keys[k].KeyId[b]);
            fprintf(F, " } },   // %s\n", AlgName(Keys[k].Algorithm));
        }
        fprintf(F, "};\n\n");
        const char *Base = strrchr(Argv[i], '/');
        Base = Base ? Base + 1 : Argv[i];
        N += (size_t)snprintf(Entries + N, sizeof(Entries) - N, "    { \"%s (", Base);
        for (int b = 0; b < 8; b++)
            N += (size_t)snprintf(Entries + N, sizeof(Entries) - N, "%02x", Id[b]);
        for (uint32_t k = 0; k < S.Count; k++)
            N += (size_t)snprintf(Entries + N, sizeof(Entries) - N, "%s%s", k ? "+" : ", ", AlgName(Keys[k].Algorithm));
        N += (size_t)snprintf(Entries + N, sizeof(Entries) - N, ")\", ONOSIG_USAGE_ALL, %s,\n      {",
                              Test ? "IMGSIG_KEY_TEST" : "0");
        for (int b = 0; b < 32; b++)
            N += (size_t)snprintf(Entries + N, sizeof(Entries) - N, "%s0x%02x", b ? ", " : " ", Id[b]);
        N += (size_t)snprintf(Entries + N, sizeof(Entries) - N, " },\n      %u, OnoSigner%dKeys },\n", S.Count,
                              Count);
        if (N > sizeof(Entries) - 1024)
            Die("%s", "too many signers");
        AnyTest |= Test;
        Count++;
        FreeSigner(&S);
    }
    if (!Count)
        Die("%s", "no public key given");
    fprintf(F, "static const IMGSIG_TRUSTED_KEY OnoTrustedKeys[] = {\n%s};\n\n#define ONOOS_TEST_SIGNING %d\n",
            Entries, AnyTest);
    FinishTemp(F, Tmp, Out);
    return 0;
}

static uint32_t SecurityVersion;   // --svn

static int CmdSign(const char *KeyPath, uint32_t Usage, uint64_t Time, const char *Only, const char *In,
                   const char *Out)
{
    SIGNER Sg;
    ReadSigner(KeyPath, true, &Sg);
    IMGSIG_PUBLIC_KEY Keys[MAX_KEYS];
    PublicKeys(&Sg, Keys);

    // Records: all keys, or only the one named by --only (tests).
    uint32_t Use[MAX_KEYS], UseCount = 0;
    for (uint32_t k = 0; k < Sg.Count; k++)
        if (!Only || Sg.Keys[k].Alg == AlgByName(Only))
            Use[UseCount++] = k;
    if (!UseCount)
        Die("%s: the signer has no such key", Only);
    uint32_t EntrySize = 24 + (uint32_t)sizeof(ONOOS_IMAGE_SIGNATURE_HEADER);
    for (uint32_t r = 0; r < UseCount; r++)
        EntrySize += (24 + CrGetAlgorithmInfo(Sg.Keys[Use[r]].Alg)->OutputSize + 7) & ~7u;

    size_t Size;
    unsigned char *F = ReadAll(In, &Size, 8 + EntrySize);
    IMGSIG_LAYOUT L;
    if (RtlImageSignatureLayout(F, Size, &L) != IMGSIG_OK)
        Die("%s: not a PE32+ image with a well-formed certificate table", In);

    // Keep other vendors' certificates (Authenticode), drop earlier OnoOS signatures.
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

    unsigned char *Entry = calloc(1, EntrySize);
    Put32(Entry, EntrySize);
    Put16(Entry + 4, WIN_CERT_REVISION_2_0);
    Put16(Entry + 6, WIN_CERT_TYPE_EFI_GUID);
    memcpy(Entry + 8, Guid, 16);
    unsigned char *H = Entry + 24;
    uint32_t Total = EntrySize - 24;
    memcpy(H, ONOOS_IMAGE_SIGNATURE_MAGIC, 8);
    Put16(H + 8, (uint16_t)sizeof(ONOOS_IMAGE_SIGNATURE_HEADER));
    Put16(H + 10, ONOOS_IMAGE_SIGNATURE_VERSION);
    Put32(H + 12, Usage);
    Put16(H + 16, ONO_ALG_SHA2_512);
    Put16(H + 18, (uint16_t)UseCount);
    Put32(H + 20, Total);
    Put64(H + 24, Time);
    Put32(H + __builtin_offsetof(ONOOS_IMAGE_SIGNATURE_HEADER, SecurityVersion), SecurityVersion);
    RtlImageSignerId(Keys, Sg.Count, H + 32);
    for (uint32_t r = 0; r < UseCount; r++)
        Put16(H + 64 + 2 * r, Sg.Keys[Use[r]].Alg);
    if (RtlImageDigest(F, Size, ONO_ALG_SHA2_512, H + 96) != IMGSIG_OK)
        Die("%s: cannot hash the image", In);

    // Deterministic ML-DSA when building reproducibly (SOURCE_DATE_EPOCH).
    bool Deterministic = getenv("SOURCE_DATE_EPOCH") != NULL;
    unsigned char *Rec = H + sizeof(ONOOS_IMAGE_SIGNATURE_HEADER);
    for (uint32_t r = 0; r < UseCount; r++) {
        const KEY *K = &Sg.Keys[Use[r]];
        uint32_t SigSize = CrGetAlgorithmInfo(K->Alg)->OutputSize;
        Put16(Rec, K->Alg);
        Put32(Rec + 4, SigSize);
        memcpy(Rec + 8, Keys[Use[r]].KeyId, 16);
        if (CrSignatureSign(K->Alg, K->Secret, K->SecretSize, Context, sizeof(Context) - 1, H,
                            sizeof(ONOOS_IMAGE_SIGNATURE_HEADER), Deterministic, Rec + 24, SigSize) != CR_OK)
            Die("%s: signing failed", AlgName(K->Alg));
        Rec += (24 + SigSize + 7) & ~7u;
    }
    if ((size_t)(Rec - Entry) != EntrySize)
        Die("%s", "internal error: entry size");

    // New table: kept entries, then ours.
    unsigned char *Result = malloc(Size + KeptLen + EntrySize);
    memcpy(Result, F, Size);
    memcpy(Result + Size, Kept, KeptLen);
    memcpy(Result + Size + KeptLen, Entry, EntrySize);
    Put32(Result + L.SecurityDirOffset, (uint32_t)Size);
    Put32(Result + L.SecurityDirOffset + 4, (uint32_t)(KeptLen + EntrySize));
    size_t TotalSize = Size + KeptLen + EntrySize;

    // Self-check with the verifier the kernel uses (full signatures only).
    if (!Only || UseCount == Sg.Count) {
        IMGSIG_TRUSTED_KEY T = { "signer", ONOSIG_USAGE_ALL, 0, { 0 }, Sg.Count, Keys };
        RtlImageSignerId(Keys, Sg.Count, T.SignerId);
        IMGSIG_RESULT R;
        for (uint32_t Bit = 1; Bit <= ONOSIG_USAGE_ALL; Bit <<= 1)
            if ((Usage & Bit) && RtlImageSignatureVerify(Result, TotalSize, Bit, &T, 1, NULL, 0, &R) != IMGSIG_OK)
                Die("%s: the new signature does not verify (internal error)", In);
    }

    struct stat St;
    mode_t Mode = stat(In, &St) == 0 ? (St.st_mode & 0777) : 0644;
    WriteAll(Out ? Out : In, Result, TotalSize, Mode);
    free(Result);
    free(Entry);
    free(Kept);
    free(F);
    FreeSigner(&Sg);
    return 0;
}

static int CmdVerify(const char *PubPath, uint32_t Usage, const char *Path)
{
    size_t Size;
    unsigned char *F = ReadAll(Path, &Size, 0);
    SIGNER S;
    ReadSigner(PubPath, false, &S);
    IMGSIG_PUBLIC_KEY Keys[MAX_KEYS];
    PublicKeys(&S, Keys);
    IMGSIG_TRUSTED_KEY T = { "key", ONOSIG_USAGE_ALL, 0, { 0 }, S.Count, Keys };
    RtlImageSignerId(Keys, S.Count, T.SignerId);
    IMGSIG_RESULT R;
    IMGSIG_STATUS St = RtlImageSignatureVerify(F, Size, Usage, &T, 1, NULL, 0, &R);
    printf("%s: %s", Path, RtlImageSignatureStatusText(St));
    if (St == IMGSIG_OK) {
        printf(" (");
        for (uint32_t i = 0; i < R.RecordCount; i++)
            printf("%s%s", i ? " + " : "", AlgName(R.RecordAlgorithm[i]));
        printf(", security version %u)", R.SecurityVersion);
    }
    printf("\n");
    FreeSigner(&S);
    free(F);
    return St == IMGSIG_OK ? 0 : 1;
}

static int CmdDigest(const char *Path)
{
    size_t Size;
    unsigned char *F = ReadAll(Path, &Size, 0);
    uint8_t D[32];
    if (RtlImageDigest(F, Size, ONO_ALG_SHA2_256, D) != IMGSIG_OK)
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
        "usage: onosign keygen [--algs ed25519,ml-dsa-65] SECRET.key PUBLIC.pub\n"
        "       onosign pubkey SECRET.key PUBLIC.pub\n"
        "       onosign trust-header OUT.h [PUBLIC.pub...] [--test PUBLIC.pub...]\n"
        "       onosign sign --key SECRET.key --usage kernel|driver|bootloader[,...] [--time SECONDS] [--svn N]\n"
        "                    [--only ALG] IN [OUT]\n"
        "       onosign verify --pub PUBLIC.pub --usage kernel|driver|bootloader FILE\n"
        "       onosign digest FILE\n");
    exit(2);
}

int main(int Argc, char **Argv)
{
    if (Argc < 2)
        Usage();
    const char *Cmd = Argv[1];
    if (!strcmp(Cmd, "pubkey") && Argc == 4)
        return CmdPubkey(Argv[2], Argv[3]);
    if (!strcmp(Cmd, "trust-header"))
        return CmdTrustHeader(Argc - 2, Argv + 2);
    if (!strcmp(Cmd, "digest") && Argc == 3)
        return CmdDigest(Argv[2]);

    const char *Key = NULL, *Pub = NULL, *Only = NULL, *Algs = "ed25519,ml-dsa-65", *Files[2] = { NULL, NULL };
    uint32_t Use = 0;
    int NFiles = 0;
    const char *Epoch = getenv("SOURCE_DATE_EPOCH");
    uint64_t Time = Epoch ? strtoull(Epoch, NULL, 10) : (uint64_t)time(NULL);
    for (int i = 2; i < Argc; i++) {
        if (!strcmp(Argv[i], "--key") && i + 1 < Argc)
            Key = Argv[++i];
        else if (!strcmp(Argv[i], "--pub") && i + 1 < Argc)
            Pub = Argv[++i];
        else if (!strcmp(Argv[i], "--usage") && i + 1 < Argc)
            Use = ParseUsage(Argv[++i]);
        else if (!strcmp(Argv[i], "--time") && i + 1 < Argc)
            Time = strtoull(Argv[++i], NULL, 10);
        else if (!strcmp(Argv[i], "--svn") && i + 1 < Argc)
            SecurityVersion = (uint32_t)strtoul(Argv[++i], NULL, 10);
        else if (!strcmp(Argv[i], "--only") && i + 1 < Argc)
            Only = Argv[++i];
        else if (!strcmp(Argv[i], "--algs") && i + 1 < Argc)
            Algs = Argv[++i];
        else if (Argv[i][0] != '-' && NFiles < 2)
            Files[NFiles++] = Argv[i];
        else
            Usage();
    }
    if (!strcmp(Cmd, "keygen") && NFiles == 2)
        return CmdKeygen(Algs, Files[0], Files[1]);
    if (!strcmp(Cmd, "sign") && Key && Use && NFiles >= 1)
        return CmdSign(Key, Use, Time, Only, Files[0], Files[1]);
    if (!strcmp(Cmd, "verify") && Pub && Use && NFiles == 1)
        return CmdVerify(Pub, Use, Files[0]);
    Usage();
    return 2;
}
