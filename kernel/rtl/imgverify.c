// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Image signature verification: certificate table walk, image digest and
// policy checks. The input is untrusted (any file on disk), so every offset
// and length is checked against the file size before use, with 64-bit
// arithmetic that cannot overflow for 32-bit PE fields.

#include <onoos/imgverify.h>
#include <onoos/pe.h>

static uint16_t Rd16(const uint8_t *P) { return (uint16_t)(P[0] | (P[1] << 8)); }
static uint32_t Rd32(const uint8_t *P) { return (uint32_t)Rd16(P) | ((uint32_t)Rd16(P + 2) << 16); }
static uint64_t Rd64(const uint8_t *P) { return (uint64_t)Rd32(P) | ((uint64_t)Rd32(P + 4) << 32); }

static bool BytesEqual(const uint8_t *A, const uint8_t *B, uint32_t N)
{
    for (uint32_t i = 0; i < N; i++)
        if (A[i] != B[i])
            return false;
    return true;
}

static const uint8_t SignatureGuid[16] = { ONOOS_IMAGE_SIGNATURE_GUID_BYTES };

IMGSIG_STATUS RtlImageSignatureLayout(const void *File, uint64_t Size, IMGSIG_LAYOUT *L)
{
    const uint8_t *F = File;
    if (Size < 0x40 || Rd16(F) != PE_DOS_SIGNATURE)
        return IMGSIG_BAD_FORMAT;
    uint64_t Pe = Rd32(F + 0x3C);
    uint64_t Opt = Pe + 4 + sizeof(PE_FILE_HEADER);
    // Through DataDirectory[PE_DIR_SECURITY] inclusive.
    uint64_t Dir = Opt + __builtin_offsetof(PE_OPTIONAL_HEADER64, DataDirectory) + PE_DIR_SECURITY * 8;
    if (Pe & 3 || Dir + 8 > Size || Rd32(F + Pe) != PE_NT_SIGNATURE)
        return IMGSIG_BAD_FORMAT;
    const uint8_t *Fh = F + Pe + 4;
    uint16_t OptSize = Rd16(Fh + 16);
    if (Rd16(F + Opt) != PE_OPT_MAGIC_PE32PLUS ||
        OptSize < __builtin_offsetof(PE_OPTIONAL_HEADER64, DataDirectory) + (PE_DIR_SECURITY + 1) * 8 ||
        Rd32(F + Opt + __builtin_offsetof(PE_OPTIONAL_HEADER64, NumberOfRvaAndSizes)) <= PE_DIR_SECURITY)
        return IMGSIG_BAD_FORMAT;
    uint64_t SizeOfHeaders = Rd32(F + Opt + __builtin_offsetof(PE_OPTIONAL_HEADER64, SizeOfHeaders));

    L->ChecksumOffset = (uint32_t)(Opt + __builtin_offsetof(PE_OPTIONAL_HEADER64, CheckSum));
    L->SecurityDirOffset = (uint32_t)Dir;
    L->CertOffset = Rd32(F + Dir);
    L->CertSize = Rd32(F + Dir + 4);
    if (L->CertOffset == 0 && L->CertSize == 0) {
        L->SignedLength = Size;
        return IMGSIG_OK;
    }
    // The table must be the tail of the file, 8-byte aligned, after the
    // headers: nothing unsigned can hide behind or inside the image.
    if ((L->CertOffset & 7) || L->CertOffset < SizeOfHeaders || L->CertOffset < Dir + 8 ||
        (uint64_t)L->CertOffset + L->CertSize != Size || L->CertSize < sizeof(WIN_CERTIFICATE_HEADER))
        return IMGSIG_BAD_FORMAT;
    L->SignedLength = L->CertOffset;
    return IMGSIG_OK;
}

static void DigestWithLayout(const uint8_t *F, const IMGSIG_LAYOUT *L, uint16_t Alg, uint8_t *Digest)
{
    // The three ranges: up to CheckSum, up to the security directory entry,
    // then everything up to the certificate table.
    const uint8_t *Part[3] = { F, F + L->ChecksumOffset + 4, F + L->SecurityDirOffset + 8 };
    uint64_t Len[3] = { L->ChecksumOffset, L->SecurityDirOffset - (L->ChecksumOffset + 4),
                        L->SignedLength - (L->SecurityDirOffset + 8) };
    if (Alg == ONO_ALG_SHA2_256) {
        SHA256_CONTEXT Ctx;
        RtlSha256Init(&Ctx);
        for (int i = 0; i < 3; i++)
            RtlSha256Update(&Ctx, Part[i], Len[i]);
        RtlSha256Final(&Ctx, Digest);
    } else {
        SHA512_CONTEXT Ctx;
        RtlSha512Init(&Ctx);
        for (int i = 0; i < 3; i++)
            RtlSha512Update(&Ctx, Part[i], Len[i]);
        RtlSha512Final(&Ctx, Digest);
    }
}

static uint32_t DigestSize(uint16_t Alg)
{
    return Alg == ONO_ALG_SHA2_256 ? SHA256_DIGEST_SIZE : Alg == ONO_ALG_SHA2_512 ? SHA512_DIGEST_SIZE : 0;
}

IMGSIG_STATUS RtlImageDigest(const void *File, uint64_t Size, uint16_t DigestAlg, uint8_t *Digest)
{
    IMGSIG_LAYOUT L;
    if (!DigestSize(DigestAlg))
        return IMGSIG_BAD_FORMAT;
    IMGSIG_STATUS S = RtlImageSignatureLayout(File, Size, &L);
    if (S == IMGSIG_OK)
        DigestWithLayout(File, &L, DigestAlg, Digest);
    return S;
}

void RtlImageKeyId(uint16_t Algorithm, const uint8_t *PublicKey, uint32_t Size, uint8_t KeyId[16])
{
    SHA256_CONTEXT Ctx;
    uint8_t A[2] = { (uint8_t)Algorithm, (uint8_t)(Algorithm >> 8) }, H[SHA256_DIGEST_SIZE];
    RtlSha256Init(&Ctx);
    RtlSha256Update(&Ctx, A, 2);
    RtlSha256Update(&Ctx, PublicKey, Size);
    RtlSha256Final(&Ctx, H);
    for (int i = 0; i < 16; i++)
        KeyId[i] = H[i];
}

void RtlImageSignerId(const IMGSIG_PUBLIC_KEY *Keys, uint32_t KeyCount, uint8_t SignerId[32])
{
    static const char Tag[] = "OnoOS signer v2";
    SHA256_CONTEXT Ctx;
    RtlSha256Init(&Ctx);
    RtlSha256Update(&Ctx, Tag, sizeof(Tag) - 1);
    for (uint32_t k = 0; k < KeyCount; k++) {
        uint8_t H[6] = { (uint8_t)Keys[k].Algorithm, (uint8_t)(Keys[k].Algorithm >> 8), (uint8_t)Keys[k].Size,
                         (uint8_t)(Keys[k].Size >> 8), 0, 0 };
        RtlSha256Update(&Ctx, H, sizeof(H));
        RtlSha256Update(&Ctx, Keys[k].PublicKey, Keys[k].Size);
    }
    RtlSha256Final(&Ctx, SignerId);
}

#define HDR(f) __builtin_offsetof(ONOOS_IMAGE_SIGNATURE_HEADER, f)
#define HEADER_SIZE ((uint32_t)sizeof(ONOOS_IMAGE_SIGNATURE_HEADER))
#define RECORD_SIZE ((uint32_t)sizeof(ONOOS_IMAGE_SIGNATURE_RECORD))

// When an image carries several OnoOS signatures and none verifies, report
// the one that got furthest through the checks (the enum is in check order).
static IMGSIG_STATUS Worse(IMGSIG_STATUS A, IMGSIG_STATUS B)
{
    return A > B ? A : B;
}

static bool AllZero(const uint8_t *P, uint64_t N)
{
    uint8_t Acc = 0;
    for (uint64_t i = 0; i < N; i++)
        Acc |= P[i];
    return Acc == 0;
}

// One certificate entry's data (after the GUID): Len bytes at Sig, which is
// at file offset Base. Every field is checked before use.
static IMGSIG_STATUS CheckEntry(const uint8_t *Sig, uint64_t Len, uint64_t Base, uint32_t Usage,
                                const uint8_t *Digest256, const uint8_t *Digest512,
                                const IMGSIG_TRUSTED_KEY *Signers, uint32_t SignerCount, IMGSIG_RESULT *Result)
{
    static const char Magic[8] = ONOOS_IMAGE_SIGNATURE_MAGIC;
    if (Len < HEADER_SIZE || !BytesEqual(Sig, (const uint8_t *)Magic, 8) || Rd16(Sig + HDR(HeaderSize)) != HEADER_SIZE ||
        Rd16(Sig + HDR(Version)) != ONOOS_IMAGE_SIGNATURE_VERSION || Rd32(Sig + HDR(TotalSize)) != Len ||
        !AllZero(Sig + HDR(Reserved), 12))
        return IMGSIG_BAD_FORMAT;
    uint16_t DigestAlg = Rd16(Sig + HDR(DigestAlg));
    uint32_t DSize = DigestSize(DigestAlg);
    uint32_t Count = Rd16(Sig + HDR(SignatureCount));
    if (!DSize || !AllZero(Sig + HDR(ImageDigest) + DSize, 64 - DSize) || Count == 0 || Count > ONOSIG_MAX_RECORDS)
        return IMGSIG_BAD_FORMAT;
    for (uint32_t i = 0; i < ONOSIG_MAX_RECORDS; i++)
        if ((Rd16(Sig + HDR(Algorithms) + 2 * i) == 0) != (i >= Count))
            return IMGSIG_BAD_FORMAT;

    // Records: each one 8-byte aligned, zero padded, exactly filling Len.
    uint64_t Off = HEADER_SIZE;
    const uint8_t *RecSig[ONOSIG_MAX_RECORDS];
    uint32_t RecSize[ONOSIG_MAX_RECORDS];
    Result->RecordCount = Count;
    for (uint32_t i = 0; i < Count; i++) {
        if (Len - Off < RECORD_SIZE)
            return IMGSIG_BAD_FORMAT;
        const uint8_t *R = Sig + Off;
        uint16_t Alg = Rd16(R);
        uint32_t SigSize = Rd32(R + 4);
        if (Alg != Rd16(Sig + HDR(Algorithms) + 2 * i) || Rd16(R + 2) != 0 || SigSize == 0 ||
            SigSize > Len - Off - RECORD_SIZE)
            return IMGSIG_BAD_FORMAT;
        const CR_ALG_INFO *Info = CrGetAlgorithmInfo(Alg);
        if (Info && SigSize != Info->OutputSize)
            return IMGSIG_BAD_FORMAT;   // a known algorithm with the wrong size; unknown ones are skipped
        for (uint32_t j = 0; j < i; j++)
            if (Rd16(Sig + HDR(Algorithms) + 2 * j) == Alg && BytesEqual(RecSig[j] - RECORD_SIZE + 8, R + 8, 16))
                return IMGSIG_BAD_FORMAT;   // the same key twice
        RecSig[i] = R + RECORD_SIZE;
        RecSize[i] = SigSize;
        Result->RecordAlgorithm[i] = Alg;
        Result->RecordOffset[i] = Base + Off + RECORD_SIZE;
        uint64_t End = Off + RECORD_SIZE + SigSize, Padded = (End + 7) & ~7ull;
        if (Padded > Len || !AllZero(Sig + End, Padded - End))
            return IMGSIG_BAD_FORMAT;
        Off = Padded;
    }
    if (Off != Len)
        return IMGSIG_BAD_FORMAT;

    const IMGSIG_TRUSTED_KEY *Signer = NULL;
    for (uint32_t k = 0; k < SignerCount && !Signer; k++)
        if (BytesEqual(Signers[k].SignerId, Sig + HDR(SignerId), 32))
            Signer = &Signers[k];
    if (!Signer || Signer->KeyCount == 0)
        return IMGSIG_UNTRUSTED_KEY;
    uint32_t SigUsage = Rd32(Sig + HDR(Usage));
    if (!(SigUsage & Usage) || !(Signer->Usages & Usage))
        return IMGSIG_WRONG_USAGE;

    // Every key of the signer must have a record, and every one must verify.
    static const char Context[] = ONOOS_IMAGE_SIGNATURE_CONTEXT;
    uint32_t Verified = 0;
    for (uint32_t k = 0; k < Signer->KeyCount; k++) {
        const IMGSIG_PUBLIC_KEY *Key = &Signer->Keys[k];
        int Found = -1;
        for (uint32_t i = 0; i < Count && Found < 0; i++)
            if (Result->RecordAlgorithm[i] == Key->Algorithm && BytesEqual(RecSig[i] - RECORD_SIZE + 8, Key->KeyId, 16))
                Found = (int)i;
        if (Found < 0)
            return IMGSIG_INCOMPLETE;
        if (CrSignatureVerify(Key->Algorithm, Key->PublicKey, Key->Size, Context, sizeof(Context) - 1, Sig,
                              HEADER_SIZE, RecSig[Found], RecSize[Found]) != CR_OK)
            return IMGSIG_BAD_SIGNATURE;
        Verified++;
    }
    // Only now is the signed digest trustworthy; compare it with the file.
    const uint8_t *Want = DigestAlg == ONO_ALG_SHA2_256 ? Digest256 : Digest512;
    if (!RtlCryptoEqual(Sig + HDR(ImageDigest), Want, DSize))
        return IMGSIG_DIGEST_MISMATCH;
    // Redundant re-check of both conclusions: a single skipped instruction
    // (fault injection) must not turn a refusal into an acceptance.
    volatile uint32_t Again = Verified;
    if (Again != Signer->KeyCount || !RtlCryptoEqual(Sig + HDR(ImageDigest), Want, DSize))
        return IMGSIG_BAD_SIGNATURE;

    Result->Key = Signer;
    Result->SigningTime = Rd64(Sig + HDR(SigningTime));
    Result->SecurityVersion = Rd32(Sig + HDR(SecurityVersion));
    return IMGSIG_OK;
}

IMGSIG_STATUS RtlImageSignatureVerify(const void *File, uint64_t Size, uint32_t Usage,
                                      const IMGSIG_TRUSTED_KEY *Signers, uint32_t SignerCount,
                                      const uint8_t (*Revoked)[SHA256_DIGEST_SIZE], uint32_t RevokedCount,
                                      IMGSIG_RESULT *Result)
{
    const uint8_t *F = File;
    IMGSIG_LAYOUT L;
    uint8_t *Clear = (uint8_t *)Result;
    for (uint64_t i = 0; i < sizeof(*Result); i++)
        Clear[i] = 0;

    IMGSIG_STATUS S = RtlImageSignatureLayout(File, Size, &L);
    if (S != IMGSIG_OK)
        return S;
    DigestWithLayout(F, &L, ONO_ALG_SHA2_256, Result->Digest);
    DigestWithLayout(F, &L, ONO_ALG_SHA2_512, Result->Digest512);

    // The block list wins over any signature.
    for (uint32_t i = 0; Revoked && i < RevokedCount; i++)
        if (BytesEqual(Revoked[i], Result->Digest, SHA256_DIGEST_SIZE))
            return IMGSIG_REVOKED;

    if (L.CertOffset == 0)
        return IMGSIG_UNSIGNED;

    IMGSIG_STATUS Best = IMGSIG_UNSIGNED;
    bool Found = false;
    uint64_t Off = L.CertOffset, End = (uint64_t)L.CertOffset + L.CertSize;
    while (Off < End) {
        if (End - Off < sizeof(WIN_CERTIFICATE_HEADER))
            return IMGSIG_BAD_FORMAT;
        uint32_t Len = Rd32(F + Off);
        if (Len < sizeof(WIN_CERTIFICATE_HEADER) || Len > End - Off)
            return IMGSIG_BAD_FORMAT;
        uint16_t Rev = Rd16(F + Off + 4), Type = Rd16(F + Off + 6);
        if (Rev == WIN_CERT_REVISION_2_0 && Type == WIN_CERT_TYPE_EFI_GUID && Len >= 8 + 16 &&
            BytesEqual(F + Off + 8, SignatureGuid, 16)) {
            Found = true;
            IMGSIG_STATUS E = CheckEntry(F + Off + 24, Len - 24, Off + 24, Usage, Result->Digest,
                                         Result->Digest512, Signers, SignerCount, Result);
            if (E == IMGSIG_OK)
                return IMGSIG_OK;
            Best = Best == IMGSIG_UNSIGNED ? E : Worse(Best, E);
        }
        Off += (Len + 7ull) & ~7ull;
    }
    return Found ? Best : IMGSIG_UNSIGNED;
}

const char *RtlImageSignatureStatusText(IMGSIG_STATUS Status)
{
    switch (Status) {
    case IMGSIG_OK:              return "valid signature";
    case IMGSIG_BAD_FORMAT:      return "malformed image or certificate table";
    case IMGSIG_UNSIGNED:        return "not signed";
    case IMGSIG_UNTRUSTED_KEY:   return "signed with an untrusted key";
    case IMGSIG_WRONG_USAGE:     return "signature not valid for this use";
    case IMGSIG_INCOMPLETE:      return "signature incomplete (classical or post-quantum part missing)";
    case IMGSIG_BAD_SIGNATURE:   return "invalid signature";
    case IMGSIG_DIGEST_MISMATCH: return "image modified after signing";
    case IMGSIG_REVOKED:         return "image is on the block list";
    }
    return "unknown";
}
