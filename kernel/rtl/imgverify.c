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

static void DigestWithLayout(const uint8_t *F, const IMGSIG_LAYOUT *L, uint8_t Digest[SHA256_DIGEST_SIZE])
{
    SHA256_CONTEXT Ctx;
    RtlSha256Init(&Ctx);
    RtlSha256Update(&Ctx, F, L->ChecksumOffset);
    RtlSha256Update(&Ctx, F + L->ChecksumOffset + 4, L->SecurityDirOffset - (L->ChecksumOffset + 4));
    RtlSha256Update(&Ctx, F + L->SecurityDirOffset + 8, L->SignedLength - (L->SecurityDirOffset + 8));
    RtlSha256Final(&Ctx, Digest);
}

IMGSIG_STATUS RtlImageDigest(const void *File, uint64_t Size, uint8_t Digest[SHA256_DIGEST_SIZE])
{
    IMGSIG_LAYOUT L;
    IMGSIG_STATUS S = RtlImageSignatureLayout(File, Size, &L);
    if (S == IMGSIG_OK)
        DigestWithLayout(File, &L, Digest);
    return S;
}

void RtlImageKeyId(const uint8_t PublicKey[ED25519_PUBLIC_KEY_SIZE], uint8_t KeyId[16])
{
    uint8_t H[SHA256_DIGEST_SIZE];
    RtlSha256(PublicKey, ED25519_PUBLIC_KEY_SIZE, H);
    for (int i = 0; i < 16; i++)
        KeyId[i] = H[i];
}

// When an image carries several OnoOS signatures and none verifies, report
// the one that got furthest through the checks (the enum is in check order).
static IMGSIG_STATUS Worse(IMGSIG_STATUS A, IMGSIG_STATUS B)
{
    return A > B ? A : B;
}

static IMGSIG_STATUS CheckEntry(const uint8_t *Sig, uint32_t Usage, const uint8_t Digest[SHA256_DIGEST_SIZE],
                                const IMGSIG_TRUSTED_KEY *Keys, uint32_t KeyCount, IMGSIG_RESULT *Result)
{
    static const char Magic[8] = ONOOS_IMAGE_SIGNATURE_MAGIC;
    if (!BytesEqual(Sig, (const uint8_t *)Magic, 8) ||
        Rd32(Sig + __builtin_offsetof(ONOOS_IMAGE_SIGNATURE, Version)) != ONOOS_IMAGE_SIGNATURE_VERSION)
        return IMGSIG_BAD_FORMAT;
    for (int i = 0; i < 16; i++)
        if (Sig[__builtin_offsetof(ONOOS_IMAGE_SIGNATURE, Reserved) + i])
            return IMGSIG_BAD_FORMAT;

    const uint8_t *KeyId = Sig + __builtin_offsetof(ONOOS_IMAGE_SIGNATURE, KeyId);
    const IMGSIG_TRUSTED_KEY *Key = NULL;
    for (uint32_t k = 0; k < KeyCount && !Key; k++) {
        uint8_t Id[16];
        RtlImageKeyId(Keys[k].PublicKey, Id);
        if (BytesEqual(Id, KeyId, 16))
            Key = &Keys[k];
    }
    if (!Key)
        return IMGSIG_UNTRUSTED_KEY;

    uint32_t SigUsage = Rd32(Sig + __builtin_offsetof(ONOOS_IMAGE_SIGNATURE, Usage));
    if (!(SigUsage & Usage) || !(Key->Usages & Usage))
        return IMGSIG_WRONG_USAGE;

    if (!RtlEd25519Verify(Key->PublicKey, Sig, ONOOS_IMAGE_SIGNATURE_SIGNED_SIZE,
                          Sig + __builtin_offsetof(ONOOS_IMAGE_SIGNATURE, Signature)))
        return IMGSIG_BAD_SIGNATURE;
    // Only now is the signed digest trustworthy; compare it with the file.
    if (!RtlCryptoEqual(Sig + __builtin_offsetof(ONOOS_IMAGE_SIGNATURE, ImageDigest), Digest, SHA256_DIGEST_SIZE))
        return IMGSIG_DIGEST_MISMATCH;

    Result->Key = Key;
    Result->SigningTime = Rd64(Sig + __builtin_offsetof(ONOOS_IMAGE_SIGNATURE, SigningTime));
    return IMGSIG_OK;
}

IMGSIG_STATUS RtlImageSignatureVerify(const void *File, uint64_t Size, uint32_t Usage,
                                      const IMGSIG_TRUSTED_KEY *Keys, uint32_t KeyCount,
                                      const uint8_t (*Revoked)[SHA256_DIGEST_SIZE], uint32_t RevokedCount,
                                      IMGSIG_RESULT *Result)
{
    const uint8_t *F = File;
    IMGSIG_LAYOUT L;
    Result->Key = NULL;
    Result->SigningTime = 0;
    for (int i = 0; i < SHA256_DIGEST_SIZE; i++)
        Result->Digest[i] = 0;

    IMGSIG_STATUS S = RtlImageSignatureLayout(File, Size, &L);
    if (S != IMGSIG_OK)
        return S;
    DigestWithLayout(F, &L, Result->Digest);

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
            IMGSIG_STATUS E = Len == ONOOS_IMAGE_SIGNATURE_ENTRY_SIZE
                ? CheckEntry(F + Off + 8 + 16, Usage, Result->Digest, Keys, KeyCount, Result)
                : IMGSIG_BAD_FORMAT;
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
    case IMGSIG_BAD_SIGNATURE:   return "invalid signature";
    case IMGSIG_DIGEST_MISMATCH: return "image modified after signing";
    case IMGSIG_REVOKED:         return "image is on the block list";
    }
    return "unknown";
}
