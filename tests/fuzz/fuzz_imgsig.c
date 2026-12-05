// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// libFuzzer target for the image signature verifier (RtlImageSignatureVerify),
// the parser that the shim, the loader and the kernel run on untrusted files.
//
// Input: byte 0 = usage selector (bits 0-1) and mode (bit 7), then either the
// raw certificate table (mode 0) or the data of one OnoOS signature entry
// (mode 1: the target writes the WIN_CERTIFICATE header and the GUID, so the
// fuzzer starts right at the ONOSIGv2 header). The table is appended to a
// fixed, minimal PE32+ image and the security data directory points at it. The trusted signer is a fixed Ed25519 + ML-DSA-65 key
// set (derived from constant seeds), so a fuzzer that rebuilds the header can
// get as far as the signature checks.
//
// The seed corpus (tests/fuzz/corpus/fuzz_imgsig) holds a VALID hybrid
// signature of that image made with those keys, so mutations start from the
// deepest path. Properties checked besides ASan/UBSan: an accepted image
// names the trusted signer and both of its algorithms; a refusal names no
// signer.

#include <onoos/imgverify.h>

void abort(void);
void *memcpy(void *Dest, const void *Src, size_t Count);
void *memset(void *Dest, int Value, size_t Count);

#define IMAGE_SIZE 0x400
static uint8_t Image[IMAGE_SIZE + 65536];
static IMGSIG_PUBLIC_KEY Keys[2];
static uint8_t EdPub[ONO_ED25519_PUBLIC_KEY_SIZE], DsaPub[ONO_ML_DSA_65_PUBLIC_KEY_SIZE];
static IMGSIG_TRUSTED_KEY Signer;
static int Ready;

static void Put16(uint8_t *P, uint16_t V) { P[0] = (uint8_t)V; P[1] = (uint8_t)(V >> 8); }
static void Put32(uint8_t *P, uint32_t V) { Put16(P, (uint16_t)V); Put16(P + 2, (uint16_t)(V >> 16)); }

static void Setup(void)
{
    // Minimal PE32+: DOS header, "PE\0\0", file header, optional header with
    // 16 data directories. Only what RtlImageSignatureLayout looks at.
    memset(Image, 0, IMAGE_SIZE);
    Image[0] = 'M';
    Image[1] = 'Z';
    Put32(Image + 0x3C, 0x80);
    memcpy(Image + 0x80, "PE\0\0", 4);
    Put16(Image + 0x84, 0x8664);                 // machine
    Put16(Image + 0x84 + 16, 240);               // SizeOfOptionalHeader
    uint8_t *Opt = Image + 0x98;
    Put16(Opt, 0x20B);                           // PE32+
    Put32(Opt + 60, 0x200);                      // SizeOfHeaders
    Put32(Opt + 108, 16);                        // NumberOfRvaAndSizes

    static uint8_t Sk[ONO_ML_DSA_65_SECRET_KEY_SIZE];
    uint8_t Seed[32];
    memset(Seed, 0x11, 32);
    RtlEd25519PublicKey(Seed, EdPub);
    memset(Seed, 0x22, 32);
    CrSignatureKeyPairFromSeed(ONO_ALG_ML_DSA_65, Seed, DsaPub, sizeof(DsaPub), Sk, sizeof(Sk));
    Keys[0] = (IMGSIG_PUBLIC_KEY){ ONO_ALG_ED25519, sizeof(EdPub), EdPub, { 0 } };
    Keys[1] = (IMGSIG_PUBLIC_KEY){ ONO_ALG_ML_DSA_65, sizeof(DsaPub), DsaPub, { 0 } };
    for (int i = 0; i < 2; i++)
        RtlImageKeyId(Keys[i].Algorithm, Keys[i].PublicKey, Keys[i].Size, Keys[i].KeyId);
    Signer = (IMGSIG_TRUSTED_KEY){ "fuzz", ONOSIG_USAGE_ALL, 0, { 0 }, 2, Keys };
    RtlImageSignerId(Keys, 2, Signer.SignerId);
    Ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (!Ready)
        Setup();
    if (Size < 1 || Size - 1 > sizeof(Image) - IMAGE_SIZE)
        return 0;
    uint32_t Usage = 1u << ((Data[0] & 3) % 3);
    size_t Table;
    if (Data[0] & 0x80) {
        static const uint8_t Guid[16] = { ONOOS_IMAGE_SIGNATURE_GUID_BYTES };
        if (Size - 1 > sizeof(Image) - IMAGE_SIZE - 24)
            return 0;
        Table = 24 + Size - 1;
        Put32(Image + IMAGE_SIZE, (uint32_t)Table);
        Put16(Image + IMAGE_SIZE + 4, WIN_CERT_REVISION_2_0);
        Put16(Image + IMAGE_SIZE + 6, WIN_CERT_TYPE_EFI_GUID);
        memcpy(Image + IMAGE_SIZE + 8, Guid, 16);
        memcpy(Image + IMAGE_SIZE + 24, Data + 1, Size - 1);
        while (Table & 7)
            Image[IMAGE_SIZE + Table++] = 0;
    } else {
        Table = Size - 1;
        memcpy(Image + IMAGE_SIZE, Data + 1, Table);
    }
    uint8_t *Dir = Image + 0x98 + 112 + 4 * 8;   // DataDirectory[4]
    Put32(Dir, Table ? IMAGE_SIZE : 0);
    Put32(Dir + 4, (uint32_t)Table);

    IMGSIG_RESULT R;
    IMGSIG_STATUS S = RtlImageSignatureVerify(Image, IMAGE_SIZE + Table, Usage, &Signer, 1, NULL, 0, &R);
    if (S > IMGSIG_REVOKED || R.RecordCount > ONOSIG_MAX_RECORDS)
        abort();
    if (S == IMGSIG_OK) {
        bool Ed = false, Dsa = false;
        for (uint32_t i = 0; i < R.RecordCount; i++) {
            Ed |= R.RecordAlgorithm[i] == ONO_ALG_ED25519;
            Dsa |= R.RecordAlgorithm[i] == ONO_ALG_ML_DSA_65;
        }
        if (R.Key != &Signer || !Ed || !Dsa)
            abort();   // accepted without both halves of the hybrid signature
    } else if (R.Key) {
        abort();
    }
    return 0;
}
