// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Code integrity policy: the trust list (generated at build time from the
// signing key, see cmake/signing.cmake), the image block list, and the
// boot self-tests. Verification itself is in rtl/imgverify.c, shared with
// the boot loader.
//
// Policy, fixed at build time (no boot option, no registry value, no
// "disable enforcement" switch an attacker could flip):
//   - unsigned, tampered, untrusted, wrongly-scoped or blocked kernel-mode
//     images never load;
//   - a test-signing build trusts only the key generated in its own build
//     tree, and says so on screen at every boot.

#include <onoos/ci.h>
#include <onoos/io.h>
#include <onoos/ke.h>
#include <onoos/ldr.h>
#include <onoos/mm.h>
#include <onoos/citrust.h>   // generated: OnoTrustedKeys, ONOOS_TEST_SIGNING

// SHA-256 image digests (onosign digest FILE) of drivers that must never
// load, whatever their signature: known-vulnerable or malicious drivers
// ("bring your own vulnerable driver" attacks). Empty for now.
static const uint8_t CiBlockedImages[][SHA256_DIGEST_SIZE] = {
    { 0 },   // placeholder so the array is never empty; not used (count below)
};
static const uint32_t CiBlockedCount = 0;

#define CI_TAG POOL_TAG('C', 'i', 'T', 's')

bool CiIsTestSigning(void)
{
    return ONOOS_TEST_SIGNING;
}

void CiInitialize(void)
{
    KdPrint("ci: kernel-mode code integrity enforced: only drivers with a hybrid signature load "
            "(%u trusted signer%s, classical AND post-quantum signatures required)\n",
            (unsigned)ARRAY_SIZE(OnoTrustedKeys), ARRAY_SIZE(OnoTrustedKeys) == 1 ? "" : "s");
    for (unsigned i = 0; i < ARRAY_SIZE(OnoTrustedKeys); i++)
        KdPrint("ci:   %s%s\n", OnoTrustedKeys[i].Name,
                (OnoTrustedKeys[i].Flags & IMGSIG_KEY_TEST) ? " [test key]" : "");
    if (CiIsTestSigning()) {
        VidSetColor(VID_COLOR_WARNING, VID_COLOR_BG);
        KdPrint("ci: TEST-SIGNING build: trusts the throw-away key of the build that made it\n");
        VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    }
}

static NTSTATUS StatusFor(IMGSIG_STATUS S)
{
    switch (S) {
    case IMGSIG_OK:         return STATUS_SUCCESS;
    case IMGSIG_BAD_FORMAT: return STATUS_INVALID_IMAGE_FORMAT;
    case IMGSIG_REVOKED:    return STATUS_DRIVER_BLOCKED;
    default:                return STATUS_INVALID_IMAGE_HASH;
    }
}

static NTSTATUS Validate(const char *Name, const void *File, uint64_t Size, uint32_t Usage,
                         const uint8_t (*Blocked)[SHA256_DIGEST_SIZE], uint32_t BlockedCount,
                         CI_VALIDATION *Info, bool Quiet)
{
    IMGSIG_RESULT R;
    IMGSIG_STATUS S = RtlImageSignatureVerify(File, Size, Usage, OnoTrustedKeys, ARRAY_SIZE(OnoTrustedKeys),
                                              Blocked, BlockedCount, &R);
    if (Info) {
        Info->Status = S;
        memcpy(Info->Digest, R.Digest, sizeof(R.Digest));
        Info->Signer = R.Key ? R.Key->Name : NULL;
        Info->TestSigned = R.Key && (R.Key->Flags & IMGSIG_KEY_TEST);
        Info->RecordCount = R.RecordCount;
        memcpy(Info->RecordAlgorithm, R.RecordAlgorithm, sizeof(R.RecordAlgorithm));
        memcpy(Info->RecordOffset, R.RecordOffset, sizeof(R.RecordOffset));
    }
    // Anti-rollback for drivers of the OnoOS signer (docs/MEASURED-BOOT.md):
    // an older, possibly vulnerable driver of an earlier release is refused.
    // Other vendors' signers have their own version schemes.
    bool RolledBack = S == IMGSIG_OK && Usage == ONOSIG_USAGE_DRIVER && R.Key == &OnoTrustedKeys[0] &&
                      R.SecurityVersion < KeMinimumDriverSecurityVersion();
    if (!Quiet && S != IMGSIG_OK) {
        VidSetColor(VID_COLOR_WARNING, VID_COLOR_BG);
        KdPrint("ci: refused %s: %s\n", Name, RtlImageSignatureStatusText(S));
        VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    }
    if (RolledBack) {
        if (!Quiet) {
            VidSetColor(VID_COLOR_WARNING, VID_COLOR_BG);
            KdPrint("ci: refused %s: security version %u is older than the minimum %u (anti-rollback)\n", Name,
                    R.SecurityVersion, KeMinimumDriverSecurityVersion());
            VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
        }
        return STATUS_DRIVER_BLOCKED;
    }
    if (S == IMGSIG_OK && Usage == ONOSIG_USAGE_DRIVER && !Quiet) {
        const char *Base = Name;
        for (const char *P = Name; *P; P++)
            if (*P == '\\')
                Base = P + 1;
        KeMeasure(ONO_MEASURE_DRIVER, R.SecurityVersion, R.Digest512, Base);
    }
    return StatusFor(S);
}

NTSTATUS CiValidateImage(const char *Name, const void *File, uint64_t Size, uint32_t Usage,
                         CI_VALIDATION *Info)
{
    return Validate(Name, File, Size, Usage, CiBlockedImages, CiBlockedCount, Info, false);
}

// ---------------------------------------------------------------------------
// Self-tests
// ---------------------------------------------------------------------------

void KiSelfTestCheck(bool Ok, const char *What);

static void Hex(const char *S, uint8_t *Out, unsigned N)
{
    for (unsigned i = 0; i < N; i++) {
        uint8_t V = 0;
        for (int j = 0; j < 2; j++) {
            char C = S[2 * i + j];
            V = (uint8_t)(V << 4 | (C <= '9' ? C - '0' : C - 'a' + 10));
        }
        Out[i] = V;
    }
}

static void KnownAnswerTests(void)
{
    // FIPS 180-4 example "abc"; RFC 8032 section 7.1, TEST 2.
    uint8_t D[32], Want[32];
    RtlSha256("abc", 3, D);
    Hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", Want, 32);
    bool Sha = memcmp(D, Want, 32) == 0;

    uint8_t Pub[32], Sig[64], Msg = 0x72;
    Hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", Pub, 32);
    Hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", Sig, 64);
    bool Good = RtlEd25519Verify(Pub, &Msg, 1, Sig);
    Msg ^= 1;
    bool BadMsg = !RtlEd25519Verify(Pub, &Msg, 1, Sig);
    Msg ^= 1;
    Sig[63] |= 0xF0;   // S >= L must be refused (signature malleability)
    bool BadS = !RtlEd25519Verify(Pub, &Msg, 1, Sig);
    KiSelfTestCheck(Sha && Good && BadMsg && BadS,
                    "ci: SHA-256 and Ed25519 known answers (FIPS 180-4, RFC 8032), malleable S refused");
}

static bool PageIs(const void *Va, bool Write, bool Exec)
{
    uint64_t *Pte = MiGetPte(0, (uint64_t)Va, false);
    if (!Pte || !(*Pte & PTE_PRESENT))
        return false;
    return !!(*Pte & PTE_WRITE) == Write && !(*Pte & PTE_NX) == Exec;
}

static void DriverTests(void)
{
    static const char Path[] = "\\SystemRoot\\SYSTEM\\DRIVERS\\ONOTEST.SYS";
    LDR_MODULE *Module = MmFindLoadedModule("ONOTEST.SYS");
    KiSelfTestCheck(Module != NULL, "ci: signed test driver ONOTEST.SYS verified, loaded and started");
    if (Module) {
        // Entry point: code page, read+execute only. Headers: read-only, no-execute.
        bool Code = PageIs(Module->EntryPoint, false, true);
        bool Head = PageIs(Module->Base, false, false);
        KiSelfTestCheck(Code && Head, "ci: driver mapped W^X (code R-X, headers R--)");
    }

    void *File;
    uint64_t Size;
    if (!NT_SUCCESS(IoLoadFile(Path, &File, &Size)))
        return;
    uint8_t *Copy = ExAllocatePoolWithTag(Size, CI_TAG);
    if (!Copy) {
        ExFreePoolWithTag(File, IO_FILE_TAG);
        return;
    }
    CI_VALIDATION V;
    IMGSIG_LAYOUT L;
    RtlImageSignatureLayout(File, Size, &L);

    // One flipped bit in the code.
    memcpy(Copy, File, Size);
    Copy[L.SignedLength / 2] ^= 0x01;
    Validate("tampered copy", Copy, Size, ONOSIG_USAGE_DRIVER, NULL, 0, &V, true);
    KiSelfTestCheck(V.Status == IMGSIG_DIGEST_MISMATCH, "ci: one bit changed in a signed driver is detected");

    // One flipped bit in each signature: the classical one and the
    // post-quantum one must each be checked on their own.
    Validate("signed copy", File, Size, ONOSIG_USAGE_DRIVER, NULL, 0, &V, true);
    CI_VALIDATION Good = V;
    bool EachChecked = Good.Status == IMGSIG_OK && Good.RecordCount >= 2;
    for (uint32_t r = 0; r < Good.RecordCount && EachChecked; r++) {
        memcpy(Copy, File, Size);
        Copy[Good.RecordOffset[r] + 10] ^= 0x01;
        Validate("forged copy", Copy, Size, ONOSIG_USAGE_DRIVER, NULL, 0, &V, true);
        EachChecked = V.Status == IMGSIG_BAD_SIGNATURE;
    }
    KiSelfTestCheck(EachChecked, "ci: a forged Ed25519 or ML-DSA-65 signature is refused (each checked)");

    // The signed header names its algorithms: removing the post-quantum
    // record (attack on the hybrid) breaks the format or the signature.
    memcpy(Copy, File, Size);
    if (Good.RecordCount >= 2) {
        uint8_t *Sig = Copy + Good.RecordOffset[0] - 24 - sizeof(ONOOS_IMAGE_SIGNATURE_HEADER);
        Sig[__builtin_offsetof(ONOOS_IMAGE_SIGNATURE_HEADER, SignatureCount)] = 1;
    }
    Validate("downgraded copy", Copy, Size, ONOSIG_USAGE_DRIVER, NULL, 0, &V, true);
    KiSelfTestCheck(V.Status == IMGSIG_BAD_FORMAT || V.Status == IMGSIG_BAD_SIGNATURE,
                    "ci: a signature downgraded to one algorithm is refused");

    // Signature stripped (certificate table directory cleared).
    memcpy(Copy, File, Size);
    memset(Copy + L.SecurityDirOffset, 0, 8);
    Validate("stripped copy", Copy, L.SignedLength, ONOSIG_USAGE_DRIVER, NULL, 0, &V, true);
    KiSelfTestCheck(V.Status == IMGSIG_UNSIGNED, "ci: a driver with its signature removed is refused");

    // A correctly signed driver on the block list.
    Validate("blocked copy", File, Size, ONOSIG_USAGE_DRIVER, NULL, 0, &V, true);
    uint8_t Blocked[1][SHA256_DIGEST_SIZE];
    memcpy(Blocked[0], V.Digest, SHA256_DIGEST_SIZE);
    NTSTATUS S = Validate("blocked copy", File, Size, ONOSIG_USAGE_DRIVER, Blocked, 1, &V, true);
    KiSelfTestCheck(S == STATUS_DRIVER_BLOCKED, "ci: a signed but blocked (vulnerable) driver is refused");

    // A driver signature is not a kernel signature.
    Validate("driver as kernel", File, Size, ONOSIG_USAGE_KERNEL, NULL, 0, &V, true);
    KiSelfTestCheck(V.Status == IMGSIG_WRONG_USAGE, "ci: a driver signature cannot be used to sign a kernel");

    ExFreePoolWithTag(Copy, CI_TAG);
    ExFreePoolWithTag(File, IO_FILE_TAG);

    // The unsigned copy of the same driver (test-signing builds only) must
    // not load through the real load path.
    static const char Unsigned[] = "\\SystemRoot\\SYSTEM\\DRIVERS\\ONOTESTU.SYS";
    IO_FILE *Probe;
    if (!NT_SUCCESS(IoOpenFile(Unsigned, &Probe)))
        return;
    IoCloseFile(Probe);
    DRIVER_OBJECT *Driver = NULL;
    S = IoLoadDriver(Unsigned, "\\Driver\\OnoTestUnsigned", &Driver);
    KiSelfTestCheck(S == STATUS_INVALID_IMAGE_HASH && !Driver && !MmFindLoadedModule("ONOTESTU.SYS"),
                    "ci: the unsigned copy ONOTESTU.SYS is refused (STATUS_INVALID_IMAGE_HASH)");
}

void CiRunSelfTests(void)
{
    KdPrint("Code integrity self-tests:\n");
    KnownAnswerTests();

    void *File;
    uint64_t Size;
    if (NT_SUCCESS(IoLoadFile("\\SystemRoot\\SYSTEM\\ONOKRNL.EXE", &File, &Size))) {
        CI_VALIDATION V;
        Validate("ONOKRNL.EXE", File, Size, ONOSIG_USAGE_KERNEL, NULL, 0, &V, true);
        KiSelfTestCheck(V.Status == IMGSIG_OK, "ci: ONOKRNL.EXE on disk carries a valid kernel signature");
        Validate("ONOKRNL.EXE", File, Size, ONOSIG_USAGE_DRIVER, NULL, 0, &V, true);
        KiSelfTestCheck(V.Status == IMGSIG_WRONG_USAGE, "ci: the kernel's signature does not make it a loadable driver");
        ExFreePoolWithTag(File, IO_FILE_TAG);
    }

    // The test drivers only ship in test-signing builds.
    IO_FILE *Probe;
    if (NT_SUCCESS(IoOpenFile("\\SystemRoot\\SYSTEM\\DRIVERS\\ONOTEST.SYS", &Probe))) {
        IoCloseFile(Probe);
        DriverTests();
    }
}
