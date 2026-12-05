// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// OnoOS boot shim (\EFI\BOOT\BOOTX64.EFI), docs/SECURE-BOOT.md.
//
// UEFI firmware can only check classical Authenticode (RSA/ECDSA) signatures
// against its db/KEK variables; none checks ML-DSA today. So the chain of
// trust is:
//
//   firmware --(Authenticode, keys in db)--> shim
//   shim     --(OnoOS hybrid Ed25519 + ML-DSA-65, usage "bootloader")--> ONOLDR.EFI
//   loader   --(same, usage "kernel")--> ONOKRNL.EXE
//   kernel   --(same, usage "driver")--> *.SYS
//
// The shim is small and rarely changes (each change needs a new Authenticode
// signature); the loader behind it can be updated with an OnoOS signature
// only. The shim reads \EFI\ONOOS\ONOLDR.EFI, verifies it with the trust list
// compiled in, then loads it ITSELF (it does not use LoadImage: under Secure
// Boot the firmware would refuse an image that has no Authenticode signature
// in db, and asking the firmware to bypass its own policy is what made other
// shims fragile). The verified buffer is the one that is loaded: nothing is
// read twice.
//
// Secure Boot policy (build option ONOOS_REQUIRE_SECURE_BOOT): when set, the
// shim refuses to start anything unless the firmware reports SecureBoot = 1
// and SetupMode = 0. Test builds for virtual machines leave it off, and say so.

#include "efi.h"
#include "bootpolicy.h"
#include "crenv.h"
#include <onoos/citrust.h>   // generated trust list (cmake/signing.cmake)
#include <onoos/pe.h>
#include <onoos/version.h>

#ifndef ONOOS_REQUIRE_SECURE_BOOT
#define ONOOS_REQUIRE_SECURE_BOOT 0
#endif

void *memset(void *Dest, int Value, size_t Count);
void *memcpy(void *Dest, const void *Src, size_t Count);

static const CHAR16 LoaderPath[] = L"\\EFI\\ONOOS\\ONOLDR.EFI";

static EFI_SYSTEM_TABLE  *gST;
static EFI_BOOT_SERVICES *gBS;
static EFI_HANDLE         gImage;

static void Print(const CHAR16 *Text)
{
    gST->ConOut->OutputString(gST->ConOut, Text);
}

static void PrintAscii(const char *Text)
{
    CHAR16 Buffer[96];
    unsigned N = 0;
    while (*Text && N + 1 < sizeof(Buffer) / sizeof(Buffer[0]))
        Buffer[N++] = (CHAR16)(unsigned char)*Text++;
    Buffer[N] = 0;
    Print(Buffer);
}

static EFI_STATUS Fail(const CHAR16 *What, EFI_STATUS Status)
{
    gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_YELLOW, EFI_BLACK));
    Print(L"\r\nOnoOS boot shim: ");
    Print(What);
    Print(L"\r\nThe system cannot start. Returning to the firmware in 30 seconds.\r\n");
    gBS->Stall(30ULL * 1000 * 1000);
    return Status;
}

// --- Firmware Secure Boot state ---------------------------------------------

static int ReadByteVariable(const CHAR16 *Name)
{
    static const EFI_GUID Global = EFI_GLOBAL_VARIABLE_GUID;
    uint8_t Value = 0;
    UINTN Size = sizeof(Value);
    if (!gST->RuntimeServices ||
        EFI_ERROR(gST->RuntimeServices->GetVariable(Name, &Global, NULL, &Size, &Value)) || Size != 1)
        return -1;
    return Value;
}

// --- Reading the loader -----------------------------------------------------

static EFI_STATUS ReadFile(const CHAR16 *Path, void **Buffer, UINTN *Size)
{
    EFI_GUID LoadedImageGuid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    EFI_GUID FsGuid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    EFI_LOADED_IMAGE_PROTOCOL *Loaded;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
    EFI_FILE_PROTOCOL *Root, *File;
    EFI_STATUS Status;

    Status = gBS->HandleProtocol(gImage, &LoadedImageGuid, (void **)&Loaded);
    if (EFI_ERROR(Status)) return Status;
    Status = gBS->HandleProtocol(Loaded->DeviceHandle, &FsGuid, (void **)&Fs);
    if (EFI_ERROR(Status)) return Status;
    Status = Fs->OpenVolume(Fs, &Root);
    if (EFI_ERROR(Status)) return Status;
    Status = Root->Open(Root, &File, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(Status)) {
        Root->Close(Root);
        return Status;
    }
    uint64_t End = 0;
    File->SetPosition(File, 0xFFFFFFFFFFFFFFFFULL);
    File->GetPosition(File, &End);
    File->SetPosition(File, 0);
    if (End == 0 || End > (64ULL << 20)) {
        File->Close(File);
        Root->Close(Root);
        return EFI_LOAD_ERROR;
    }
    Status = gBS->AllocatePool(EfiLoaderData, End, Buffer);
    if (!EFI_ERROR(Status)) {
        *Size = End;
        Status = File->Read(File, Size, *Buffer);
        if (!EFI_ERROR(Status) && *Size != End)
            Status = EFI_LOAD_ERROR;
    }
    File->Close(File);
    Root->Close(Root);
    return Status;
}

// --- Loading the loader -----------------------------------------------------
//
// The file is signed (checked before this runs), but the PE parser still
// treats it as untrusted: every range is checked against the file and the
// image, so a signing-tool bug cannot become a memory corruption here.

typedef EFI_STATUS (EFIAPI *EFI_IMAGE_ENTRY)(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

static bool Within(uint64_t Offset, uint64_t Length, uint64_t Limit)
{
    return Offset <= Limit && Length <= Limit - Offset;
}

static EFI_STATUS MapImage(const uint8_t *File, UINTN FileSize, EFI_IMAGE_ENTRY *Entry)
{
    if (FileSize < sizeof(PE_DOS_HEADER) || ((const PE_DOS_HEADER *)File)->Magic != PE_DOS_SIGNATURE)
        return EFI_LOAD_ERROR;
    uint64_t NtOff = ((const PE_DOS_HEADER *)File)->PeHeaderOffset;
    if (!Within(NtOff, sizeof(PE_NT_HEADERS64), FileSize))
        return EFI_LOAD_ERROR;
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(File + NtOff);
    const PE_OPTIONAL_HEADER64 *Opt = &Nt->OptionalHeader;
    if (Nt->Signature != PE_NT_SIGNATURE || Nt->FileHeader.Machine != PE_MACHINE_AMD64 ||
        Opt->Magic != PE_OPT_MAGIC_PE32PLUS || Opt->Subsystem != 10 /* EFI application */ ||
        Opt->SizeOfImage == 0 || Opt->SizeOfImage > (64u << 20) || Opt->SizeOfHeaders > Opt->SizeOfImage ||
        Opt->SizeOfHeaders > FileSize || Opt->NumberOfRvaAndSizes <= PE_DIR_BASERELOC ||
        Opt->AddressOfEntryPoint >= Opt->SizeOfImage)
        return EFI_LOAD_ERROR;
    uint64_t SecOff = NtOff + 4 + sizeof(PE_FILE_HEADER) + Nt->FileHeader.SizeOfOptionalHeader;
    uint32_t SecCount = Nt->FileHeader.NumberOfSections;
    if (!Within(SecOff, (uint64_t)SecCount * sizeof(PE_SECTION_HEADER), Opt->SizeOfHeaders))
        return EFI_LOAD_ERROR;

    UINTN Pages = (Opt->SizeOfImage + 4095) / 4096;
    EFI_PHYSICAL_ADDRESS Base = 0;
    if (EFI_ERROR(gBS->AllocatePages(AllocateAnyPages, EfiLoaderCode, Pages, &Base)))
        return EFI_OUT_OF_RESOURCES;
    uint8_t *Image = (uint8_t *)Base;
    memset(Image, 0, Pages * 4096);
    memcpy(Image, File, Opt->SizeOfHeaders);

    const PE_SECTION_HEADER *Sec = (const PE_SECTION_HEADER *)(File + SecOff);
    for (uint32_t i = 0; i < SecCount; i++) {
        uint64_t Raw = Sec[i].SizeOfRawData < Sec[i].VirtualSize || !Sec[i].VirtualSize ? Sec[i].SizeOfRawData
                                                                                          : Sec[i].VirtualSize;
        uint64_t Span = Sec[i].VirtualSize > Sec[i].SizeOfRawData ? Sec[i].VirtualSize : Sec[i].SizeOfRawData;
        if (!Within(Sec[i].VirtualAddress, Span, Opt->SizeOfImage) ||
            !Within(Sec[i].PointerToRawData, Raw, FileSize))
            goto Bad;
        memcpy(Image + Sec[i].VirtualAddress, File + Sec[i].PointerToRawData, Raw);
    }

    // Base relocations (only DIR64 and padding entries exist in x86-64 EFI images).
    int64_t Delta = (int64_t)(Base - Opt->ImageBase);
    const PE_DATA_DIRECTORY *Rel = &Opt->DataDirectory[PE_DIR_BASERELOC];
    if (Rel->Size) {
        if (!Within(Rel->VirtualAddress, Rel->Size, Opt->SizeOfImage))
            goto Bad;
        uint64_t Off = 0;
        while (Off + sizeof(PE_BASE_RELOCATION_BLOCK) <= Rel->Size) {
            const PE_BASE_RELOCATION_BLOCK *B = (const PE_BASE_RELOCATION_BLOCK *)(Image + Rel->VirtualAddress + Off);
            if (B->BlockSize < sizeof(*B) || B->BlockSize > Rel->Size - Off || (B->BlockSize & 1))
                goto Bad;
            const uint16_t *E = (const uint16_t *)(B + 1);
            uint32_t N = (B->BlockSize - sizeof(*B)) / 2;
            for (uint32_t j = 0; j < N; j++) {
                uint32_t Type = E[j] >> 12, Where = B->PageRva + (E[j] & 0xFFF);
                if (Type == PE_REL_BASED_ABSOLUTE)
                    continue;
                if (Type != PE_REL_BASED_DIR64 || !Within(Where, 8, Opt->SizeOfImage))
                    goto Bad;
                uint64_t V;
                memcpy(&V, Image + Where, 8);
                V += (uint64_t)Delta;
                memcpy(Image + Where, &V, 8);
            }
            Off += B->BlockSize;
        }
    } else if (Delta != 0) {
        goto Bad;   // cannot run away from its preferred base
    }
    *Entry = (EFI_IMAGE_ENTRY)(Image + Opt->AddressOfEntryPoint);
    return EFI_SUCCESS;
Bad:
    gBS->FreePages(Base, Pages);
    return EFI_LOAD_ERROR;
}

EFI_STATUS EFIAPI OnoShimMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    gST = SystemTable;
    gBS = SystemTable->BootServices;
    gImage = ImageHandle;
    CrUefiInitialize(SystemTable);
    gBS->SetWatchdogTimer(0, 0, 0, NULL);

    gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_LIGHTGRAY, EFI_BLACK));
    Print(L"OnoOS boot shim " ONOOS_VERSION_STRING L"\r\n");

    int SecureBoot = ReadByteVariable(L"SecureBoot"), SetupMode = ReadByteVariable(L"SetupMode");
    bool Enforced = SecureBoot == 1 && SetupMode == 0;
    Print(L"  firmware Secure Boot: ");
    Print(Enforced ? L"on (this shim was verified by the firmware)\r\n"
                   : SetupMode == 1 ? L"setup mode (no platform key enrolled)\r\n" : L"off\r\n");
    if (ONOOS_REQUIRE_SECURE_BOOT && !Enforced)
        return Fail(L"Secure Boot is required by this build but the firmware does not enforce it.",
                    EFI_SECURITY_VIOLATION);
    if (!Enforced) {
        gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_YELLOW, EFI_BLACK));
        Print(L"  WARNING: without firmware Secure Boot, the shim itself is not verified.\r\n");
        gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_LIGHTGRAY, EFI_BLACK));
    }

    void *File = NULL;
    UINTN Size = 0;
    Print(L"  loading \\EFI\\ONOOS\\ONOLDR.EFI ... ");
    EFI_STATUS Status = ReadFile(LoaderPath, &File, &Size);
    if (EFI_ERROR(Status))
        return Fail(L"cannot read \\EFI\\ONOOS\\ONOLDR.EFI", Status);

    IMGSIG_RESULT R;
    IMGSIG_STATUS S = RtlImageSignatureVerify(File, Size, ONOSIG_USAGE_BOOTLOADER, OnoTrustedKeys,
                                              sizeof(OnoTrustedKeys) / sizeof(OnoTrustedKeys[0]), NULL, 0, &R);
    if (S != IMGSIG_OK) {
        Print(L"\r\n  signature: ");
        PrintAscii(RtlImageSignatureStatusText(S));
        return Fail(L"the boot loader is not signed by a trusted OnoOS signer; refusing to start it",
                    EFI_SECURITY_VIOLATION);
    }
    Print(L"signature ok (");
    PrintAscii(R.Key->Name);
    Print(L")\r\n");

    // Anti-rollback (docs/MEASURED-BOOT.md): a loader older than the newest
    // one this machine has started is refused, then the minimum goes up.
    ONO_ROLLBACK_POLICY Policy;
    OnoReadRollbackPolicy(gST, &Policy);
    if (R.SecurityVersion < Policy.MinLoaderSvn) {
        gBS->FreePool(File);
        Print(L"  the loader's security version is older than the minimum recorded on this machine\r\n");
        return Fail(L"anti-rollback: refusing an older, possibly vulnerable boot loader", EFI_SECURITY_VIOLATION);
    }
    ONO_ROLLBACK_POLICY Raise = { 1, R.SecurityVersion, 0, 0 };
    if (!OnoRaiseRollbackPolicy(gST, &Raise))
        Print(L"  (could not record the loader's security version)\r\n");

    // Measured boot: the log starts here, with the Secure Boot state and the
    // loader that is about to run.
    ONO_MEASUREMENT_LOG *Log = OnoBootMeasurementLog(gST);
    if (Log) {
        uint8_t State[2] = { (uint8_t)SecureBoot, (uint8_t)SetupMode };
        CrMeasureExtend(Log, ONO_MEASURE_SECURE_BOOT, 0, State, sizeof(State), "SecureBoot,SetupMode");
        CrMeasureExtendDigest(Log, ONO_MEASURE_LOADER, R.SecurityVersion, R.Digest512, "\\EFI\\ONOOS\\ONOLDR.EFI");
    }

    EFI_IMAGE_ENTRY Entry;
    Status = MapImage(File, Size, &Entry);
    gBS->FreePool(File);
    if (EFI_ERROR(Status))
        return Fail(L"invalid boot loader image", Status);
    Print(L"\r\n");
    // The loader runs as part of this image: same image handle, device and
    // load options (command line).
    return Entry(ImageHandle, SystemTable);
}
