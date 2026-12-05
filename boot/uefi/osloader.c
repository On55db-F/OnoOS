// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// OnoOS UEFI boot loader (x86-64).
//
// 1. Reads \ONOOS\SYSTEM\ONOKRNL.EXE (a PE32+ image) from the volume the
//    loader itself was started from, checks its OnoOS signature (code
//    integrity, docs/CODE-INTEGRITY.md: an unsigned or modified kernel does
//    not start), and places it in physical memory.
//    It also preloads the user-mode system files listed in BootFileNames
//    (from the same directory) for the kernel, until the kernel can read
//    files itself.
// 2. Collects the GOP framebuffer, the ACPI RSDP and the command line.
// 3. Builds long-mode page tables: identity map + direct map of physical
//    memory (2 MiB pages) and the kernel image at its preferred base.
// 4. Exits boot services, switches to the new page tables and jumps to the
//    kernel entry point with RCX = physical address of the LOADER_BLOCK.

#include "efi.h"
#include <onoos/loaderblock.h>
#include <onoos/pe.h>
#include <onoos/version.h>
#include <onoos/citrust.h>   // generated trust list (cmake/signing.cmake)
#include "crenv.h"
#include "bootpolicy.h"
#include "volunlock.h"
#include <onoos/cr.h>


void *memset(void *Dest, int Value, size_t Count);
size_t strlen(const char *Str);
void *memcpy(void *Dest, const void *Src, size_t Count);

#define PAGE_SIZE 4096ULL
#define PAGES(bytes) (((bytes) + PAGE_SIZE - 1) / PAGE_SIZE)

#define PTE_PRESENT  0x001ULL
#define PTE_WRITE    0x002ULL
#define PTE_LARGE    0x080ULL
#define PTE_ADDR     0x000FFFFFFFFFF000ULL

#define GIB (1ULL << 30)

static const CHAR16 KernelPath[] = L"\\ONOOS\\SYSTEM\\ONOKRNL.EXE";

// System files the kernel needs before it has storage drivers. Missing files
// are skipped; the kernel reports what it cannot find.
static const CHAR16 SystemDirectory[] = L"\\ONOOS\\SYSTEM\\";
static const char *const BootFileNames[] = { "NTDLL.DLL", "ONOINIT.EXE" };

static EFI_SYSTEM_TABLE  *gST;
static EFI_BOOT_SERVICES *gBS;
static EFI_HANDLE         gImage;
static EFI_HANDLE         gSystemFs;   // decrypted system volume, or NULL: the boot device

// --- Console helpers --------------------------------------------------------

static void Print(const CHAR16 *Text)
{
    gST->ConOut->OutputString(gST->ConOut, Text);
}

static void PrintHex(uint64_t Value)
{
    CHAR16 Buffer[19];
    Buffer[0] = L'0';
    Buffer[1] = L'x';
    for (int i = 0; i < 16; i++) {
        unsigned Nibble = (Value >> ((15 - i) * 4)) & 0xF;
        Buffer[2 + i] = (CHAR16)(Nibble < 10 ? L'0' + Nibble : L'A' + Nibble - 10);
    }
    Buffer[18] = 0;
    Print(Buffer);
}

static EFI_STATUS Fail(const CHAR16 *What, EFI_STATUS Status)
{
    gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_YELLOW, EFI_BLACK));
    Print(L"\r\nOnoOS loader error: ");
    Print(What);
    Print(L" (status ");
    PrintHex(Status);
    Print(L")\r\nThe system cannot start. Returning to the firmware in 30 seconds.\r\n");
    gBS->Stall(30ULL * 1000 * 1000);
    return Status;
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

// Code integrity for the kernel image: same verifier as the kernel uses for
// drivers, on the same buffer that is then loaded (no second read).
static EFI_STATUS VerifyKernelSignature(const void *File, UINTN Size, IMGSIG_RESULT *Result)
{
    IMGSIG_RESULT R;
    IMGSIG_STATUS S = RtlImageSignatureVerify(File, Size, ONOSIG_USAGE_KERNEL, OnoTrustedKeys,
                                              sizeof(OnoTrustedKeys) / sizeof(OnoTrustedKeys[0]),
                                              NULL, 0, &R);
    *Result = R;
    if (S != IMGSIG_OK) {
        Print(L"\r\n  signature: ");
        PrintAscii(RtlImageSignatureStatusText(S));
        return EFI_SECURITY_VIOLATION;
    }
    Print(L"signature ok (");
    PrintAscii(R.Key->Name);
    Print(L")\r\n  ... ");
    return EFI_SUCCESS;
}

static int GuidEqual(const EFI_GUID *A, const EFI_GUID *B)
{
    const uint8_t *X = (const uint8_t *)A, *Y = (const uint8_t *)B;
    for (size_t i = 0; i < sizeof(EFI_GUID); i++)
        if (X[i] != Y[i])
            return 0;
    return 1;
}

// --- Memory helpers ---------------------------------------------------------

static void *AllocPages(UINTN Count, EFI_MEMORY_TYPE Type)
{
    EFI_PHYSICAL_ADDRESS Address = 0;
    if (EFI_ERROR(gBS->AllocatePages(AllocateAnyPages, Type, Count, &Address)))
        return NULL;
    memset((void *)Address, 0, Count * PAGE_SIZE);
    return (void *)Address;
}

static uint64_t *AllocTable(void)
{
    return AllocPages(1, EfiLoaderData);
}

// Returns the next-level table for Table[Index], creating it if needed.
static uint64_t *NextTable(uint64_t *Table, unsigned Index)
{
    if (!(Table[Index] & PTE_PRESENT)) {
        uint64_t *New = AllocTable();
        if (!New)
            return NULL;
        Table[Index] = (uint64_t)New | PTE_PRESENT | PTE_WRITE;
    }
    return (uint64_t *)(Table[Index] & PTE_ADDR);
}

static int MapPage4K(uint64_t *Pml4, uint64_t Va, uint64_t Pa)
{
    uint64_t *Pdpt = NextTable(Pml4, (Va >> 39) & 511);
    if (!Pdpt) return 0;
    uint64_t *Pd = NextTable(Pdpt, (Va >> 30) & 511);
    if (!Pd) return 0;
    uint64_t *Pt = NextTable(Pd, (Va >> 21) & 511);
    if (!Pt) return 0;
    Pt[(Va >> 12) & 511] = (Pa & PTE_ADDR) | PTE_PRESENT | PTE_WRITE;
    return 1;
}

// Maps [0, Top) twice with 2 MiB pages: identity (PML4 slots 0..) and the
// direct map (PML4 slots 256..). Both use the same PDPT pages. The kernel
// replaces these tables with its own (with NX) early in its startup.
static int MapPhysical(uint64_t *Pml4, uint64_t Top)
{
    for (uint64_t Gib = 0; Gib < Top / GIB; Gib++) {
        unsigned Slot = (unsigned)(Gib / 512);
        uint64_t *Pdpt = NextTable(Pml4, Slot);
        if (!Pdpt)
            return 0;
        Pml4[256 + Slot] = Pml4[Slot];
        uint64_t *Pd = NextTable(Pdpt, Gib % 512);
        if (!Pd)
            return 0;
        for (unsigned i = 0; i < 512; i++)
            Pd[i] = (Gib * GIB + (uint64_t)i * (2ULL << 20)) | PTE_PRESENT | PTE_WRITE | PTE_LARGE;
    }
    return 1;
}

// --- Kernel image -----------------------------------------------------------

// Reads a whole file of the boot volume. Pool memory (freed by the caller)
// unless KeepPages, in which case whole loader-data pages are used, which the
// kernel keeps reserved.
static EFI_STATUS ReadFile(const CHAR16 *Path, int KeepPages, void **Buffer, UINTN *Size)
{
    EFI_GUID LoadedImageGuid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    EFI_GUID FsGuid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    EFI_LOADED_IMAGE_PROTOCOL *Loaded;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
    EFI_FILE_PROTOCOL *Root, *File;
    EFI_STATUS Status;

    if (gSystemFs) {
        // Encrypted system volume (volunlock.c): kernel and boot files.
        Status = gBS->HandleProtocol(gSystemFs, &FsGuid, (void **)&Fs);
    } else {
        Status = gBS->HandleProtocol(gImage, &LoadedImageGuid, (void **)&Loaded);
        if (EFI_ERROR(Status)) return Status;
        Status = gBS->HandleProtocol(Loaded->DeviceHandle, &FsGuid, (void **)&Fs);
    }
    if (EFI_ERROR(Status)) return Status;
    Status = Fs->OpenVolume(Fs, &Root);
    if (EFI_ERROR(Status)) return Status;
    Status = Root->Open(Root, &File, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(Status)) {
        Root->Close(Root);
        return Status;
    }

    // Seeking to the maximum position moves to the end of the file (UEFI spec,
    // EFI_FILE_PROTOCOL.SetPosition), which gives the file size.
    uint64_t End = 0;
    File->SetPosition(File, 0xFFFFFFFFFFFFFFFFULL);
    File->GetPosition(File, &End);
    File->SetPosition(File, 0);

    if (!KeepPages) {
        Status = gBS->AllocatePool(EfiLoaderData, End ? End : 1, Buffer);
    } else {
        *Buffer = AllocPages(PAGES(End ? End : 1), EfiLoaderData);
        Status = *Buffer ? EFI_SUCCESS : EFI_OUT_OF_RESOURCES;
    }
    if (EFI_ERROR(Status)) {
        File->Close(File);
        Root->Close(Root);
        return Status;
    }
    *Size = End;
    Status = File->Read(File, Size, *Buffer);
    File->Close(File);
    Root->Close(Root);
    if (!EFI_ERROR(Status) && *Size != End)
        Status = EFI_LOAD_ERROR;
    return Status;
}

typedef struct {
    uint64_t PhysicalBase;
    uint64_t VirtualBase;
    uint64_t ImageSize;
    uint64_t Entry;
} KERNEL_IMAGE;

// --- Kernel address space layout randomisation -------------------------------

// 64 random bits from every source the firmware and the processor offer:
// EFI_RNG_PROTOCOL, RDRAND, and the time stamp counter, mixed.
static uint64_t BootRandom64(void)
{
    uint64_t Value = 0;
    EFI_GUID RngGuid = EFI_RNG_PROTOCOL_GUID;
    EFI_RNG_PROTOCOL *Rng = NULL;
    if (!EFI_ERROR(gBS->LocateProtocol(&RngGuid, NULL, (void **)&Rng)) && Rng) {
        uint64_t Firmware = 0;
        if (!EFI_ERROR(Rng->GetRNG(Rng, NULL, sizeof(Firmware), (uint8_t *)&Firmware)))
            Value ^= Firmware;
    }
    uint32_t A, B, C, D;
    __asm__ volatile("cpuid" : "=a"(A), "=b"(B), "=c"(C), "=d"(D) : "a"(1), "c"(0));
    if (C & (1u << 30)) {
        for (int Try = 0; Try < 10; Try++) {
            uint64_t Hw;
            unsigned char Ok;
            __asm__ volatile("rdrand %0; setc %1" : "=r"(Hw), "=qm"(Ok) : : "cc");
            if (Ok) {
                Value ^= Hw;
                break;
            }
        }
    }
    Value ^= __builtin_ia32_rdtsc() * 0x9E3779B97F4A7C15ULL;
    Value = (Value ^ (Value >> 30)) * 0xBF58476D1CE4E5B9ULL;
    Value = (Value ^ (Value >> 27)) * 0x94D049BB133111EBULL;
    return Value ^ (Value >> 31);
}

// The kernel's PML4 slot (512 GiB from ONOOS_KERNEL_BASE): the image goes at
// a random 2 MiB boundary inside it, 18 bits of entropy.
#define KASLR_REGION_SIZE (512ULL << 30)
#define KASLR_ALIGNMENT   (2ULL << 20)

// Applies the base relocations of the image (laid out in memory) for a
// move of Delta bytes. Only DIR64 fixups exist in an x86-64 image.
static EFI_STATUS RelocateImage(uint8_t *Image, uint64_t Size, const PE_NT_HEADERS64 *Nt, uint64_t Delta)
{
    if (Nt->OptionalHeader.NumberOfRvaAndSizes <= PE_DIR_BASERELOC)
        return EFI_UNSUPPORTED;
    const PE_DATA_DIRECTORY *Dir = &Nt->OptionalHeader.DataDirectory[PE_DIR_BASERELOC];
    if (!Dir->VirtualAddress || !Dir->Size || (uint64_t)Dir->VirtualAddress + Dir->Size > Size)
        return EFI_UNSUPPORTED;
    const uint8_t *Block = Image + Dir->VirtualAddress, *End = Block + Dir->Size;
    while (Block + sizeof(PE_BASE_RELOCATION_BLOCK) <= End) {
        const PE_BASE_RELOCATION_BLOCK *Header = (const PE_BASE_RELOCATION_BLOCK *)Block;
        if (Header->BlockSize < sizeof(*Header) || Header->BlockSize > (uint64_t)(End - Block))
            return EFI_LOAD_ERROR;
        const uint16_t *Entry = (const uint16_t *)(Header + 1);
        uint32_t Count = (Header->BlockSize - sizeof(*Header)) / 2;
        for (uint32_t i = 0; i < Count; i++) {
            unsigned Type = Entry[i] >> 12;
            uint64_t Rva = (uint64_t)Header->PageRva + (Entry[i] & 0xFFF);
            if (Type == PE_REL_BASED_ABSOLUTE)
                continue;
            if (Type != PE_REL_BASED_DIR64 || Rva + 8 > Size)
                return EFI_LOAD_ERROR;
            uint64_t Value;
            memcpy(&Value, Image + Rva, 8);
            Value += Delta;
            memcpy(Image + Rva, &Value, 8);
        }
        Block += Header->BlockSize;
    }
    return EFI_SUCCESS;
}

static EFI_STATUS LoadKernelImage(const uint8_t *File, UINTN FileSize, KERNEL_IMAGE *Out)
{
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)File;
    if (FileSize < sizeof(*Dos) || Dos->Magic != PE_DOS_SIGNATURE)
        return EFI_LOAD_ERROR;
    if ((UINTN)Dos->PeHeaderOffset + sizeof(PE_NT_HEADERS64) > FileSize)
        return EFI_LOAD_ERROR;

    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(File + Dos->PeHeaderOffset);
    if (Nt->Signature != PE_NT_SIGNATURE ||
        Nt->FileHeader.Machine != PE_MACHINE_AMD64 ||
        Nt->OptionalHeader.Magic != PE_OPT_MAGIC_PE32PLUS)
        return EFI_UNSUPPORTED;

    uint64_t Base = Nt->OptionalHeader.ImageBase;
    uint64_t Size = PAGES(Nt->OptionalHeader.SizeOfImage) * PAGE_SIZE;
    if ((Base & (PAGE_SIZE - 1)) || Base < 0xFFFF800000000000ULL)
        return EFI_UNSUPPORTED;   // the kernel must live in the upper half

    uint8_t *Image = AllocPages(PAGES(Size), EfiLoaderCode);
    if (!Image)
        return EFI_OUT_OF_RESOURCES;

    memcpy(Image, File, Nt->OptionalHeader.SizeOfHeaders);

    PE_SECTION_HEADER *Sec = PeFirstSection(Nt);
    for (unsigned i = 0; i < Nt->FileHeader.NumberOfSections; i++, Sec++) {
        if (Sec->VirtualAddress + (uint64_t)Sec->VirtualSize > Size)
            return EFI_LOAD_ERROR;
        uint32_t Raw = Sec->SizeOfRawData < Sec->VirtualSize ? Sec->SizeOfRawData : Sec->VirtualSize;
        if (Raw) {
            if ((uint64_t)Sec->PointerToRawData + Raw > FileSize)
                return EFI_LOAD_ERROR;
            memcpy(Image + Sec->VirtualAddress, File + Sec->PointerToRawData, Raw);
        }
        // The rest of the section (e.g. .bss) is already zero.
    }

    // KASLR: a random base in the kernel's slot, and the relocations applied
    // for it. The headers keep the file's ImageBase, so the kernel can
    // compare its read-only sections with the file (it undoes the fixups).
    // The kernel must be linked at the start of the slot.
    if (Base == ONOOS_KERNEL_BASE && Size + KASLR_ALIGNMENT <= KASLR_REGION_SIZE) {
        uint64_t Slots = (KASLR_REGION_SIZE - ((Size + KASLR_ALIGNMENT - 1) & ~(KASLR_ALIGNMENT - 1))) /
                         KASLR_ALIGNMENT;
        uint64_t NewBase = Base + (BootRandom64() % Slots) * KASLR_ALIGNMENT;
        EFI_STATUS Status = RelocateImage(Image, Size, Nt, NewBase - Base);
        if (EFI_ERROR(Status))
            return Status;          // relocations broken: do not start a half-relocated kernel
        Base = NewBase;
    }

    Out->PhysicalBase = (uint64_t)Image;
    Out->VirtualBase = Base;
    Out->ImageSize = Size;
    Out->Entry = Base + Nt->OptionalHeader.AddressOfEntryPoint;
    return EFI_SUCCESS;
}

// --- Boot files ---------------------------------------------------------------

static void LoadBootFiles(LOADER_BLOCK *Lb, ONO_MEASUREMENT_LOG *Log)
{
    LB_BOOT_FILE *Files = AllocPages(PAGES(sizeof(LB_BOOT_FILE) * LB_MAX_BOOT_FILES), EfiLoaderData);
    if (!Files)
        return;
    Lb->BootFiles = (uint64_t)Files;

    for (UINTN i = 0; i < sizeof(BootFileNames) / sizeof(BootFileNames[0]) && i < LB_MAX_BOOT_FILES; i++) {
        CHAR16 Path[64];
        UINTN n = 0;
        for (const CHAR16 *p = SystemDirectory; *p; p++)
            Path[n++] = *p;
        for (const char *p = BootFileNames[i]; *p && n < 63; p++)
            Path[n++] = (CHAR16)*p;
        Path[n] = 0;

        Print(L"Loading ");
        Print(Path);
        Print(L" ... ");
        void *Data;
        UINTN Size;
        if (EFI_ERROR(ReadFile(Path, 1, &Data, &Size))) {
            Print(L"not found\r\n");
            continue;
        }
        LB_BOOT_FILE *F = &Files[Lb->BootFileCount++];
        UINTN j = 0;
        for (const char *p = BootFileNames[i]; *p && j < LB_BOOT_FILE_NAME_LENGTH - 1; p++)
            F->Name[j++] = *p;
        F->Name[j] = 0;
        F->PhysicalBase = (uint64_t)Data;
        F->Size = Size;
        if (Log)
            CrMeasureExtend(Log, ONO_MEASURE_BOOT_FILE, 0, Data, Size, BootFileNames[i]);
        Print(L"ok\r\n");
    }
}

// --- Platform information ---------------------------------------------------

static void GetFramebuffer(LB_FRAMEBUFFER *Fb)
{
    EFI_GUID GopGuid = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
    EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;

    Fb->PixelFormat = LbPixelNone;
    if (EFI_ERROR(gBS->LocateProtocol(&GopGuid, NULL, (void **)&Gop)) || !Gop || !Gop->Mode)
        return;

    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info = Gop->Mode->Info;
    if (Info->PixelFormat == PixelRedGreenBlueReserved8BitPerColor)
        Fb->PixelFormat = LbPixelRgbx;
    else if (Info->PixelFormat == PixelBlueGreenRedReserved8BitPerColor)
        Fb->PixelFormat = LbPixelBgrx;
    else
        return;   // bit-mask and BLT-only modes are not supported yet

    Fb->Base = Gop->Mode->FrameBufferBase;
    Fb->Size = Gop->Mode->FrameBufferSize;
    Fb->Width = Info->HorizontalResolution;
    Fb->Height = Info->VerticalResolution;
    Fb->PixelsPerScanLine = Info->PixelsPerScanLine;
}

static void GetAcpiRsdp(LOADER_BLOCK *Lb)
{
    EFI_GUID Acpi20 = EFI_ACPI_20_TABLE_GUID;
    EFI_GUID Acpi10 = EFI_ACPI_10_TABLE_GUID;

    for (UINTN i = 0; i < gST->NumberOfTableEntries; i++) {
        EFI_CONFIGURATION_TABLE *T = &gST->ConfigurationTable[i];
        if (GuidEqual(&T->VendorGuid, &Acpi20)) {
            Lb->AcpiRsdp = (uint64_t)T->VendorTable;
            Lb->AcpiRevision = 2;
            return;
        }
        if (GuidEqual(&T->VendorGuid, &Acpi10) && !Lb->AcpiRsdp) {
            Lb->AcpiRsdp = (uint64_t)T->VendorTable;
            Lb->AcpiRevision = 1;
        }
    }
}

static void GetCommandLine(LOADER_BLOCK *Lb)
{
    EFI_GUID LoadedImageGuid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    EFI_LOADED_IMAGE_PROTOCOL *Loaded;

    Lb->CommandLine[0] = 0;
    if (EFI_ERROR(gBS->HandleProtocol(gImage, &LoadedImageGuid, (void **)&Loaded)) ||
        !Loaded->LoadOptions)
        return;

    const CHAR16 *Src = Loaded->LoadOptions;
    UINTN Count = Loaded->LoadOptionsSize / sizeof(CHAR16);
    UINTN j = 0;
    for (UINTN i = 0; i < Count && Src[i] && j < sizeof(Lb->CommandLine) - 1; i++)
        Lb->CommandLine[j++] = (Src[i] >= 0x20 && Src[i] < 0x7F) ? (char)Src[i] : '?';
    Lb->CommandLine[j] = 0;
}

// Highest physical address the direct map must cover: all RAM-like regions,
// the framebuffer, and at least the first 4 GiB (low MMIO such as the local
// APIC and IOAPIC). High MMIO holes reported as reserved are left out.
static uint64_t PhysicalTop(const uint8_t *Map, UINTN MapSize, UINTN DescSize, const LB_FRAMEBUFFER *Fb)
{
    uint64_t Top = 4 * GIB;
    for (UINTN Off = 0; Off + DescSize <= MapSize; Off += DescSize) {
        const EFI_MEMORY_DESCRIPTOR *D = (const EFI_MEMORY_DESCRIPTOR *)(Map + Off);
        switch (D->Type) {
        case EfiLoaderCode: case EfiLoaderData:
        case EfiBootServicesCode: case EfiBootServicesData:
        case EfiRuntimeServicesCode: case EfiRuntimeServicesData:
        case EfiConventionalMemory: case EfiACPIReclaimMemory:
        case EfiACPIMemoryNVS: case EfiPersistentMemory: {
            uint64_t End = D->PhysicalStart + D->NumberOfPages * PAGE_SIZE;
            if (End > Top) Top = End;
            break;
        }
        default:
            break;
        }
    }
    if (Fb->Base && Fb->Base + Fb->Size > Top)
        Top = Fb->Base + Fb->Size;
    return (Top + GIB - 1) & ~(GIB - 1);
}

// --- Entry point ------------------------------------------------------------

EFI_STATUS EFIAPI OnoLoaderMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    EFI_STATUS Status;

    gST = SystemTable;
    gBS = SystemTable->BootServices;
    gImage = ImageHandle;
    CrUefiInitialize(SystemTable);

    gBS->SetWatchdogTimer(0, 0, 0, NULL);

    gST->ConOut->ClearScreen(gST->ConOut);
    gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_WHITE, EFI_BLACK));
    Print(L"OnoOS loader " ONOOS_VERSION_STRING L" (" ONOOS_ARCH_STRING L")\r\n");
    gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_YELLOW, EFI_BLACK));
    Print(L"WARNING: development build for virtual machines and testing only.\r\n"
          L"It comes with NO WARRANTY. Do not install it on real hardware.\r\n");
    if (ONOOS_TEST_SIGNING)
        Print(L"TEST-SIGNING build: trusts only the throw-away key of the build that made it.\r\n");
    Print(L"\r\n");
    gST->ConOut->SetAttribute(gST->ConOut, EFI_TEXT_ATTR(EFI_LIGHTGRAY, EFI_BLACK));

    // Boot information block.
    LOADER_BLOCK *Lb = AllocPages(PAGES(sizeof(LOADER_BLOCK)), EfiLoaderData);
    if (!Lb)
        return Fail(L"out of memory", EFI_OUT_OF_RESOURCES);
    memset(Lb, 0, sizeof(*Lb));
    Lb->Signature = ONOOS_LOADER_BLOCK_SIGNATURE;
    Lb->Version = ONOOS_LOADER_BLOCK_VERSION;
    Lb->Size = sizeof(LOADER_BLOCK);

    // Measured boot: continue the log the shim started (docs/MEASURED-BOOT.md).
    ONO_MEASUREMENT_LOG *Log = OnoBootMeasurementLog(gST);
    OnoPromptMeasurementLog = Log;

    // Encrypted volumes first: the system itself may be on one
    // (docs/DISK-ENCRYPTION.md).
    ONO_SYSTEM_VOLUME Sys;
    OnoUnlockVolumes(gST, Lb, &Sys);
    if (Sys.Found) {
        gSystemFs = Sys.FsHandle;
        Lb->BootFlags |= LB_BOOT_SYSTEM_VOLUME;
        memcpy(Lb->SystemVolumeId, Sys.VolumeId, 16);
        if (Log)
            CrMeasureExtend(Log, ONO_MEASURE_SYSTEM_VOLUME, 0, Sys.VolumeId, 16, "system volume id");
    }

    // Anti-rollback minimums: UEFI variable and system volume header.
    ONO_ROLLBACK_POLICY Policy;
    OnoReadRollbackPolicy(gST, &Policy);
    if (Sys.Found) {
        if (Sys.Policy.MinLoaderSvn > Policy.MinLoaderSvn) Policy.MinLoaderSvn = Sys.Policy.MinLoaderSvn;
        if (Sys.Policy.MinKernelSvn > Policy.MinKernelSvn) Policy.MinKernelSvn = Sys.Policy.MinKernelSvn;
        if (Sys.Policy.MinDriverSvn > Policy.MinDriverSvn) Policy.MinDriverSvn = Sys.Policy.MinDriverSvn;
    }

    // Kernel image.
    void *File;
    UINTN FileSize;
    Print(Sys.Found ? L"Loading \\ONOOS\\SYSTEM\\ONOKRNL.EXE from the encrypted system volume ... "
                    : L"Loading \\ONOOS\\SYSTEM\\ONOKRNL.EXE ... ");
    Status = ReadFile(KernelPath, 0, &File, &FileSize);
    if (EFI_ERROR(Status))
        return Fail(L"cannot read the kernel file", Status);
    IMGSIG_RESULT Sig;
    Status = VerifyKernelSignature(File, FileSize, &Sig);
    if (EFI_ERROR(Status))
        return Fail(L"the kernel is not signed by a trusted OnoOS key; refusing to start it", Status);
    if (Sig.SecurityVersion < Policy.MinKernelSvn) {
        Print(L"\r\n  the kernel's security version is older than the minimum recorded for this machine\r\n");
        return Fail(L"anti-rollback: refusing an older, possibly vulnerable kernel", EFI_SECURITY_VIOLATION);
    }
    if (Log)
        CrMeasureExtendDigest(Log, ONO_MEASURE_KERNEL, Sig.SecurityVersion, Sig.Digest512, "ONOKRNL.EXE");

    KERNEL_IMAGE Kernel;
    Status = LoadKernelImage(File, FileSize, &Kernel);
    if (EFI_ERROR(Status))
        return Fail(L"invalid kernel image", Status);
    gBS->FreePool(File);
    Print(L"ok\r\n  physical ");
    PrintHex(Kernel.PhysicalBase);
    Print(L", virtual ");
    PrintHex(Kernel.VirtualBase);
    Print(L"\r\n");

    Lb->KernelPhysicalBase = Kernel.PhysicalBase;
    Lb->KernelVirtualBase = Kernel.VirtualBase;
    Lb->KernelImageSize = Kernel.ImageSize;
    GetFramebuffer(&Lb->Framebuffer);
    GetAcpiRsdp(Lb);
    GetCommandLine(Lb);
    LoadBootFiles(Lb, Log);

    // Firmware Secure Boot state, for the kernel's information.
    {
        static const EFI_GUID Global = EFI_GLOBAL_VARIABLE_GUID;
        uint8_t Sb = 0, Setup = 1;
        UINTN Size = 1;
        if (gST->RuntimeServices &&
            !EFI_ERROR(gST->RuntimeServices->GetVariable(L"SecureBoot", &Global, NULL, &Size, &Sb)) && Size == 1) {
            Size = 1;
            gST->RuntimeServices->GetVariable(L"SetupMode", &Global, NULL, &Size, &Setup);
            if (Sb == 1 && Setup == 0)
                Lb->BootFlags |= LB_BOOT_SECURE_BOOT;
        }
    }
    // Seed material for the kernel's random generator (firmware RNG and
    // RDRAND, through the loader's own generator).
    if (CrRandomBytes(Lb->BootEntropy, sizeof(Lb->BootEntropy)) == CR_OK)
        Lb->BootFlags |= LB_BOOT_ENTROPY;

    // Raise the minimums to what just verified (they never go down): the
    // kernel and the drivers of this release share the kernel's SVN.
    ONO_ROLLBACK_POLICY Raise = { 1, 0, Sig.SecurityVersion, Sig.SecurityVersion };
    if (!OnoRaiseRollbackPolicy(gST, &Raise))
        Print(L"  (could not record the kernel's security version in firmware)\r\n");
    if (!OnoRaiseVolumeRollback(&Sys, &Raise))
        Print(L"  (could not record the kernel's security version in the system volume)\r\n");
    OnoForgetSystemVolume(&Sys);
    if (Raise.MinDriverSvn > Policy.MinDriverSvn)
        Policy.MinDriverSvn = Raise.MinDriverSvn;
    Lb->MinDriverSvn = Policy.MinDriverSvn;
    Lb->KernelSvn = Sig.SecurityVersion;

    if (Log) {
        CrMeasureExtend(Log, ONO_MEASURE_COMMAND_LINE, 0, Lb->CommandLine, strlen(Lb->CommandLine), "command line");
        CrMeasureExtend(Log, ONO_MEASURE_ROLLBACK, 0, &Policy, sizeof(Policy), "anti-rollback minimums");
        Lb->MeasurementLog = (uint64_t)(UINTN)Log;
        Lb->BootFlags |= LB_BOOT_MEASURED;
        char Fp[20];
        CrMeasureFingerprint(Log, Fp);
        Print(L"Measured boot: ");
        PrintHex(Log->Count);
        Print(L" events, fingerprint ");
        PrintAscii(Fp);
        Print(L"\r\n");
    }

    // A first memory map, to size the page tables and the final map buffer.
    UINTN MapSize = 0, MapKey, DescSize;
    uint32_t DescVersion;
    Status = gBS->GetMemoryMap(&MapSize, NULL, &MapKey, &DescSize, &DescVersion);
    if (Status != EFI_BUFFER_TOO_SMALL)
        return Fail(L"GetMemoryMap", Status);
    UINTN MapCapacity = MapSize + 64 * DescSize;
    uint8_t *Map = AllocPages(PAGES(MapCapacity), EfiLoaderData);
    if (!Map)
        return Fail(L"out of memory", EFI_OUT_OF_RESOURCES);
    MapSize = MapCapacity;
    Status = gBS->GetMemoryMap(&MapSize, (EFI_MEMORY_DESCRIPTOR *)Map, &MapKey, &DescSize, &DescVersion);
    if (EFI_ERROR(Status))
        return Fail(L"GetMemoryMap", Status);

    // Page tables.
    uint64_t *Pml4 = AllocTable();
    if (!Pml4)
        return Fail(L"out of memory", EFI_OUT_OF_RESOURCES);
    uint64_t Top = PhysicalTop(Map, MapSize, DescSize, &Lb->Framebuffer);
    if (!MapPhysical(Pml4, Top))
        return Fail(L"out of memory for page tables", EFI_OUT_OF_RESOURCES);
    for (uint64_t Off = 0; Off < Kernel.ImageSize; Off += PAGE_SIZE)
        if (!MapPage4K(Pml4, Kernel.VirtualBase + Off, Kernel.PhysicalBase + Off))
            return Fail(L"out of memory for page tables", EFI_OUT_OF_RESOURCES);

    Print(L"Starting the OnoOS kernel...\r\n");

    // Final memory map and exit from boot services. No boot service (and no
    // console output) may be used after a successful ExitBootServices().
    for (int Attempt = 0; ; Attempt++) {
        MapSize = MapCapacity;
        Status = gBS->GetMemoryMap(&MapSize, (EFI_MEMORY_DESCRIPTOR *)Map, &MapKey, &DescSize, &DescVersion);
        if (EFI_ERROR(Status))
            return Fail(L"GetMemoryMap", Status);
        Status = gBS->ExitBootServices(ImageHandle, MapKey);
        if (!EFI_ERROR(Status))
            break;
        if (Attempt == 2)
            return Fail(L"ExitBootServices", Status);
    }

    Lb->MemoryMap = (uint64_t)Map;
    Lb->MemoryMapSize = MapSize;
    Lb->DescriptorSize = DescSize;
    Lb->DescriptorVersion = DescVersion;

    // Switch to our page tables and enter the kernel. The loader's code and
    // stack stay reachable through the identity map until the kernel has
    // switched to its own stack and page tables.
    __asm__ volatile(
        "cli\n\t"
        "mov %0, %%cr3\n\t"
        "mov %1, %%rcx\n\t"
        "jmp *%2\n\t"
        :
        : "r"((uint64_t)Pml4), "r"((uint64_t)Lb), "r"(Kernel.Entry)
        : "rcx", "memory");

    __builtin_unreachable();
}
