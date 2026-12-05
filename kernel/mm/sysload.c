// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel-mode image loader (see <onoos/ldr.h>). Written from the public
// "PE Format" specification.
//
// Order of operations, chosen so that nothing unverified ever runs:
//   1. read the whole file into nonpaged pool (one immutable copy);
//   2. code integrity checks THAT copy (no re-read: no time-of-check /
//      time-of-use window);
//   3. strict header checks (x86-64, native subsystem, ASLR and NX
//      compatible, no section both writable and executable, every range
//      inside the file and the image);
//   4. copy into fresh read-write, no-execute system pages, relocate,
//      resolve imports against the kernel's own export table;
//   5. only then make code pages executable (and read-only), read-only data
//      read-only, and leave the rest no-execute.

#include <onoos/ci.h>
#include <onoos/io.h>
#include <onoos/ke.h>
#include <onoos/ldr.h>
#include <onoos/mm.h>
#include <onoos/pe.h>

#define LDR_TAG POOL_TAG('L', 'd', 'r', 'M')
#define LDR_MAX_IMAGE (64ULL << 20)

extern const uint8_t __ImageBase[];   // the kernel's own image (lld-link)

static LIST_ENTRY MmLoadedModuleList = { &MmLoadedModuleList, &MmLoadedModuleList };
static KSPIN_LOCK MmLoadedModuleLock;

static char Upper(char C) { return (C >= 'a' && C <= 'z') ? (char)(C - 'a' + 'A') : C; }

static bool NamesEqual(const char *A, const char *B)
{
    for (;; A++, B++) {
        if (Upper(*A) != Upper(*B))
            return false;
        if (!*A)
            return true;
    }
}

static const char *BaseName(const char *Path)
{
    const char *B = Path;
    for (const char *P = Path; *P; P++)
        if (*P == '\\' || *P == '/')
            B = P + 1;
    return B;
}

LDR_MODULE *MmFindLoadedModule(const char *Name)
{
    LDR_MODULE *Found = NULL;
    KIRQL Old;
    KeAcquireSpinLock(&MmLoadedModuleLock, &Old);
    for (LIST_ENTRY *E = MmLoadedModuleList.Flink; E != &MmLoadedModuleList && !Found; E = E->Flink) {
        LDR_MODULE *M = CONTAINING_RECORD(E, LDR_MODULE, Links);
        if (NamesEqual(M->Name, Name))
            Found = M;
    }
    KeReleaseSpinLock(&MmLoadedModuleLock, Old);
    return Found;
}

LDR_MODULE *MmFindModuleByAddress(const void *Address)
{
    LDR_MODULE *Found = NULL;
    uint64_t A = (uint64_t)Address;
    KIRQL Old;
    KeAcquireSpinLock(&MmLoadedModuleLock, &Old);
    for (LIST_ENTRY *E = MmLoadedModuleList.Flink; E != &MmLoadedModuleList && !Found; E = E->Flink) {
        LDR_MODULE *M = CONTAINING_RECORD(E, LDR_MODULE, Links);
        if (A >= (uint64_t)M->Base && A - (uint64_t)M->Base < M->Size)
            Found = M;
    }
    KeReleaseSpinLock(&MmLoadedModuleLock, Old);
    return Found;
}

// ---------------------------------------------------------------------------
// Kernel exports
// ---------------------------------------------------------------------------

static const PE_EXPORT_DIRECTORY *KernelExports(uint32_t *DirRva, uint32_t *DirSize)
{
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)__ImageBase;
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(__ImageBase + Dos->PeHeaderOffset);
    const PE_DATA_DIRECTORY *D = &Nt->OptionalHeader.DataDirectory[PE_DIR_EXPORT];
    *DirRva = D->VirtualAddress;
    *DirSize = D->Size;
    return D->Size ? (const PE_EXPORT_DIRECTORY *)(__ImageBase + D->VirtualAddress) : NULL;
}

// Export of the kernel by name or ordinal; forwarders are not supported.
static void *KernelExport(const char *Name, uint32_t Ordinal)
{
    uint32_t DirRva, DirSize;
    const PE_EXPORT_DIRECTORY *Ex = KernelExports(&DirRva, &DirSize);
    if (!Ex)
        return NULL;
    const uint32_t *Functions = (const uint32_t *)(__ImageBase + Ex->AddressOfFunctions);
    uint32_t Index;
    if (Name) {
        const uint32_t *Names = (const uint32_t *)(__ImageBase + Ex->AddressOfNames);
        const uint16_t *Ordinals = (const uint16_t *)(__ImageBase + Ex->AddressOfNameOrdinals);
        int64_t Lo = 0, Hi = (int64_t)Ex->NumberOfNames - 1;
        Index = UINT32_MAX;
        while (Lo <= Hi) {                       // names are sorted (byte order)
            int64_t Mid = (Lo + Hi) / 2;
            const char *N = (const char *)(__ImageBase + Names[Mid]);
            int C = 0;
            for (size_t i = 0;; i++) {
                C = (unsigned char)Name[i] - (unsigned char)N[i];
                if (C || !Name[i])
                    break;
            }
            if (C == 0) {
                Index = Ordinals[Mid];
                break;
            }
            if (C < 0)
                Hi = Mid - 1;
            else
                Lo = Mid + 1;
        }
    } else {
        Index = Ordinal - Ex->Base;
    }
    if (Index >= Ex->NumberOfFunctions)
        return NULL;
    uint32_t Rva = Functions[Index];
    if (!Rva || (Rva >= DirRva && Rva < DirRva + DirSize))
        return NULL;
    return (void *)(__ImageBase + Rva);
}

// Driver imports are bound to ONOKRNL.EXE. "ntoskrnl.exe" and "hal.dll" are
// accepted as aliases, as Windows drivers name them.
static bool IsKernelModuleName(const char *Name)
{
    return NamesEqual(Name, "ONOKRNL.EXE") || NamesEqual(Name, "ntoskrnl.exe") || NamesEqual(Name, "hal.dll");
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

typedef struct {
    const uint8_t *File;
    uint64_t FileSize;
    uint8_t *Base;
    uint64_t ImageSize;
    const PE_NT_HEADERS64 *Nt;           // in the file copy
    const PE_SECTION_HEADER *Sections;   // in the file copy
    const char *Name;
} LOAD_CONTEXT;

static NTSTATUS Fail(LOAD_CONTEXT *C, const char *Why)
{
    KdPrint("ldr: %s: %s\n", C->Name, Why);
    return STATUS_INVALID_IMAGE_FORMAT;
}

// [Rva, Rva + Size) inside the mapped image?
static bool InImage(const LOAD_CONTEXT *C, uint64_t Rva, uint64_t Size)
{
    return Rva <= C->ImageSize && Size <= C->ImageSize - Rva;
}

static NTSTATUS CheckHeaders(LOAD_CONTEXT *C)
{
    const uint8_t *F = C->File;
    if (C->FileSize < sizeof(PE_DOS_HEADER))
        return Fail(C, "file too small");
    uint32_t PeOff = ((const PE_DOS_HEADER *)F)->PeHeaderOffset;
    if (PeOff > C->FileSize || C->FileSize - PeOff < sizeof(PE_NT_HEADERS64))
        return Fail(C, "truncated PE header");
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(F + PeOff);
    const PE_OPTIONAL_HEADER64 *O = &Nt->OptionalHeader;
    if (Nt->FileHeader.Machine != PE_MACHINE_AMD64 || O->Magic != PE_OPT_MAGIC_PE32PLUS)
        return Fail(C, "not an x86-64 PE32+ image");
    if (O->Subsystem != PE_SUBSYSTEM_NATIVE)
        return Fail(C, "not a native (kernel-mode) image");
    if ((O->DllCharacteristics & (PE_DLLCHAR_DYNAMIC_BASE | PE_DLLCHAR_NX_COMPAT)) !=
        (PE_DLLCHAR_DYNAMIC_BASE | PE_DLLCHAR_NX_COMPAT))
        return Fail(C, "must be built with /DYNAMICBASE and /NXCOMPAT");
    if (O->SectionAlignment != PAGE_SIZE)
        return Fail(C, "section alignment must be 4096");
    if (O->NumberOfRvaAndSizes < PE_DIR_BASERELOC + 1 || O->NumberOfRvaAndSizes > 16)
        return Fail(C, "bad data directory count");
    if (!O->SizeOfImage || O->SizeOfImage > LDR_MAX_IMAGE || O->SizeOfHeaders > O->SizeOfImage ||
        O->SizeOfHeaders > C->FileSize)
        return Fail(C, "bad image size");
    uint64_t SecOff = (uint64_t)PeOff + 4 + sizeof(PE_FILE_HEADER) + Nt->FileHeader.SizeOfOptionalHeader;
    uint64_t SecCount = Nt->FileHeader.NumberOfSections;
    if (Nt->FileHeader.SizeOfOptionalHeader < sizeof(PE_OPTIONAL_HEADER64) - 16 * 8 + O->NumberOfRvaAndSizes * 8 ||
        !SecCount || SecCount > 96 || SecOff + SecCount * sizeof(PE_SECTION_HEADER) > O->SizeOfHeaders)
        return Fail(C, "bad section table");

    C->Nt = Nt;
    C->Sections = (const PE_SECTION_HEADER *)(F + SecOff);
    C->ImageSize = ALIGN_UP(O->SizeOfImage, PAGE_SIZE);

    uint64_t PrevEnd = ALIGN_UP(O->SizeOfHeaders, PAGE_SIZE);
    for (uint64_t i = 0; i < SecCount; i++) {
        const PE_SECTION_HEADER *S = &C->Sections[i];
        uint64_t VSize = S->VirtualSize ? S->VirtualSize : S->SizeOfRawData;
        if ((S->VirtualAddress & (PAGE_SIZE - 1)) || S->VirtualAddress < PrevEnd ||
            !InImage(C, S->VirtualAddress, VSize))
            return Fail(C, "section outside the image or overlapping");
        if (S->SizeOfRawData && (S->PointerToRawData > C->FileSize ||
                                 S->SizeOfRawData > C->FileSize - S->PointerToRawData))
            return Fail(C, "section data outside the file");
        if ((S->Characteristics & PE_SCN_MEM_WRITE) && (S->Characteristics & PE_SCN_MEM_EXECUTE))
            return Fail(C, "section is both writable and executable (W^X)");
        PrevEnd = S->VirtualAddress + ALIGN_UP(VSize, PAGE_SIZE);
    }
    uint32_t Entry = O->AddressOfEntryPoint;
    bool EntryInCode = false;
    for (uint64_t i = 0; i < SecCount; i++) {
        const PE_SECTION_HEADER *S = &C->Sections[i];
        uint64_t VSize = S->VirtualSize ? S->VirtualSize : S->SizeOfRawData;
        if ((S->Characteristics & PE_SCN_MEM_EXECUTE) && Entry >= S->VirtualAddress &&
            Entry - S->VirtualAddress < VSize)
            EntryInCode = true;
    }
    if (!EntryInCode)
        return Fail(C, "entry point is not in an executable section");
    return STATUS_SUCCESS;
}

static const PE_DATA_DIRECTORY *Dir(const LOAD_CONTEXT *C, unsigned Index)
{
    return Index < C->Nt->OptionalHeader.NumberOfRvaAndSizes ? &C->Nt->OptionalHeader.DataDirectory[Index] : NULL;
}

static NTSTATUS Relocate(LOAD_CONTEXT *C)
{
    int64_t Delta = (int64_t)((uint64_t)C->Base - C->Nt->OptionalHeader.ImageBase);
    const PE_DATA_DIRECTORY *D = Dir(C, PE_DIR_BASERELOC);
    if (!D || !D->Size) {
        // A position-independent image may simply have nothing to fix up;
        // one linked with /FIXED cannot move.
        if (Delta && (C->Nt->FileHeader.Characteristics & PE_FILE_RELOCS_STRIPPED))
            return Fail(C, "relocations stripped, cannot load at a random address");
        return STATUS_SUCCESS;
    }
    if (!InImage(C, D->VirtualAddress, D->Size))
        return Fail(C, "relocations outside the image");
    uint64_t Off = 0;
    while (Off + sizeof(PE_BASE_RELOCATION_BLOCK) <= D->Size) {
        const PE_BASE_RELOCATION_BLOCK *B = (const PE_BASE_RELOCATION_BLOCK *)(C->Base + D->VirtualAddress + Off);
        if (B->BlockSize < sizeof(*B) || B->BlockSize > D->Size - Off || (B->BlockSize & 1))
            return Fail(C, "bad relocation block");
        const uint16_t *E = (const uint16_t *)(B + 1);
        uint64_t Count = (B->BlockSize - sizeof(*B)) / 2;
        for (uint64_t i = 0; i < Count; i++) {
            unsigned Type = E[i] >> 12;
            uint64_t Rva = (uint64_t)B->PageRva + (E[i] & 0xFFF);
            if (Type == PE_REL_BASED_ABSOLUTE)
                continue;
            if (Type != PE_REL_BASED_DIR64 || !InImage(C, Rva, 8))
                return Fail(C, "unsupported or out-of-range relocation");
            uint64_t *P = (uint64_t *)(C->Base + Rva);
            *P += (uint64_t)Delta;
        }
        Off += B->BlockSize;
    }
    return STATUS_SUCCESS;
}

// NUL-terminated string at Rva, inside the image?
static const char *ImageString(const LOAD_CONTEXT *C, uint64_t Rva, uint64_t Max)
{
    if (Rva >= C->ImageSize)
        return NULL;
    const char *S = (const char *)(C->Base + Rva);
    for (uint64_t i = 0; i < Max && Rva + i < C->ImageSize; i++)
        if (!S[i])
            return S;
    return NULL;
}

static NTSTATUS ResolveImports(LOAD_CONTEXT *C)
{
    const PE_DATA_DIRECTORY *D = Dir(C, PE_DIR_IMPORT);
    if (!D || !D->Size)
        return STATUS_SUCCESS;
    if (!InImage(C, D->VirtualAddress, D->Size))
        return Fail(C, "imports outside the image");
    for (uint64_t Off = 0; Off + sizeof(PE_IMPORT_DESCRIPTOR) <= D->Size; Off += sizeof(PE_IMPORT_DESCRIPTOR)) {
        const PE_IMPORT_DESCRIPTOR *Imp = (const PE_IMPORT_DESCRIPTOR *)(C->Base + D->VirtualAddress + Off);
        if (!Imp->Name && !Imp->FirstThunk)
            return STATUS_SUCCESS;
        const char *Dll = ImageString(C, Imp->Name, 64);
        if (!Dll)
            return Fail(C, "bad import name");
        if (!IsKernelModuleName(Dll)) {
            KdPrint("ldr: %s: imports from %s, only the kernel can be imported from\n", C->Name, Dll);
            return STATUS_DLL_NOT_FOUND;
        }
        uint32_t Lookup = Imp->OriginalFirstThunk ? Imp->OriginalFirstThunk : Imp->FirstThunk;
        for (uint64_t i = 0;; i++) {
            if (!InImage(C, Lookup + i * 8, 8) || !InImage(C, Imp->FirstThunk + i * 8, 8))
                return Fail(C, "import table outside the image");
            uint64_t Entry = *(const uint64_t *)(C->Base + Lookup + i * 8);
            if (!Entry)
                break;
            void *Target;
            const char *Sym = NULL;
            if (Entry & PE_IMPORT_BY_ORDINAL64) {
                Target = KernelExport(NULL, (uint32_t)(Entry & 0xFFFF));
            } else {
                Sym = ImageString(C, (Entry & 0x7FFFFFFF) + 2, 256);
                if (!Sym)
                    return Fail(C, "bad import entry");
                Target = KernelExport(Sym, 0);
            }
            if (!Target) {
                KdPrint("ldr: %s: %s!%s not exported by the kernel\n", C->Name, Dll, Sym ? Sym : "#ordinal");
                return STATUS_PROCEDURE_NOT_FOUND;
            }
            *(uint64_t *)(C->Base + Imp->FirstThunk + i * 8) = (uint64_t)Target;
        }
    }
    return Fail(C, "unterminated import directory");
}

// Final page protections. Pages start RW + NX (MmAllocateNonPagedMemory).
static void ProtectImage(LOAD_CONTEXT *C)
{
    uint64_t Pages = C->ImageSize / PAGE_SIZE;
    for (uint64_t P = 0; P < Pages; P++) {
        uint64_t Rva = P * PAGE_SIZE;
        uint32_t Chars = 0;   // headers and gaps: read-only data
        for (unsigned i = 0; i < C->Nt->FileHeader.NumberOfSections; i++) {
            const PE_SECTION_HEADER *S = &C->Sections[i];
            uint64_t VSize = ALIGN_UP(S->VirtualSize ? S->VirtualSize : S->SizeOfRawData, PAGE_SIZE);
            if (Rva >= S->VirtualAddress && Rva - S->VirtualAddress < VSize)
                Chars = S->Characteristics;
        }
        uint64_t *Pte = MiGetPte(0, (uint64_t)C->Base + Rva, false);
        uint64_t V = *Pte & ~(PTE_WRITE | PTE_NX);
        if (Chars & PE_SCN_MEM_EXECUTE)
            ;                                   // R-X
        else if (Chars & PE_SCN_MEM_WRITE)
            V |= PTE_WRITE | PTE_NX;            // RW-
        else
            V |= PTE_NX;                        // R--
        *Pte = V;
    }
    KeFlushTlbRange(NULL, (uint64_t)C->Base, Pages);
}

// Makes kernel pages (image or non-paged memory, 4 KiB mappings) read-only
// or writable again, on every processor. Used for the control-flow guard
// state and bitmaps (ke/guard.c).
void MmSetKernelPagesWritable(void *Va, size_t Size, bool Writable)
{
    uint64_t Start = ALIGN_DOWN((uint64_t)Va, PAGE_SIZE);
    uint64_t Pages = (ALIGN_UP((uint64_t)Va + Size, PAGE_SIZE) - Start) / PAGE_SIZE;
    for (uint64_t P = 0; P < Pages; P++) {
        uint64_t *Pte = MiGetPte(0, Start + P * PAGE_SIZE, false);
        if (!Pte || !(*Pte & PTE_PRESENT) || (*Pte & PTE_LARGE))
            KeBugCheck(KE_STOP_SECURITY_CHECK_FAILURE, KE_SECURITY_CHECK_GUARD_ICALL, Start + P * PAGE_SIZE, 1, 0);
        *Pte = Writable ? (*Pte | PTE_WRITE) : (*Pte & ~PTE_WRITE);
    }
    KeFlushTlbRange(NULL, Start, Pages);
}

NTSTATUS MmLoadSystemImage(const char *Path, LDR_MODULE **Out)
{
    *Out = NULL;
    const char *Name = BaseName(Path);
    if (MmFindLoadedModule(Name))
        return STATUS_IMAGE_ALREADY_LOADED;

    void *File;
    uint64_t FileSize;
    NTSTATUS Status = IoLoadFile(Path, &File, &FileSize);
    if (!NT_SUCCESS(Status))
        return Status;

    LOAD_CONTEXT C = { .File = File, .FileSize = FileSize, .Name = Name };
    CI_VALIDATION Ci;
    Status = CiValidateImage(Name, File, FileSize, ONOSIG_USAGE_DRIVER, &Ci);
    if (NT_SUCCESS(Status))
        Status = CheckHeaders(&C);
    LDR_MODULE *M = NULL;
    if (NT_SUCCESS(Status)) {
        M = ExAllocatePoolWithTag(sizeof(*M), LDR_TAG);
        C.Base = M ? MmAllocateNonPagedMemory(C.ImageSize) : NULL;
        if (!C.Base)
            Status = STATUS_INSUFFICIENT_RESOURCES;
    }
    if (NT_SUCCESS(Status)) {
        const PE_OPTIONAL_HEADER64 *O = &C.Nt->OptionalHeader;
        memcpy(C.Base, C.File, O->SizeOfHeaders);
        for (unsigned i = 0; i < C.Nt->FileHeader.NumberOfSections; i++) {
            const PE_SECTION_HEADER *S = &C.Sections[i];
            uint64_t VSize = S->VirtualSize ? S->VirtualSize : S->SizeOfRawData;
            uint64_t Copy = S->SizeOfRawData < VSize ? S->SizeOfRawData : VSize;
            if (!(S->Characteristics & PE_SCN_CNT_UNINITIALIZED_DATA) && Copy)
                memcpy(C.Base + S->VirtualAddress, C.File + S->PointerToRawData, Copy);
        }
        // From here on, headers/sections are read from the private copy.
        C.Nt = (const PE_NT_HEADERS64 *)(C.Base + ((const uint8_t *)C.Nt - C.File));
        C.Sections = (const PE_SECTION_HEADER *)(C.Base + ((const uint8_t *)C.Sections - C.File));
        Status = Relocate(&C);
        if (NT_SUCCESS(Status))
            Status = ResolveImports(&C);
        // Control-flow guard: its valid call targets, and its guard
        // pointers aimed at the kernel's checks (before they turn read-only).
        if (NT_SUCCESS(Status))
            Status = KiGuardRegisterImage(C.Base, C.ImageSize);
        // CET: landing pads for kernel indirect branch tracking.
        if (NT_SUCCESS(Status)) {
            Status = KiCetCheckDriverImage(C.Base, C.ImageSize, Name);
            if (!NT_SUCCESS(Status))
                KiGuardUnregisterImage(C.Base);
        }
    }
    if (!NT_SUCCESS(Status)) {
        if (C.Base)
            MmFreeNonPagedMemory(C.Base, C.ImageSize);
        if (M)
            ExFreePoolWithTag(M, LDR_TAG);
        ExFreePoolWithTag(File, IO_FILE_TAG);
        return Status;
    }

    ProtectImage(&C);
    memset(M, 0, sizeof(*M));
    M->Base = C.Base;
    M->Size = C.ImageSize;
    M->EntryPoint = C.Base + C.Nt->OptionalHeader.AddressOfEntryPoint;
    RtlFormatString(M->Name, sizeof(M->Name), "%s", Name);
    memcpy(M->Digest, Ci.Digest, sizeof(M->Digest));
    M->Signer = Ci.Signer;
    ExFreePoolWithTag(File, IO_FILE_TAG);

    KIRQL Old;
    KeAcquireSpinLock(&MmLoadedModuleLock, &Old);
    InsertTailList(&MmLoadedModuleList, &M->Links);
    KeReleaseSpinLock(&MmLoadedModuleLock, Old);

    KdPrint("ldr: %s loaded at %p (%llu KiB), signed by %s\n", M->Name, M->Base, M->Size >> 10, M->Signer);
    *Out = M;
    return STATUS_SUCCESS;
}

void MmUnloadSystemImage(LDR_MODULE *M)
{
    KiGuardUnregisterImage(M->Base);
    KIRQL Old;
    KeAcquireSpinLock(&MmLoadedModuleLock, &Old);
    RemoveEntryList(&M->Links);
    KeReleaseSpinLock(&MmLoadedModuleLock, Old);
    // Back to RW/NX before the pages return to the free list.
    for (uint64_t P = 0; P < M->Size / PAGE_SIZE; P++) {
        uint64_t *Pte = MiGetPte(0, (uint64_t)M->Base + P * PAGE_SIZE, false);
        *Pte = (*Pte | PTE_WRITE | PTE_NX);
    }
    KeFlushTlbRange(NULL, (uint64_t)M->Base, M->Size / PAGE_SIZE);
    MmFreeNonPagedMemory(M->Base, M->Size);
    ExFreePoolWithTag(M, LDR_TAG);
}
