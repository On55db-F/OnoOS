// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot self-tests for sections, mapped files, image sharing, copy-on-write,
// working-set trimming and the memory statistics. They run once the I/O
// manager and the process manager are up, before the first user process.

#include "mi.h"
#include <onoos/ps.h>
#include <onoos/pe.h>
#include <onoos/amd64.h>

void KiSelfTestCheck(bool Ok, const char *What);
#define Check KiSelfTestCheck

#define TEST_TAG POOL_TAG('M', 'm', 'T', 's')

static KPROCESS *NewProcess(const char *Name)
{
    KPROCESS *P = ExAllocatePoolZero(sizeof(KPROCESS), TEST_TAG);
    if (!P)
        return NULL;
    KeInitializeProcess(P, KE_DEFAULT_PRIORITY, Name);
    if (!NT_SUCCESS(MmCreateProcessAddressSpace(P))) {
        ExFreePoolWithTag(P, TEST_TAG);
        return NULL;
    }
    return P;
}

static void DeleteProcess(KPROCESS *P)
{
    MmDeleteProcessAddressSpace(P);
    ExFreePoolWithTag(P, TEST_TAG);
}

// Reads/writes a user address of P from the kernel (attaching to P).
static NTSTATUS ReadIn(KPROCESS *P, uint64_t Va, void *Buffer, size_t Length)
{
    KAPC_STATE Apc;
    KeStackAttachProcess(P, &Apc);
    NTSTATUS S = MmCopyFromUser(Buffer, (void *)Va, Length);
    KeUnstackDetachProcess(&Apc);
    return S;
}

static NTSTATUS WriteIn(KPROCESS *P, uint64_t Va, const void *Buffer, size_t Length)
{
    KAPC_STATE Apc;
    KeStackAttachProcess(P, &Apc);
    NTSTATUS S = MmCopyToUser((void *)Va, Buffer, Length);
    KeUnstackDetachProcess(&Apc);
    return S;
}

static MEMORY_BASIC_INFORMATION Query(KPROCESS *P, uint64_t Va)
{
    MEMORY_BASIC_INFORMATION Mbi;
    MmQueryVirtualMemory(P, (void *)Va, &Mbi);
    return Mbi;
}

// --- Memory-backed sections: shared memory and copy-on-write ----------------

static void TestSharedMemory(KPROCESS *A, KPROCESS *B)
{
    SECTION *S;
    NTSTATUS St = MmCreateSection(KernelMode, NULL, 0x10000, PAGE_READWRITE, SEC_COMMIT, NULL, &S);
    Check(NT_SUCCESS(St), "section: create a 64 KiB memory-backed section");
    if (!NT_SUCCESS(St))
        return;

    void *BaseA = NULL, *BaseB = NULL, *BaseC = NULL;
    size_t SizeA = 0, SizeB = 0x2000, SizeC = 0;
    uint64_t Offset = 0, OffsetB = 0x1000, OffsetC = 0;
    NTSTATUS Sa = MmMapViewOfSection(S, A, &BaseA, &Offset, &SizeA, 0, PAGE_READWRITE);
    NTSTATUS Sb = MmMapViewOfSection(S, B, &BaseB, &OffsetB, &SizeB, 0, PAGE_READWRITE);
    NTSTATUS Sc = MmMapViewOfSection(S, B, &BaseC, &OffsetC, &SizeC, 0, PAGE_WRITECOPY);
    Check(NT_SUCCESS(Sa) && NT_SUCCESS(Sb) && NT_SUCCESS(Sc) && SizeA == 0x10000 && SizeC == 0x10000 &&
          OffsetB == 0 && SizeB == 0x3000 && ((uint64_t)BaseA & 0xFFFF) == 0,
          "section: map views in two processes (offset rounded down to 64 KiB, size 0 = whole)");

    uint64_t Value = 0x5EC710115EC71011ULL, Back = 0, Zero = 1;
    St = WriteIn(A, (uint64_t)BaseA + 0x1008, &Value, 8);
    ReadIn(B, (uint64_t)BaseB + 0x1008, &Back, 8);
    ReadIn(B, (uint64_t)BaseB + 0x2000, &Zero, 8);
    Check(NT_SUCCESS(St) && Back == Value && Zero == 0 &&
          MmGetUserPagePhysical(A, (uint64_t)BaseA + 0x1000) == MmGetUserPagePhysical(B, (uint64_t)BaseB + 0x1000),
          "section: a write in one process is seen by the other (same physical page)");

    MEMORY_BASIC_INFORMATION Mbi = Query(B, (uint64_t)BaseB);
    Check(Mbi.Type == MEM_MAPPED && Mbi.State == MEM_COMMIT && Mbi.Protect == PAGE_READWRITE &&
          Mbi.AllocationBase == BaseB, "section: a view queries as MEM_MAPPED");

    // Copy-on-write view of the same section.
    uint64_t Mine = 0xC0FFEE, InC = 0, InA = 0;
    ReadIn(B, (uint64_t)BaseC + 0x1008, &InC, 8);
    uint64_t SharedPa = MmGetUserPagePhysical(B, (uint64_t)BaseC + 0x1000);
    St = WriteIn(B, (uint64_t)BaseC + 0x1008, &Mine, 8);
    ReadIn(A, (uint64_t)BaseA + 0x1008, &InA, 8);
    uint64_t CopyPa = MmGetUserPagePhysical(B, (uint64_t)BaseC + 0x1000);
    Mbi = Query(B, (uint64_t)BaseC + 0x1000);
    Check(InC == Value && NT_SUCCESS(St) && InA == Value && SharedPa && CopyPa && CopyPa != SharedPa &&
          Mbi.Protect == PAGE_READWRITE && Query(B, (uint64_t)BaseC).Protect == PAGE_WRITECOPY,
          "cow: a write to a write-copy view makes a private copy, the section is unchanged");

    // Rights: a read-only view cannot be written; no shared write on a
    // read-only section; views cannot be freed with NtFreeVirtualMemory.
    void *BaseR = NULL;
    size_t SizeR = 0x1000;
    uint64_t OffsetR = 0;
    MmMapViewOfSection(S, A, &BaseR, &OffsetR, &SizeR, 0, PAGE_READONLY);
    NTSTATUS Wr = WriteIn(A, (uint64_t)BaseR + 8, &Mine, 8);
    size_t Zero0 = 0;
    void *FreeBase = BaseR;
    NTSTATUS Fr = MmFreeVirtualMemory(A, &FreeBase, &Zero0, MEM_RELEASE);
    Check(Wr == STATUS_ACCESS_VIOLATION && Fr == STATUS_UNABLE_TO_DELETE_SECTION,
          "section: read-only views refuse writes, views are not freed by NtFreeVirtualMemory");

    Check(NT_SUCCESS(MmUnmapViewOfSection(A, BaseR)) && NT_SUCCESS(MmUnmapViewOfSection(A, BaseA)) &&
          NT_SUCCESS(MmUnmapViewOfSection(B, BaseB)) && NT_SUCCESS(MmUnmapViewOfSection(B, BaseC)) &&
          MmUnmapViewOfSection(B, BaseC) == STATUS_NOT_MAPPED_VIEW,
          "section: unmap views");
    ObDereferenceObject(S);
}

// --- Image sections: sharing, copy-on-write, relocation -----------------------

static uint64_t FirstPageWith(MI_SEGMENT *Seg, uint16_t Protect)
{
    for (uint64_t i = 0; i < Seg->PageCount; i++)
        if (Seg->ImagePages[i].Protect == Protect)
            return i;
    return UINT64_MAX;
}

// Returns the RVA of the first DIR64 fixup of the image, or 0.
static uint64_t FirstFixup(const uint8_t *Image)
{
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + ((PE_DOS_HEADER *)Image)->PeHeaderOffset);
    PE_DATA_DIRECTORY *Dir = &Nt->OptionalHeader.DataDirectory[PE_DIR_BASERELOC];
    if (Nt->OptionalHeader.NumberOfRvaAndSizes <= PE_DIR_BASERELOC || !Dir->Size)
        return 0;
    const PE_BASE_RELOCATION_BLOCK *Block = (const void *)(Image + Dir->VirtualAddress);
    const uint16_t *Entry = (const uint16_t *)(Block + 1);
    for (uint32_t i = 0; i < (Block->BlockSize - sizeof(*Block)) / 2; i++)
        if ((Entry[i] >> 12) == PE_REL_BASED_DIR64)
            return Block->PageRva + (Entry[i] & 0xFFF);
    return 0;
}

static void TestImageSections(KPROCESS *A, KPROCESS *B)
{
    SECTION *S1, *S2;
    NTSTATUS St1 = PsOpenSystemImageSection("NTDLL.DLL", &S1);
    NTSTATUS St2 = PsOpenSystemImageSection("ntdll.dll", &S2);
    Check(NT_SUCCESS(St1) && NT_SUCCESS(St2) && S1 != S2 && S1->Segment == S2->Segment,
          "image: two sections for NTDLL.DLL share one cached segment");
    if (!NT_SUCCESS(St1) || !NT_SUCCESS(St2))
        return;
    MI_SEGMENT *Seg = S1->Segment;
    MM_IMAGE_INFORMATION Info;
    MmGetImageInformation(S1, &Info);

    void *BaseA = NULL, *BaseB = NULL;
    size_t SizeA = 0, SizeB = 0;
    NTSTATUS Ma = MmMapViewOfSection(S1, A, &BaseA, NULL, &SizeA, 0, 0);
    NTSTATUS Mb = MmMapViewOfSection(S2, B, &BaseB, NULL, &SizeB, 0, 0);
    Check(Ma == STATUS_SUCCESS && Mb == STATUS_SUCCESS && (uint64_t)BaseA == Info.ImageBase &&
          BaseA == BaseB && SizeA == Info.SizeOfImage, "image: mapped at its preferred base in two processes");

    // Code: the same physical page in both processes.
    uint64_t Code = FirstPageWith(Seg, PAGE_EXECUTE_READ);
    uint64_t CodeVa = (uint64_t)BaseA + Code * PAGE_SIZE;
    uint8_t BytesA[16], BytesB[16];
    ReadIn(A, CodeVa, BytesA, sizeof(BytesA));
    ReadIn(B, CodeVa, BytesB, sizeof(BytesB));
    uint64_t PaA = MmGetUserPagePhysical(A, CodeVa), PaB = MmGetUserPagePhysical(B, CodeVa);
    Check(Code != UINT64_MAX && PaA && PaA == PaB && !memcmp(BytesA, BytesB, sizeof(BytesA)) &&
          MiGetPageReferenceCount(PaA) >= 3,
          "image: both processes run ntdll code from the same physical page");

    MEMORY_BASIC_INFORMATION Mbi = Query(A, CodeVa);
    Check(Mbi.Type == MEM_IMAGE && Mbi.AllocationProtect == PAGE_EXECUTE_WRITECOPY &&
          Mbi.Protect == PAGE_EXECUTE_READ && Mbi.AllocationBase == BaseA &&
          Query(A, (uint64_t)BaseA).Protect == PAGE_READONLY,
          "image: views query as MEM_IMAGE, with each section's protection");

    uint64_t Fetch = 0;
    Check(WriteIn(A, CodeVa, &Fetch, 1) == STATUS_ACCESS_VIOLATION,
          "image: code pages are not writable");

    // Data: copy-on-write.
    uint64_t Data = FirstPageWith(Seg, PAGE_WRITECOPY);
    Check(Data != UINT64_MAX, "image: ntdll has a writable (copy-on-write) data page");
    if (Data != UINT64_MAX) {
        uint64_t DataVa = (uint64_t)BaseA + Data * PAGE_SIZE;
        uint64_t Before = 0, Mark = 0xA11CE5EC, InB = 0, InA = 0;
        ReadIn(B, DataVa, &Before, 8);
        uint64_t Shared = MmGetUserPagePhysical(B, DataVa);
        NTSTATUS W = WriteIn(A, DataVa, &Mark, 8);
        ReadIn(A, DataVa, &InA, 8);
        ReadIn(B, DataVa, &InB, 8);
        uint64_t PrivateA = MmGetUserPagePhysical(A, DataVa);
        Check(NT_SUCCESS(W) && InA == Mark && InB == Before && PrivateA != Shared &&
              MmGetUserPagePhysical(B, DataVa) == Shared && Query(A, DataVa).Protect == PAGE_READWRITE,
              "cow: writing ntdll data gives the writer a private page, the other process keeps the shared one");
    }

    // A second mapping in B cannot use the preferred base: it is mapped
    // elsewhere and relocated in place.
    void *Moved = NULL, *SysView = NULL;
    size_t MovedSize = 0, SysSize = 0;
    NTSTATUS Mr = MmMapViewOfSection(S2, B, &Moved, NULL, &MovedSize, 0, 0);
    NTSTATUS Ms = MmMapViewInSystemSpace(S2, &SysView, &SysSize);
    uint64_t Fixup = NT_SUCCESS(Ms) ? FirstFixup(SysView) : 0;
    NTSTATUS Rl = STATUS_UNSUCCESSFUL;
    uint64_t Original = 0, Relocated = 0, HeaderBase = 0;
    uint64_t BaseField = 0;
    if (Mr == STATUS_IMAGE_NOT_AT_BASE && NT_SUCCESS(Ms)) {
        PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)((uint8_t *)SysView + ((PE_DOS_HEADER *)SysView)->PeHeaderOffset);
        BaseField = (uint64_t)((uint8_t *)&Nt->OptionalHeader.ImageBase - (uint8_t *)SysView);
        KAPC_STATE Apc;
        KeStackAttachProcess(B, &Apc);
        void *P = Moved;
        size_t Sz = MovedSize;
        uint32_t Old;
        Rl = MmProtectVirtualMemory(NULL, &P, &Sz, PAGE_WRITECOPY, &Old);
        if (NT_SUCCESS(Rl))
            Rl = MiRelocateImageView(SysView, SysSize, (uint64_t)Moved);
        if (Fixup)
            MmCopyFromUser(&Relocated, (uint8_t *)Moved + Fixup, 8);
        MmCopyFromUser(&HeaderBase, (uint8_t *)Moved + BaseField, 8);
        KeUnstackDetachProcess(&Apc);
        if (Fixup)
            memcpy(&Original, (uint8_t *)SysView + Fixup, 8);
    }
    KdPrint("  (relocation: mapped at %p, %s)\n", Moved, Fixup ? "with fixups" : "image without fixups");
    Check(Mr == STATUS_IMAGE_NOT_AT_BASE && Moved != BaseB && NT_SUCCESS(Rl) && HeaderBase == (uint64_t)Moved &&
          (!Fixup || Relocated == Original + ((uint64_t)Moved - Info.ImageBase)) &&
          MmGetUserPagePhysical(B, (uint64_t)Moved) != MmGetUserPagePhysical(B, (uint64_t)BaseB),
          "image: mapped away from its base (STATUS_IMAGE_NOT_AT_BASE) and relocated by copy-on-write");
    if (NT_SUCCESS(Ms))
        MmUnmapViewInSystemSpace(SysView);
    if (NT_SUCCESS(Mr))
        MmUnmapViewOfSection(B, Moved);

    // Working set: trim A; the shared pages come back from the section.
    uint64_t Resident = A->AddressSpace->ResidentPages;
    uint64_t Trimmed = MmTrimWorkingSets(A, MM_TRIM_ALL);
    uint64_t AfterTrim = A->AddressSpace->ResidentPages;
    uint8_t Again[16];
    ReadIn(A, CodeVa, Again, sizeof(Again));
    Check(Trimmed && AfterTrim == Resident - Trimmed && A->AddressSpace->ResidentPages == AfterTrim + 1 &&
          !memcmp(Again, BytesA, sizeof(Again)) && MmGetUserPagePhysical(A, CodeVa) == PaA,
          "working set: shared pages are trimmed and fault back in");

    MmUnmapViewOfSection(A, BaseA);
    MmUnmapViewOfSection(B, BaseB);

    // Nobody maps ntdll now: its clean pages can leave the cache and be read
    // again from the file.
    uint64_t Cached = Seg->ResidentPages;
    uint64_t Freed = MmTrimSectionCache();
    void *View = NULL;
    size_t ViewSize = 0;
    MmMapViewOfSection(S1, A, &View, NULL, &ViewSize, 0, 0);
    uint8_t Reread[16];
    NTSTATUS Rr = ReadIn(A, (uint64_t)View + Code * PAGE_SIZE, Reread, sizeof(Reread));
    Check(Cached && Freed >= Cached && NT_SUCCESS(Rr) && !memcmp(Reread, BytesA, sizeof(Reread)),
          "cache: unmapped image pages are freed and read back from the file");
    MmUnmapViewOfSection(A, View);
    ObDereferenceObject(S1);
    ObDereferenceObject(S2);
}

// --- Relocation of an image with fixups ------------------------------------------

static void TestRelocation(KPROCESS *P)
{
    SECTION *S;
    if (!NT_SUCCESS(PsOpenSystemImageSection("ONOINIT.EXE", &S))) {
        Check(false, "image: open ONOINIT.EXE");
        return;
    }
    MM_IMAGE_INFORMATION Info;
    MmGetImageInformation(S, &Info);
    void *SysView = NULL, *First = NULL, *Moved = NULL;
    size_t SysSize = 0, FirstSize = 0, MovedSize = 0;
    MmMapViewInSystemSpace(S, &SysView, &SysSize);
    NTSTATUS M1 = MmMapViewOfSection(S, P, &First, NULL, &FirstSize, 0, 0);
    NTSTATUS M2 = MmMapViewOfSection(S, P, &Moved, NULL, &MovedSize, 0, 0);
    uint64_t Fixup = SysView ? FirstFixup(SysView) : 0;
    uint64_t Original = 0, InFirst = 0, InMoved = 0;
    NTSTATUS Rl = STATUS_UNSUCCESSFUL;
    if (M2 == STATUS_IMAGE_NOT_AT_BASE && Fixup) {
        KAPC_STATE Apc;
        KeStackAttachProcess(P, &Apc);
        void *Base = Moved;
        size_t Size = MovedSize;
        uint32_t Old;
        Rl = MmProtectVirtualMemory(NULL, &Base, &Size, PAGE_WRITECOPY, &Old);
        if (NT_SUCCESS(Rl))
            Rl = MiRelocateImageView(SysView, SysSize, (uint64_t)Moved);
        MmCopyFromUser(&InFirst, (uint8_t *)First + Fixup, 8);
        MmCopyFromUser(&InMoved, (uint8_t *)Moved + Fixup, 8);
        KeUnstackDetachProcess(&Apc);
        memcpy(&Original, (uint8_t *)SysView + Fixup, 8);
    }
    uint64_t FixupPage = ALIGN_DOWN(Fixup, PAGE_SIZE);
    Check(M1 == STATUS_SUCCESS && M2 == STATUS_IMAGE_NOT_AT_BASE && Fixup && NT_SUCCESS(Rl) &&
          InFirst == Original && InMoved == Original + ((uint64_t)Moved - Info.ImageBase) &&
          MmGetUserPagePhysical(P, (uint64_t)Moved + FixupPage) !=
              MmGetUserPagePhysical(P, (uint64_t)First + FixupPage),
          "image: a second view is relocated, its fixup pages become private copies");
    if (SysView)
        MmUnmapViewInSystemSpace(SysView);
    if (NT_SUCCESS(M1))
        MmUnmapViewOfSection(P, First);
    if (NT_SUCCESS(M2))
        MmUnmapViewOfSection(P, Moved);
    ObDereferenceObject(S);
}

// --- Data views of a file --------------------------------------------------------

static void TestMappedFile(KPROCESS *A)
{
    IO_FILE *File;
    NTSTATUS St = IoOpenFile("\\SystemRoot\\SYSTEM\\NTDLL.DLL", &File);
    if (!NT_SUCCESS(St)) {
        KdPrint("  (no readable boot volume: mapped file test skipped)\n");
        return;
    }
    uint64_t FileSize = IoGetFileSize(File);
    uint8_t Expected[64];
    uint32_t Got = 0;
    uint64_t Probe = FileSize > 0x1100 ? 0x1000 : 0;
    IoReadFile(File, Probe, Expected, sizeof(Expected), &Got);

    SECTION *S;
    NTSTATUS Rw = MmCreateSection(KernelMode, NULL, 0, PAGE_READWRITE, 0, File, &S);
    St = MmCreateSection(KernelMode, NULL, 0, PAGE_READONLY, 0, File, &S);
    Check(Rw == STATUS_ACCESS_DENIED && NT_SUCCESS(St) && S->Size == FileSize,
          "file: read-only file mapping (no writable mapping of a read-only file system)");
    if (!NT_SUCCESS(St)) {
        IoCloseFile(File);
        return;
    }
    void *Ro = NULL, *Cow = NULL;
    size_t SizeRo = 0, SizeCow = 0;
    uint64_t Off = 0, OffCow = 0;
    NTSTATUS M1 = MmMapViewOfSection(S, A, &Ro, &Off, &SizeRo, 0, PAGE_READONLY);
    NTSTATUS M2 = MmMapViewOfSection(S, A, &Cow, &OffCow, &SizeCow, 0, PAGE_WRITECOPY);
    NTSTATUS M3 = MmMapViewOfSection(S, A, &(void *){ NULL }, &(uint64_t){ 0 }, &(size_t){ 0 }, 0, PAGE_READWRITE);
    uint8_t Mz[2] = { 0 }, Seen[64];
    ReadIn(A, (uint64_t)Ro, Mz, 2);
    ReadIn(A, (uint64_t)Ro + Probe, Seen, sizeof(Seen));
    Check(NT_SUCCESS(M1) && NT_SUCCESS(M2) && M3 == STATUS_SECTION_PROTECTION && Mz[0] == 'M' && Mz[1] == 'Z' &&
          Got == sizeof(Expected) && !memcmp(Seen, Expected, sizeof(Seen)),
          "file: a view shows the file's bytes, read on first touch");

    uint32_t Mark = 0x0DDBA11;
    NTSTATUS W1 = WriteIn(A, (uint64_t)Ro + Probe, &Mark, 4);
    NTSTATUS W2 = WriteIn(A, (uint64_t)Cow + Probe, &Mark, 4);
    uint32_t InRo = 0, InCow = 0;
    ReadIn(A, (uint64_t)Ro + Probe, &InRo, 4);
    ReadIn(A, (uint64_t)Cow + Probe, &InCow, 4);
    Check(W1 == STATUS_ACCESS_VIOLATION && NT_SUCCESS(W2) && InCow == Mark && !memcmp(&InRo, Expected, 4),
          "file: write-copy view takes private writes, the file view is unchanged");
    MmUnmapViewOfSection(A, Ro);
    MmUnmapViewOfSection(A, Cow);
    ObDereferenceObject(S);                 // closes the file
}

// --- The page file -----------------------------------------------------------

static void TestPageFile(KPROCESS *A)
{
    if (!MiPageFileActive()) {
        KdPrint("  (no page file: page file test skipped)\n");
        return;
    }
    enum { Pages = 64 };
    KAPC_STATE Apc;
    KeStackAttachProcess(A, &Apc);
    void *Base = NULL;
    size_t Size = Pages * PAGE_SIZE;
    MmAllocateVirtualMemory(NULL, &Base, &Size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (uint64_t i = 0; i < Pages; i++) {
        uint64_t Pattern[2] = { 0x5041474546494C45ULL ^ i, i * 0x0101010101010101ULL };
        MmCopyToUser((uint8_t *)Base + i * PAGE_SIZE + (i % 8) * 64, Pattern, sizeof(Pattern));
    }
    KeUnstackDetachProcess(&Apc);

    MM_SYSTEM_STATISTICS Before;
    MmQuerySystemStatistics(&Before);
    uint64_t Resident = A->AddressSpace->ResidentPages;
    uint64_t Out = MmPageOutProcess(A, MM_TRIM_ALL);
    uint64_t AfterOut = A->AddressSpace->ResidentPages;
    MM_SYSTEM_STATISTICS Mid;
    MmQuerySystemStatistics(&Mid);
    Check(Out >= Pages && AfterOut <= Resident - Pages && A->AddressSpace->PagedOutPages == Out &&
          Mid.PageFileInUse >= Before.PageFileInUse + Pages,
          "page file: written pages of a process go to the page file");

    bool Same = true;
    for (uint64_t i = 0; i < Pages; i++) {
        uint64_t Pattern[2] = { 0x5041474546494C45ULL ^ i, i * 0x0101010101010101ULL }, Back[2] = { 0 };
        ReadIn(A, (uint64_t)Base + i * PAGE_SIZE + (i % 8) * 64, Back, sizeof(Back));
        Same &= !memcmp(Pattern, Back, sizeof(Back));
    }
    MM_SYSTEM_STATISTICS After;
    MmQuerySystemStatistics(&After);
    Check(Same && After.PagesReadFromPageFile >= Before.PagesReadFromPageFile + Pages &&
          A->AddressSpace->PagedOutPages == Out - Pages,
          "page file: pages come back intact on access");

    // Paged out again, then freed without being touched: slots are released.
    MmPageOutProcess(A, MM_TRIM_ALL);
    size_t Zero = 0;
    MmFreeVirtualMemory(A, &Base, &Zero, MEM_RELEASE);
    MmQuerySystemStatistics(&After);
    // Out - Pages other private pages of A (earlier tests) stay paged out.
    Check(After.PageFileInUse == Before.PageFileInUse + (Out - Pages),
          "page file: freeing paged-out memory releases its slots");
}

// --- Writable file mappings ------------------------------------------------------

#define MAP_TEST_FILE "\\Device\\Harddisk0\\Partition1\\ONOMAP.DAT"

static void TestWritableMapping(KPROCESS *A)
{
    IO_FILE *File, *Second;
    if (!NT_SUCCESS(IoOpenFile(MAP_TEST_FILE, &File))) {
        KdPrint("  (no %s: writable mapping test skipped)\n", MAP_TEST_FILE);
        return;
    }
    if (!NT_SUCCESS(IoOpenFile(MAP_TEST_FILE, &Second))) {
        IoCloseFile(File);
        return;
    }
    char Key[96];
    IoGetFileKey(Second, Key, sizeof(Key));
    SECTION *S, *T;
    NTSTATUS St = MmCreateFileSection(KernelMode, NULL, 0, PAGE_READWRITE, 0, File, true, &S);
    NTSTATUS St2 = MmCreateFileSection(KernelMode, NULL, 0, PAGE_READONLY, 0, Second, false, &T);
    Check(NT_SUCCESS(St) && NT_SUCCESS(St2) && S->Segment == T->Segment,
          "file: writable section; sections of one file share its pages");
    if (!NT_SUCCESS(St) || !NT_SUCCESS(St2)) {
        if (NT_SUCCESS(St)) ObDereferenceObject(S); else IoCloseFile(File);
        if (NT_SUCCESS(St2)) ObDereferenceObject(T); else IoCloseFile(Second);
        return;
    }
    void *Rw = NULL, *Ro = NULL;
    size_t SizeRw = 0, SizeRo = 0;
    uint64_t Off = 0, OffRo = 0;
    NTSTATUS M1 = MmMapViewOfSection(S, A, &Rw, &Off, &SizeRw, 0, PAGE_READWRITE);
    NTSTATUS M2 = MmMapViewOfSection(T, A, &Ro, &OffRo, &SizeRo, 0, PAGE_READONLY);
    static const char Text[] = "kernel mapped write";
    NTSTATUS W = WriteIn(A, (uint64_t)Rw + 0x2010, Text, sizeof(Text));
    char Seen[sizeof(Text)] = { 0 };
    ReadIn(A, (uint64_t)Ro + 0x2010, Seen, sizeof(Seen));
    Check(NT_SUCCESS(M1) && NT_SUCCESS(M2) && NT_SUCCESS(W) && !memcmp(Seen, Text, sizeof(Text)),
          "file: a write through a writable view shows in every view of the file");

    MM_SYSTEM_STATISTICS Before;
    MmQuerySystemStatistics(&Before);
    MmUnmapViewOfSection(A, Rw);            // the dirty bit is collected here...
    MiWriteBackDirtyPages();                // ... and the page written back
    MM_SYSTEM_STATISTICS After;
    MmQuerySystemStatistics(&After);
    IO_FILE *Check3;
    char OnDisk[sizeof(Text)] = { 0 };
    uint32_t Got = 0;
    if (NT_SUCCESS(IoOpenFile(MAP_TEST_FILE, &Check3))) {
        IoReadFile(Check3, 0x2010, OnDisk, sizeof(OnDisk), &Got);
        IoCloseFile(Check3);
    }
    Check(After.MappedPagesWritten > Before.MappedPagesWritten && Got == sizeof(Text) &&
          !memcmp(OnDisk, Text, sizeof(Text)),
          "file: modified pages are written back to the file");

    // File writes reach the mapped pages.
    static const char Late[] = "write after mapping";
    IO_FILE *Writer;
    uint32_t Done = 0;
    NTSTATUS Wf = IoOpenFile(MAP_TEST_FILE, &Writer);
    if (NT_SUCCESS(Wf)) {
        Wf = MmWriteFileCoherent(Writer, Key, 0x2100, Late, sizeof(Late), &Done);
        IoCloseFile(Writer);
    }
    char InView[sizeof(Late)] = { 0 };
    ReadIn(A, (uint64_t)Ro + 0x2100, InView, sizeof(InView));
    Check(NT_SUCCESS(Wf) && Done == sizeof(Late) && !memcmp(InView, Late, sizeof(Late)),
          "file: file writes are seen by existing views");
    MmUnmapViewOfSection(A, Ro);
    ObDereferenceObject(S);
    ObDereferenceObject(T);
}

// --- Zero-page reclaim -------------------------------------------------------------

static void TestZeroPages(KPROCESS *A)
{
    KAPC_STATE Apc;
    KeStackAttachProcess(A, &Apc);
    void *Base = NULL;
    size_t Size = 4 * PAGE_SIZE;
    MmAllocateVirtualMemory(NULL, &Base, &Size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    uint64_t One = 1, Zero = 0;
    for (int i = 0; i < 4; i++)
        MmCopyToUser((uint8_t *)Base + i * PAGE_SIZE, i == 0 ? &One : &Zero, 8);   // all four resident
    KeUnstackDetachProcess(&Apc);

    uint64_t Resident = A->AddressSpace->ResidentPages;
    MmTrimWorkingSets(A, MM_TRIM_AGE);                       // pages were just used: only aged
    uint64_t AfterAge = A->AddressSpace->ResidentPages;
    MmTrimWorkingSets(A, MM_TRIM_UNUSED | MM_TRIM_ZERO_PAGES);   // untouched since: reclaimed
    uint64_t AfterTrim = A->AddressSpace->ResidentPages;

    uint64_t Back = 0, Again = 7;
    ReadIn(A, (uint64_t)Base, &Back, 8);
    ReadIn(A, (uint64_t)Base + 2 * PAGE_SIZE, &Again, 8);
    Check(AfterAge == Resident && AfterTrim == Resident - 3 && Back == 1 && Again == 0,
          "working set: aged all-zero private pages are reclaimed, written pages stay");

    VM_COUNTERS_EX C;
    MmQueryProcessVmCounters(A, &C);
    Check(C.WorkingSetSize == A->AddressSpace->ResidentPages * PAGE_SIZE && C.PeakWorkingSetSize >= C.WorkingSetSize &&
          C.PrivateUsage >= 4 * PAGE_SIZE && C.VirtualSize >= 4 * PAGE_SIZE && C.PageFaultCount > 0,
          "stats: process memory counters");
    size_t Zero0 = 0;
    MmFreeVirtualMemory(A, &Base, &Zero0, MEM_RELEASE);
}

// The VAD tree stays balanced and in step with the sorted list through many
// reservations at chosen and free addresses, partial and whole releases.
static void TestVadTree(KPROCESS *P)
{
    void *Bases[96];
    bool Ok = true;
    for (unsigned i = 0; i < 96; i++) {
        Bases[i] = NULL;
        size_t Size = (size_t)(1 + i % 5) * MM_ALLOCATION_GRANULARITY;
        if (!NT_SUCCESS(MmAllocateVirtualMemory(P, &Bases[i], &Size, MEM_RESERVE, PAGE_READWRITE)))
            Ok = false;
    }
    Ok = Ok && MiCheckVadTree(P->AddressSpace);
    for (unsigned i = 0; i < 96; i += 3) {     // holes everywhere
        size_t Zero = 0;
        if (!NT_SUCCESS(MmFreeVirtualMemory(P, &Bases[i], &Zero, MEM_RELEASE)))
            Ok = false;
        Bases[i] = NULL;
    }
    Ok = Ok && MiCheckVadTree(P->AddressSpace);
    for (unsigned i = 0; i < 96; i += 3) {     // refill some of them
        size_t Size = MM_ALLOCATION_GRANULARITY;
        if (!NT_SUCCESS(MmAllocateVirtualMemory(P, &Bases[i], &Size, MEM_RESERVE, PAGE_READWRITE)))
            Ok = false;
    }
    MEMORY_BASIC_INFORMATION Mbi = Query(P, (uint64_t)Bases[1]);
    Ok = Ok && Mbi.State == MEM_RESERVE && MiCheckVadTree(P->AddressSpace);
    for (unsigned i = 0; i < 96; i++) {
        size_t Zero = 0;
        if (Bases[i] && !NT_SUCCESS(MmFreeVirtualMemory(P, &Bases[i], &Zero, MEM_RELEASE)))
            Ok = false;
    }
    Ok = Ok && MiCheckVadTree(P->AddressSpace);
    Check(Ok, "vad: AVL tree balanced and consistent through 160 reserve/release operations");
}

void MmRunSectionSelfTests(void)
{
    MmTrimSectionCache();
    uint64_t FreeBefore = MmGetFreePageCount();
    uint64_t PoolBefore, ReservedBefore, Count;
    ExGetPoolStatistics(&PoolBefore, &ReservedBefore, &Count);
    MM_SYSTEM_STATISTICS Before;
    MmQuerySystemStatistics(&Before);

    KPROCESS *A = NewProcess("MmTestA"), *B = NewProcess("MmTestB");
    Check(A && B, "section: two test address spaces");
    if (!A || !B)
        return;
    TestVadTree(B);
    TestSharedMemory(A, B);
    TestImageSections(A, B);
    TestRelocation(B);
    TestMappedFile(A);
    TestZeroPages(A);
    TestPageFile(A);
    TestWritableMapping(A);
    DeleteProcess(A);
    DeleteProcess(B);

    MM_SYSTEM_STATISTICS After;
    MmQuerySystemStatistics(&After);
    Check(After.CopyOnWriteFaults >= Before.CopyOnWriteFaults + 3 && After.PageReads > Before.PageReads &&
          After.ZeroPagesReclaimed >= Before.ZeroPagesReclaimed + 3 && After.TrimmedPages > Before.TrimmedPages &&
          After.Sections == Before.Sections && After.PageFileInUse == Before.PageFileInUse,
          "stats: copy-on-write, page reads, trimming counters; every section object and page file slot released");

    // Every page is back, apart from the ntdll pages still cached (dropped
    // now) and the page tables of the system view area, which stay.
    MmTrimSectionCache();
    uint64_t PoolAfter, ReservedAfter;
    ExGetPoolStatistics(&PoolAfter, &ReservedAfter, &Count);
    uint64_t FreeAfter = MmGetFreePageCount();
    int64_t PoolGrowth = ((int64_t)ReservedAfter - (int64_t)ReservedBefore) / (int64_t)PAGE_SIZE;
    int64_t Lost = (int64_t)FreeBefore - (int64_t)FreeAfter - PoolGrowth;
    KdPrint("  (pages: %lld not returned, pool grew by %lld pages, %lld bytes more in use)\n", Lost, PoolGrowth,
            (int64_t)PoolAfter - (int64_t)PoolBefore);
    Check(Lost <= 4, "section: no page leaks after the section tests");
}
