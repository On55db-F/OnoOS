// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Section objects, segments and views.
//
// A section object (type "Section") points to a segment, the set of pages
// that every view of the section shares. A segment keeps one "prototype"
// physical page per page of the section, allocated on first touch:
//   - memory-backed segments (shared memory): a zeroed page, kept until the
//     segment goes away (there is no page file to write it to);
//   - file segments (data views of a file) and image segments (PE32+ images
//     laid out as in memory): the page is read from the file. Clean pages
//     can be dropped when no view maps them and memory runs low
//     (MmTrimSectionCache), then read again.
// Image segments are cached by file key (IoGetFileKey): every process
// mapping NTDLL.DLL gets the same physical pages for it. There is one file
// segment per file too, shared by all its data sections, so every view of a
// file sees the same pages. Writable pages of images are copy-on-write in
// views (see virtual.c); file views are copy-on-write unless the section
// was created writable from a file opened for writing. Pages written through
// such views are marked dirty when their PTE goes away (unmap, trim, flush)
// and written back to the file in place by the working-set manager, by
// NtFlushVirtualMemory and when the segment is deleted. NtReadFile and
// NtWriteFile go through the resident pages of a file's segment, so file
// I/O and mapped views stay coherent (MmSyncFileSegment).
//
// The model follows the documented native API (ZwCreateSection,
// ZwOpenSection, ZwMapViewOfSection, ZwUnmapViewOfSection on Microsoft Learn,
// CreateFileMapping/MapViewOfFile semantics) and the general NT design
// described in "Windows Internals" (section objects, segments, prototype
// PTEs, image sharing). The structures are OnoOS's own.

#include "mi.h"
#include <onoos/pe.h>

OBJECT_TYPE *MmSectionObjectType;
MI_COUNTERS MiCounters;

static KSPIN_LOCK MiSegmentListLock;
static LIST_ENTRY MiSegmentList = { &MiSegmentList, &MiSegmentList };   // file and image segments

#define MI_MAX_HEADER_BYTES (64ULL << 10)

// ---------------------------------------------------------------------------
// Segments
// ---------------------------------------------------------------------------

static void *AllocateArray(uint64_t Bytes)
{
    return Bytes <= PAGE_SIZE ? ExAllocatePoolZero(Bytes, SEGMENT_TAG) : MmAllocateNonPagedMemory(Bytes);
}

static void FreeArray(void *Array, uint64_t Bytes)
{
    if (!Array)
        return;
    if (Bytes <= PAGE_SIZE)
        ExFreePoolWithTag(Array, SEGMENT_TAG);
    else
        MmFreeNonPagedMemory(Array, Bytes);
}

static MI_SEGMENT *CreateSegment(MI_SEGMENT_KIND Kind, uint64_t PageCount)
{
    MI_SEGMENT *Seg = ExAllocatePoolZero(sizeof(MI_SEGMENT), SEGMENT_TAG);
    if (!Seg)
        return NULL;
    Seg->Kind = Kind;
    Seg->PageCount = PageCount;
    Seg->RefCount = 1;
    KeInitializeMutant(&Seg->FillLock, false);
    InitializeListHead(&Seg->Link);
    Seg->Pages = AllocateArray(PageCount * sizeof(uint64_t));   // MmAllocateNonPagedMemory zeroes too
    if (Kind == MiSegmentImage)
        Seg->ImagePages = AllocateArray(PageCount * sizeof(MI_IMAGE_PAGE));
    if (Kind == MiSegmentFile)
        Seg->Dirty = AllocateArray(PageCount);
    if (!Seg->Pages || (Kind == MiSegmentImage && !Seg->ImagePages) || (Kind == MiSegmentFile && !Seg->Dirty)) {
        FreeArray(Seg->Pages, PageCount * sizeof(uint64_t));
        FreeArray(Seg->ImagePages, PageCount * sizeof(MI_IMAGE_PAGE));
        FreeArray(Seg->Dirty, PageCount);
        ExFreePoolWithTag(Seg, SEGMENT_TAG);
        return NULL;
    }
    return Seg;
}

static void ReferenceSegment(MI_SEGMENT *Seg)
{
    __atomic_add_fetch(&Seg->RefCount, 1, __ATOMIC_RELAXED);
}

// For list walkers: a segment whose count already reached zero is being
// deleted and must not be used.
static bool ReferenceSegmentIfLive(MI_SEGMENT *Seg)
{
    int64_t Count = __atomic_load_n(&Seg->RefCount, __ATOMIC_ACQUIRE);
    while (Count > 0)
        if (__atomic_compare_exchange_n(&Seg->RefCount, &Count, Count + 1, false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
            return true;
    return false;
}

static uint64_t WriteBackSegment(MI_SEGMENT *Seg, bool Force);

static void DereferenceSegment(MI_SEGMENT *Seg)
{
    if (__atomic_sub_fetch(&Seg->RefCount, 1, __ATOMIC_ACQ_REL) != 0)
        return;
    if (Seg->Kind != MiSegmentMemory) {
        KIRQL Old;
        KeAcquireSpinLock(&MiSegmentListLock, &Old);
        RemoveEntryList(&Seg->Link);
        KeReleaseSpinLock(&MiSegmentListLock, Old);
    }
    if (Seg->DirtyPages) {
        if (KeGetCurrentIrql() == PASSIVE_LEVEL)
            WriteBackSegment(Seg, true);
        if (Seg->DirtyPages)
            KdPrint("mm: %s: %llu modified pages lost\n", Seg->Name, Seg->DirtyPages);
    }
    for (uint64_t i = 0; i < Seg->PageCount; i++)
        if (Seg->Pages[i])
            MiReleasePage(Seg->Pages[i]);
    MI_COUNT(SectionPages, -(int64_t)Seg->ResidentPages);
    if (Seg->File)
        IoCloseFile(Seg->File);
    FreeArray(Seg->Pages, Seg->PageCount * sizeof(uint64_t));
    FreeArray(Seg->ImagePages, Seg->PageCount * sizeof(MI_IMAGE_PAGE));
    FreeArray(Seg->Dirty, Seg->PageCount);
    FreeArray(Seg->FixupStart, (Seg->PageCount + 1) * sizeof(uint32_t));
    FreeArray(Seg->Fixups, Seg->FixupCount * sizeof(uint16_t));
    ExFreePoolWithTag(Seg, SEGMENT_TAG);
}

static void InsertSegment(MI_SEGMENT *Seg)
{
    KIRQL Old;
    KeAcquireSpinLock(&MiSegmentListLock, &Old);
    InsertTailList(&MiSegmentList, &Seg->Link);
    KeReleaseSpinLock(&MiSegmentListLock, Old);
}

// Reads Length bytes at Offset of the segment's file into Buffer.
static NTSTATUS ReadSource(MI_SEGMENT *Seg, uint64_t Offset, void *Buffer, uint32_t Length)
{
    if (!Length)
        return STATUS_SUCCESS;
    if (Offset >= Seg->FileSize || Length > Seg->FileSize - Offset)
        return STATUS_END_OF_FILE;
    if (Seg->Memory) {
        memcpy(Buffer, Seg->Memory + Offset, Length);
        return STATUS_SUCCESS;
    }
    uint32_t Read = 0;
    NTSTATUS Status = IoReadFile(Seg->File, Offset, Buffer, Length, &Read);
    if (NT_SUCCESS(Status) && Read != Length)
        Status = STATUS_END_OF_FILE;
    return Status;
}

// Moves a freshly read image page to the segment's randomised base.
static void ApplyFixups(MI_SEGMENT *Seg, uint64_t Index, uint8_t *Data)
{
    if (!Seg->RelocationDelta)
        return;
    for (uint32_t k = Seg->FixupStart[Index]; k < Seg->FixupStart[Index + 1]; k++) {
        uint64_t Value;
        __builtin_memcpy(&Value, Data + Seg->Fixups[k], 8);
        Value += (uint64_t)Seg->RelocationDelta;
        __builtin_memcpy(Data + Seg->Fixups[k], &Value, 8);
    }
    if (Index == Seg->ImageBaseFieldRva / PAGE_SIZE)
        __builtin_memcpy(Data + Seg->ImageBaseFieldRva % PAGE_SIZE, &Seg->Image.ImageBase, 8);
}

// Where the bytes of page Index come from.
static void PageSource(MI_SEGMENT *Seg, uint64_t Index, uint64_t *Offset, uint32_t *Length)
{
    if (Seg->Kind == MiSegmentImage) {
        *Offset = Seg->ImagePages[Index].FileOffset;
        *Length = Seg->ImagePages[Index].RawBytes;
        return;
    }
    uint64_t Start = Index * PAGE_SIZE;
    *Offset = Start;
    *Length = Start >= Seg->FileSize ? 0 : (uint32_t)MIN((uint64_t)PAGE_SIZE, Seg->FileSize - Start);
}

NTSTATUS MiAcquireSegmentPage(MI_SEGMENT *Seg, uint64_t Index, bool Wait, uint64_t *Pa)
{
    if (Index >= Seg->PageCount)
        return STATUS_ACCESS_VIOLATION;
    KIRQL Old;
    KeAcquireSpinLock(&Seg->Lock, &Old);
    if (Seg->Pages[Index]) {
        *Pa = Seg->Pages[Index];
        MiReferencePage(*Pa);
        KeReleaseSpinLock(&Seg->Lock, Old);
        return STATUS_SUCCESS;
    }
    if (Seg->Kind == MiSegmentMemory || Seg->Memory) {
        // No I/O needed: zero-filled, or copied from a file kept in memory.
        uint64_t New = MmAllocatePhysicalPages(1);
        if (!New) {
            KeReleaseSpinLock(&Seg->Lock, Old);
            return STATUS_NO_MEMORY;
        }
        uint8_t *Data = MmPhysToVirt(New);
        memset(Data, 0, PAGE_SIZE);
        if (Seg->Kind == MiSegmentMemory) {
            MI_COUNT(DemandZeroFaults, 1);
        } else {
            uint64_t Offset;
            uint32_t Length;
            PageSource(Seg, Index, &Offset, &Length);
            if (!NT_SUCCESS(ReadSource(Seg, Offset, Data, Length))) {
                KeReleaseSpinLock(&Seg->Lock, Old);
                MmFreePhysicalPages(New, 1);
                return STATUS_IN_PAGE_ERROR;
            }
            if (Seg->Kind == MiSegmentImage)
                ApplyFixups(Seg, Index, Data);
            MI_COUNT(PageReads, 1);
        }
        Seg->Pages[Index] = New;
        Seg->ResidentPages++;
        MI_COUNT(SectionPages, 1);
        MiReferencePage(New);               // the caller's reference
        *Pa = New;
        KeReleaseSpinLock(&Seg->Lock, Old);
        return STATUS_SUCCESS;
    }
    KeReleaseSpinLock(&Seg->Lock, Old);
    if (!Wait)
        return STATUS_PENDING;

    // Read the page from the file, one reader per segment at a time.
    KeWaitForSingleObject(&Seg->FillLock, Executive, KernelMode, false, NULL);
    NTSTATUS Status = STATUS_SUCCESS;
    KeAcquireSpinLock(&Seg->Lock, &Old);
    uint64_t Existing = Seg->Pages[Index];
    if (Existing)
        MiReferencePage(Existing);
    KeReleaseSpinLock(&Seg->Lock, Old);
    if (Existing) {
        *Pa = Existing;
        goto Out;
    }

    uint64_t New = MmAllocatePhysicalPages(1);
    if (!New) {
        Status = STATUS_NO_MEMORY;
        goto Out;
    }
    uint8_t *Data = MmPhysToVirt(New);
    memset(Data, 0, PAGE_SIZE);
    uint64_t Offset;
    uint32_t Length;
    PageSource(Seg, Index, &Offset, &Length);
    Status = ReadSource(Seg, Offset, Data, Length);
    if (!NT_SUCCESS(Status)) {
        KdPrint("mm: cannot read page %llu of a mapped file (0x%08x)\n", Index, (unsigned)Status);
        MmFreePhysicalPages(New, 1);
        Status = STATUS_IN_PAGE_ERROR;
        goto Out;
    }
    if (Seg->Kind == MiSegmentImage)
        ApplyFixups(Seg, Index, Data);
    MI_COUNT(PageReads, 1);
    KeAcquireSpinLock(&Seg->Lock, &Old);
    Seg->Pages[Index] = New;
    Seg->ResidentPages++;
    MI_COUNT(SectionPages, 1);
    MiReferencePage(New);
    KeReleaseSpinLock(&Seg->Lock, Old);
    *Pa = New;
Out:
    KeReleaseMutant(&Seg->FillLock, 0, false, false);
    return Status;
}

// ---------------------------------------------------------------------------
// The Section object type
// ---------------------------------------------------------------------------

static void SectionDelete(void *Object)
{
    SECTION *S = Object;
    if (S->Segment) {
        MI_COUNT(Sections, -1);
        if (S->AllocationAttributes & SEC_IMAGE)
            MI_COUNT(ImageSections, -1);
        DereferenceSegment(S->Segment);
    }
}

static NTSTATUS NewSectionObject(KPROCESSOR_MODE Mode, const OBJECT_ATTRIBUTES *Attributes, MI_SEGMENT *Seg,
                                 uint64_t Size, uint32_t Protect, uint32_t AllocationAttributes, SECTION **Out)
{
    SECTION *S;
    NTSTATUS Status = ObCreateObject(Mode, MmSectionObjectType, Attributes, sizeof(SECTION), (void **)&S);
    if (!NT_SUCCESS(Status))
        return Status;
    S->Segment = Seg;                       // takes the caller's segment reference
    S->Size = Size;
    S->PageProtection = Protect;
    S->AllocationAttributes = AllocationAttributes;
    MI_COUNT(Sections, 1);
    if (AllocationAttributes & SEC_IMAGE)
        MI_COUNT(ImageSections, 1);
    *Out = S;
    return STATUS_SUCCESS;
}

static bool IsSectionProtection(uint32_t P)
{
    switch (P) {
    case PAGE_READONLY: case PAGE_READWRITE: case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ: case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

// The file segment of Key, referenced, or NULL.
static MI_SEGMENT *LookupFileSegment(const char *Key)
{
    MI_SEGMENT *Found = NULL;
    KIRQL Old;
    KeAcquireSpinLock(&MiSegmentListLock, &Old);
    for (LIST_ENTRY *E = MiSegmentList.Flink; E != &MiSegmentList; E = E->Flink) {
        MI_SEGMENT *Seg = CONTAINING_RECORD(E, MI_SEGMENT, Link);
        if (Seg->Kind == MiSegmentFile && MiStringsEqual(Seg->Name, Key) && ReferenceSegmentIfLive(Seg)) {
            Found = Seg;
            break;
        }
    }
    KeReleaseSpinLock(&MiSegmentListLock, Old);
    return Found;
}

NTSTATUS MmCreateFileSection(KPROCESSOR_MODE Mode, const OBJECT_ATTRIBUTES *Attributes, uint64_t MaximumSize,
                             uint32_t PageProtection, uint32_t AllocationAttributes, FILE_OBJECT *File,
                             bool FileWritable, SECTION **Section)
{
    // SEC_COMMIT is the default; SEC_RESERVE views are committed as a whole
    // too (pages are zero-filled on first touch either way).
    uint32_t Valid = SEC_COMMIT | SEC_RESERVE | SEC_FILE | SEC_NOCACHE;
    if ((AllocationAttributes & ~Valid) || (AllocationAttributes & SEC_NOCACHE))
        return STATUS_INVALID_PARAMETER;
    if ((AllocationAttributes & SEC_COMMIT) && (AllocationAttributes & SEC_RESERVE))
        return STATUS_INVALID_PARAMETER;
    if (!IsSectionProtection(PageProtection))
        return STATUS_INVALID_PAGE_PROTECTION;
    if (!(AllocationAttributes & (SEC_COMMIT | SEC_RESERVE)))
        AllocationAttributes |= SEC_COMMIT;

    MI_SEGMENT *Seg;
    bool Shared = false;
    if (!File) {
        if (!MaximumSize)
            return STATUS_INVALID_PARAMETER;
        // Shared memory stays resident (only private pages go to the page
        // file), so it can never exceed physical memory.
        if (MaximumSize / PAGE_SIZE > MmGetTotalPageCount())
            return STATUS_COMMITMENT_LIMIT;
        Seg = CreateSegment(MiSegmentMemory, ALIGN_UP(MaximumSize, PAGE_SIZE) / PAGE_SIZE);
        if (!Seg)
            return STATUS_INSUFFICIENT_RESOURCES;
    } else {
        // Writing through views needs a file opened for writing; otherwise
        // views may read, execute and write by copy.
        if (!FileWritable && (PageProtection == PAGE_READWRITE || PageProtection == PAGE_EXECUTE_READWRITE))
            return STATUS_ACCESS_DENIED;
        uint64_t FileSize = IoGetFileSize(File);
        if (!MaximumSize)
            MaximumSize = FileSize;
        if (!MaximumSize)
            return STATUS_INVALID_FILE_FOR_SECTION;   // an empty file cannot be mapped
        if (MaximumSize > FileSize)
            return STATUS_SECTION_TOO_BIG;           // would grow the file
        char Key[sizeof(((MI_SEGMENT *)0)->Name)];
        IoGetFileKey(File, Key, sizeof(Key));
        Seg = LookupFileSegment(Key);
        if (Seg && Seg->FileSize != FileSize) {
            DereferenceSegment(Seg);            // cannot happen while files do not change size
            return STATUS_SHARING_VIOLATION;
        }
        Shared = Seg != NULL;
        if (!Seg) {
            // The whole file, whatever the section's size: later sections
            // of the same file share this segment.
            Seg = CreateSegment(MiSegmentFile, ALIGN_UP(FileSize, PAGE_SIZE) / PAGE_SIZE);
            if (!Seg)
                return STATUS_INSUFFICIENT_RESOURCES;
            Seg->FileSize = FileSize;
            memcpy(Seg->Name, Key, sizeof(Seg->Name));
        }
        AllocationAttributes |= SEC_FILE;
    }

    NTSTATUS Status = NewSectionObject(Mode, Attributes, Seg, MaximumSize, PageProtection, AllocationAttributes,
                                       Section);
    if (!NT_SUCCESS(Status)) {
        if (!Shared)
            Seg->File = NULL;
        DereferenceSegment(Seg);            // File stays the caller's
        return Status;
    }
    if (File) {
        if (Shared) {
            IoCloseFile(File);              // the segment has its own
        } else {
            Seg->File = File;
            InsertSegment(Seg);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS MmCreateSection(KPROCESSOR_MODE Mode, const OBJECT_ATTRIBUTES *Attributes, uint64_t MaximumSize,
                         uint32_t PageProtection, uint32_t AllocationAttributes, FILE_OBJECT *File,
                         SECTION **Section)
{
    return MmCreateFileSection(Mode, Attributes, MaximumSize, PageProtection, AllocationAttributes, File, false,
                               Section);
}

// ---------------------------------------------------------------------------
// Modified file pages
// ---------------------------------------------------------------------------

void MiNoteViewPteDirty(const MMVAD *V, uint64_t Va, uint64_t Entry)
{
    MI_SEGMENT *Seg = V->Segment;
    if (!(Entry & PTE_DIRTY) || !V->SharedWrite || !Seg || Seg->Kind != MiSegmentFile)
        return;
    uint64_t Index = V->FirstPage + (Va - V->Start) / PAGE_SIZE;
    KIRQL Old;
    KeAcquireSpinLock(&Seg->Lock, &Old);
    if (Index < Seg->PageCount && Seg->Pages[Index] && !Seg->Dirty[Index]) {
        Seg->Dirty[Index] = 1;
        Seg->DirtyPages++;
    }
    KeReleaseSpinLock(&Seg->Lock, Old);
}

// Writes the dirty pages of Seg to its file. PASSIVE_LEVEL. Without Force,
// a segment whose last write failed is skipped (background passes).
static uint64_t WriteBackSegment(MI_SEGMENT *Seg, bool Force)
{
    if (Seg->Kind != MiSegmentFile || !Seg->File || !Seg->DirtyPages || (Seg->WriteFailed && !Force))
        return 0;
    uint64_t Written = 0;
    KeWaitForSingleObject(&Seg->FillLock, Executive, KernelMode, false, NULL);
    for (uint64_t i = 0; i < Seg->PageCount && Seg->DirtyPages; i++) {
        KIRQL Old;
        KeAcquireSpinLock(&Seg->Lock, &Old);
        uint64_t Pa = Seg->Pages[i];
        bool Dirty = Seg->Dirty[i] && Pa;
        if (Dirty) {
            MiReferencePage(Pa);
            Seg->Dirty[i] = 0;
            Seg->DirtyPages--;
        }
        KeReleaseSpinLock(&Seg->Lock, Old);
        if (!Dirty)
            continue;
        // A page written again during the write is caught by the next
        // harvest of its PTE's dirty bit.
        uint64_t Offset = i * PAGE_SIZE;
        uint32_t Length = (uint32_t)MIN((uint64_t)PAGE_SIZE, Seg->FileSize - Offset);
        uint32_t Done = 0;
        NTSTATUS Status = IoWriteFile(Seg->File, Offset, MmPhysToVirt(Pa), Length, &Done);
        MiReleasePage(Pa);
        if (!NT_SUCCESS(Status) || Done != Length) {
            KeAcquireSpinLock(&Seg->Lock, &Old);
            if (!Seg->Dirty[i]) {
                Seg->Dirty[i] = 1;
                Seg->DirtyPages++;
            }
            KeReleaseSpinLock(&Seg->Lock, Old);
            if (!Seg->WriteFailed)
                KdPrint("mm: %s: cannot write back page %llu (0x%08x)\n", Seg->Name, i, (unsigned)Status);
            Seg->WriteFailed = true;
            break;
        }
        Seg->WriteFailed = false;
        Written++;
        MI_COUNT(MappedPagesWritten, 1);
    }
    KeReleaseMutant(&Seg->FillLock, 0, false, false);
    return Written;
}

uint64_t MiWriteBackDirtyPages(void)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return 0;
    uint64_t Written = 0;
    // One segment at a time (I/O happens without the list lock); each pass
    // clears the dirty pages it finds, so a bounded number of rounds is
    // enough.
    for (unsigned Round = 0; Round < 256; Round++) {
        MI_SEGMENT *Found = NULL;
        KIRQL Old;
        KeAcquireSpinLock(&MiSegmentListLock, &Old);
        for (LIST_ENTRY *E = MiSegmentList.Flink; E != &MiSegmentList; E = E->Flink) {
            MI_SEGMENT *Seg = CONTAINING_RECORD(E, MI_SEGMENT, Link);
            if (Seg->Kind == MiSegmentFile && Seg->DirtyPages && !Seg->WriteFailed && ReferenceSegmentIfLive(Seg)) {
                Found = Seg;
                break;
            }
        }
        KeReleaseSpinLock(&MiSegmentListLock, Old);
        if (!Found)
            break;
        Written += WriteBackSegment(Found, false);
        bool Stuck = Found->DirtyPages && Found->WriteFailed;
        DereferenceSegment(Found);
        if (Stuck)
            continue;                       // skipped from now on (WriteFailed)
    }
    return Written;
}

NTSTATUS MmFlushVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize)
{
    KPROCESS *P = Process ? Process : KeGetCurrentThread()->ActiveProcess;
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As)
        return STATUS_INVALID_PARAMETER;
    uint64_t Start = ALIGN_DOWN((uint64_t)*BaseAddress, PAGE_SIZE);
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    MMVAD *V = MiFindVad(As, Start);
    if (!V || V->Type != MEM_MAPPED) {
        KeReleaseSpinLock(&As->Lock, Old);
        return STATUS_NOT_MAPPED_DATA;
    }
    uint64_t End = *RegionSize ? ALIGN_UP((uint64_t)*BaseAddress + *RegionSize, PAGE_SIZE) : V->End;
    if (End > V->End || End <= Start) {
        KeReleaseSpinLock(&As->Lock, Old);
        return STATUS_INVALID_PARAMETER;
    }
    // Harvest the dirty bits (clearing them so that later writes set them
    // again: the TLB entries go too).
    for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE) {
        uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
        if (!Pte || !(*Pte & PTE_PRESENT) || !(*Pte & PTE_DIRTY))
            continue;
        if (V->PageState[(Va - V->Start) / PAGE_SIZE] & MI_PAGE_PRIVATE)
            continue;
        uint64_t Was = __atomic_fetch_and(Pte, ~PTE_DIRTY, __ATOMIC_ACQ_REL);
        MiFlushProcessTlb(P, Va, 1);
        MiNoteViewPteDirty(V, Va, Was);
    }
    SECTION *Section = V->Section;
    ObReferenceObject(Section);
    KeReleaseSpinLock(&As->Lock, Old);

    MI_SEGMENT *Seg = Section->Segment;
    WriteBackSegment(Seg, true);
    NTSTATUS Status = Seg->DirtyPages && Seg->WriteFailed ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
    ObDereferenceObject(Section);
    *BaseAddress = (void *)Start;
    *RegionSize = End - Start;
    return Status;
}

// File I/O coherence: copies between Buffer (file bytes [Offset, Offset +
// Length)) and the resident pages of the file's segment, if it has one.
// Reads overlay the resident pages (newer than the disk when modified
// through a view); writes update them after the disk.
void MmSyncFileSegment(const char *Key, uint64_t Offset, void *Buffer, uint32_t Length, bool Write)
{
    MI_SEGMENT *Seg = LookupFileSegment(Key);
    if (!Seg)
        return;
    uint8_t *Data = Buffer;
    uint64_t End = MIN(Offset + Length, Seg->FileSize);
    for (uint64_t Pos = Offset; Pos < End;) {
        uint64_t Index = Pos / PAGE_SIZE;
        uint32_t Within = (uint32_t)(Pos % PAGE_SIZE);
        uint32_t Take = (uint32_t)MIN((uint64_t)(PAGE_SIZE - Within), End - Pos);
        KIRQL Old;
        KeAcquireSpinLock(&Seg->Lock, &Old);
        uint64_t Pa = Seg->Pages[Index];
        if (Pa) {
            uint8_t *Page = (uint8_t *)MmPhysToVirt(Pa) + Within;
            if (Write)
                memcpy(Page, Data + (Pos - Offset), Take);
            else
                memcpy(Data + (Pos - Offset), Page, Take);
        }
        KeReleaseSpinLock(&Seg->Lock, Old);
        Pos += Take;
    }
    DereferenceSegment(Seg);
}

// Writes file bytes so that mapped views see them: under the segment's
// fill lock (no page of the file is read or written back meanwhile), the
// disk first, then the resident pages.
NTSTATUS MmWriteFileCoherent(FILE_OBJECT *File, const char *Key, uint64_t Offset, const void *Buffer,
                             uint32_t Length, uint32_t *Written)
{
    MI_SEGMENT *Seg = LookupFileSegment(Key);
    if (!Seg)
        return IoWriteFile(File, Offset, Buffer, Length, Written);
    KeWaitForSingleObject(&Seg->FillLock, Executive, KernelMode, false, NULL);
    NTSTATUS Status = IoWriteFile(File, Offset, Buffer, Length, Written);
    if (NT_SUCCESS(Status))
        MmSyncFileSegment(Key, Offset, (void *)Buffer, *Written, true);
    KeReleaseMutant(&Seg->FillLock, 0, false, false);
    DereferenceSegment(Seg);
    return Status;
}

// Before a file is opened for writing: drops its cached image section if no
// section or view uses it. false: the image is in use (the caller fails the
// open with a sharing violation, as when writing a running program).
bool MmFlushImageSection(const char *Key)
{
    MI_SEGMENT *Drop = NULL;
    bool InUse = false;
    KIRQL Old;
    KeAcquireSpinLock(&MiSegmentListLock, &Old);
    for (LIST_ENTRY *E = MiSegmentList.Flink; E != &MiSegmentList; E = E->Flink) {
        MI_SEGMENT *Seg = CONTAINING_RECORD(E, MI_SEGMENT, Link);
        if (Seg->Kind != MiSegmentImage || !Seg->Cached || !MiStringsEqual(Seg->Name, Key))
            continue;
        if (__atomic_load_n(&Seg->RefCount, __ATOMIC_ACQUIRE) == 1) {
            Seg->Cached = false;            // the cache's reference is dropped below
            Drop = Seg;
        } else {
            InUse = true;
        }
        break;
    }
    KeReleaseSpinLock(&MiSegmentListLock, Old);
    if (Drop)
        DereferenceSegment(Drop);
    return !InUse;
}

// ---------------------------------------------------------------------------
// Image sections
// ---------------------------------------------------------------------------

static void UpperCopy(char *Dest, const char *Src, size_t Size)
{
    size_t i = 0;
    for (; Src[i] && i + 1 < Size; i++)
        Dest[i] = (Src[i] >= 'a' && Src[i] <= 'z') ? (char)(Src[i] - 'a' + 'A') : Src[i];
    Dest[i] = 0;
}

static MI_SEGMENT *LookupImage(const char *Key)
{
    MI_SEGMENT *Found = NULL;
    KIRQL Old;
    KeAcquireSpinLock(&MiSegmentListLock, &Old);
    for (LIST_ENTRY *E = MiSegmentList.Flink; E != &MiSegmentList; E = E->Flink) {
        MI_SEGMENT *Seg = CONTAINING_RECORD(E, MI_SEGMENT, Link);
        if (Seg->Cached && MiStringsEqual(Seg->Name, Key)) {
            ReferenceSegment(Seg);
            Found = Seg;
            break;
        }
    }
    KeReleaseSpinLock(&MiSegmentListLock, Old);
    return Found;
}

static NTSTATUS ImageSectionFromSegment(MI_SEGMENT *Seg, SECTION **Section)
{
    NTSTATUS Status = NewSectionObject(KernelMode, NULL, Seg, Seg->Image.SizeOfImage, PAGE_EXECUTE_WRITECOPY,
                                       SEC_IMAGE | SEC_FILE, Section);
    if (!NT_SUCCESS(Status))
        DereferenceSegment(Seg);
    return Status;
}

NTSTATUS MmLookupImageSection(const char *Path, SECTION **Section)
{
    char Key[sizeof(((MI_SEGMENT *)0)->Name)];
    UpperCopy(Key, Path, sizeof(Key));
    MI_SEGMENT *Seg = LookupImage(Key);
    if (!Seg)
        return STATUS_OBJECT_NAME_NOT_FOUND;
    return ImageSectionFromSegment(Seg, Section);
}

// Fills the per-page descriptors of an image segment from its section table:
// which file bytes each page holds and its protection in views. Pages of
// writable sections are copy-on-write; W^X is enforced (see
// MiSectionProtection).
static void DescribeImagePages(MI_SEGMENT *Seg, const PE_NT_HEADERS64 *Nt, const char *Name)
{
    const PE_OPTIONAL_HEADER64 *Opt = &Nt->OptionalHeader;
    for (uint64_t i = 0; i < Seg->PageCount; i++)
        Seg->ImagePages[i] = (MI_IMAGE_PAGE){ 0, 0, PAGE_READONLY };
    for (uint64_t Off = 0; Off < Opt->SizeOfHeaders; Off += PAGE_SIZE)
        Seg->ImagePages[Off / PAGE_SIZE] = (MI_IMAGE_PAGE){
            (uint32_t)Off, (uint16_t)MIN((uint64_t)PAGE_SIZE, Opt->SizeOfHeaders - Off), PAGE_READONLY };

    const PE_SECTION_HEADER *Sec = PeFirstSection((PE_NT_HEADERS64 *)Nt);
    for (unsigned s = 0; s < Nt->FileHeader.NumberOfSections; s++, Sec++) {
        uint64_t VirtualSize = Sec->VirtualSize ? Sec->VirtualSize : Sec->SizeOfRawData;
        if (!VirtualSize)
            continue;
        uint64_t Raw = MIN((uint64_t)Sec->SizeOfRawData, VirtualSize);
        if (Sec->Characteristics & PE_SCN_CNT_UNINITIALIZED_DATA)
            Raw = 0;
        uint32_t Protect = MiSectionProtection(Sec->Characteristics, Name);
        if (Protect == PAGE_READWRITE)
            Protect = PAGE_WRITECOPY;
        for (uint64_t Off = 0; Off < ALIGN_UP(VirtualSize, PAGE_SIZE); Off += PAGE_SIZE) {
            MI_IMAGE_PAGE *Page = &Seg->ImagePages[(Sec->VirtualAddress + Off) / PAGE_SIZE];
            Page->Protect = (uint16_t)Protect;
            Page->FileOffset = Off < Raw ? (uint32_t)(Sec->PointerToRawData + Off) : 0;
            Page->RawBytes = Off < Raw ? (uint16_t)MIN((uint64_t)PAGE_SIZE, Raw - Off) : 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Image ASLR
//
// An image that allows it (DYNAMIC_BASE, relocations kept) gets a base chosen
// at random once per boot, the first time it is loaded, and its segment pages
// are relocated as they are read from the file. Every process then maps the
// image at that base and shares its pages: the cost is a few additions per
// page read, nothing per process. A process where that range is taken
// relocates a private copy, as before. Images that cannot move keep their
// preferred base.
//
// 64-bit images that accept high addresses (HIGH_ENTROPY_VA) go below
// 0x7FF800000000, starting up to 4 GiB lower (16 bits of entropy); the others
// stay below 2 GiB, starting up to 512 MiB lower (13 bits). Images are packed
// downwards from there, like the DLL region of other NT systems.
// ---------------------------------------------------------------------------

#define MI_HIGH_IMAGE_TOP   0x00007FF800000000ULL
#define MI_HIGH_IMAGE_FLOOR 0x00007F0000000000ULL
#define MI_LOW_IMAGE_TOP    0x000000007FFE0000ULL
#define MI_LOW_IMAGE_FLOOR  0x0000000030000000ULL
#define MI_MAX_FIXUPS       (1u << 22)

static KSPIN_LOCK MiImageBaseLock;
static uint64_t MiHighImageStart, MiLowImageStart, MiNextHighImage, MiNextLowImage;

static uint64_t ChooseImageBase(uint64_t Size, bool HighEntropy)
{
    Size = ALIGN_UP(Size, MM_ALLOCATION_GRANULARITY);
    KIRQL Old;
    KeAcquireSpinLock(&MiImageBaseLock, &Old);
    if (!MiHighImageStart) {
        uint64_t Random = KeGetRandom64();
        MiHighImageStart = MiNextHighImage = MI_HIGH_IMAGE_TOP - (Random & 0xFFFF) * MM_ALLOCATION_GRANULARITY;
        MiLowImageStart = MiNextLowImage = MI_LOW_IMAGE_TOP - ((Random >> 16) & 0x1FFF) * MM_ALLOCATION_GRANULARITY;
    }
    uint64_t *Next = HighEntropy ? &MiNextHighImage : &MiNextLowImage;
    uint64_t Floor = HighEntropy ? MI_HIGH_IMAGE_FLOOR : MI_LOW_IMAGE_FLOOR;
    uint64_t Base = 0;
    if (Size < (HighEntropy ? MI_HIGH_IMAGE_TOP - Floor : MI_LOW_IMAGE_TOP - Floor)) {
        if (*Next - Floor < Size)           // region used up: start again from the top
            *Next = HighEntropy ? MiHighImageStart : MiLowImageStart;
        if (*Next - Floor >= Size) {
            *Next -= Size;
            Base = *Next;
        }
    }
    KeReleaseSpinLock(&MiImageBaseLock, Old);
    return Base;
}

// Reads Length bytes of the image as laid out in memory, at Rva.
static NTSTATUS ReadImageRva(MI_SEGMENT *Seg, uint64_t Rva, uint8_t *Buffer, uint32_t Length)
{
    while (Length) {
        uint64_t Index = Rva / PAGE_SIZE, Offset = Rva % PAGE_SIZE;
        if (Index >= Seg->PageCount)
            return STATUS_INVALID_IMAGE_FORMAT;
        uint32_t Chunk = (uint32_t)MIN((uint64_t)Length, PAGE_SIZE - Offset);
        const MI_IMAGE_PAGE *Page = &Seg->ImagePages[Index];
        uint32_t Raw = Offset < Page->RawBytes ? (uint32_t)MIN((uint64_t)Chunk, Page->RawBytes - Offset) : 0;
        NTSTATUS Status = ReadSource(Seg, Page->FileOffset + Offset, Buffer, Raw);
        if (!NT_SUCCESS(Status))
            return Status;
        memset(Buffer + Raw, 0, Chunk - Raw);
        Buffer += Chunk;
        Rva += Chunk;
        Length -= Chunk;
    }
    return STATUS_SUCCESS;
}

// Walks the relocation directory: counts the DIR64 fixups of each page
// (Fill false) or records them (Fill true). Returns false when the image
// cannot be moved this way: another fixup type, one that crosses a page or
// leaves the image.
static bool ScanFixups(MI_SEGMENT *Seg, const uint8_t *Dir, uint32_t DirSize, bool Fill, uint32_t *Cursor)
{
    uint64_t SizeOfImage = Seg->PageCount * PAGE_SIZE;
    const uint8_t *Block = Dir, *End = Dir + DirSize;
    uint64_t Total = 0;
    while (Block + sizeof(PE_BASE_RELOCATION_BLOCK) <= End) {
        const PE_BASE_RELOCATION_BLOCK *Header = (const PE_BASE_RELOCATION_BLOCK *)Block;
        if (Header->BlockSize < sizeof(*Header) || Header->BlockSize > (uint64_t)(End - Block) ||
            (Header->BlockSize & 1))
            return false;
        const uint16_t *Entry = (const uint16_t *)(Header + 1);
        uint32_t Count = (Header->BlockSize - sizeof(*Header)) / 2;
        for (uint32_t i = 0; i < Count; i++) {
            unsigned Type = Entry[i] >> 12;
            uint64_t Rva = (uint64_t)Header->PageRva + (Entry[i] & 0xFFF);
            if (Type == PE_REL_BASED_ABSOLUTE)
                continue;
            if (Type != PE_REL_BASED_DIR64 || Rva + 8 > SizeOfImage || (Rva % PAGE_SIZE) > PAGE_SIZE - 8 ||
                ++Total > MI_MAX_FIXUPS)
                return false;
            if (Fill)
                Seg->Fixups[Cursor[Rva / PAGE_SIZE]++] = (uint16_t)(Rva % PAGE_SIZE);
            else
                Seg->FixupStart[Rva / PAGE_SIZE + 1]++;
        }
        Block += Header->BlockSize;
    }
    if (!Fill)
        Seg->FixupCount = Total;
    return true;
}

// Prepares Seg to be relocated as its pages are read, and picks its base.
static void RandomiseImage(MI_SEGMENT *Seg, const uint8_t *Headers, const PE_NT_HEADERS64 *Nt)
{
    const PE_OPTIONAL_HEADER64 *Opt = &Nt->OptionalHeader;
    if (!(Opt->DllCharacteristics & PE_DLLCHAR_DYNAMIC_BASE) ||
        (Nt->FileHeader.Characteristics & PE_FILE_RELOCS_STRIPPED))
        return;
    uint64_t Field = ((const PE_DOS_HEADER *)Headers)->PeHeaderOffset +
                     __builtin_offsetof(PE_NT_HEADERS64, OptionalHeader.ImageBase);
    if (Field % PAGE_SIZE > PAGE_SIZE - 8)
        return;

    uint32_t DirRva = 0, DirSize = 0;
    if (Opt->NumberOfRvaAndSizes > PE_DIR_BASERELOC) {
        DirRva = Opt->DataDirectory[PE_DIR_BASERELOC].VirtualAddress;
        DirSize = Opt->DataDirectory[PE_DIR_BASERELOC].Size;
    }
    if (!DirRva || !DirSize)
        DirSize = 0;                        // nothing to fix up: the image moves freely
    if (DirSize > (4u << 20) || (uint64_t)DirRva + DirSize > Seg->PageCount * PAGE_SIZE)
        return;

    uint8_t *Dir = NULL;
    uint32_t *Cursor = NULL;
    Seg->FixupStart = AllocateArray((Seg->PageCount + 1) * sizeof(uint32_t));
    if (!Seg->FixupStart)
        goto Fail;
    if (DirSize) {
        Dir = AllocateArray(DirSize);
        if (!Dir || !NT_SUCCESS(ReadImageRva(Seg, DirRva, Dir, DirSize)) ||
            !ScanFixups(Seg, Dir, DirSize, false, NULL))
            goto Fail;
        for (uint64_t i = 0; i < Seg->PageCount; i++)
            Seg->FixupStart[i + 1] += Seg->FixupStart[i];
        if (Seg->FixupCount) {
            Seg->Fixups = AllocateArray(Seg->FixupCount * sizeof(uint16_t));
            Cursor = AllocateArray(Seg->PageCount * sizeof(uint32_t));
            if (!Seg->Fixups || !Cursor)
                goto Fail;
            memcpy(Cursor, Seg->FixupStart, Seg->PageCount * sizeof(uint32_t));
            if (!ScanFixups(Seg, Dir, DirSize, true, Cursor))
                goto Fail;
        }
    }
    uint64_t Base = ChooseImageBase(Seg->PageCount * PAGE_SIZE,
                                    Opt->DllCharacteristics & PE_DLLCHAR_HIGH_ENTROPY_VA);
    if (!Base)
        goto Fail;
    Seg->ImageBaseFieldRva = (uint32_t)Field;
    Seg->Image.ImageBase = Base;
    Seg->RelocationDelta = (int64_t)(Base - Opt->ImageBase);
    FreeArray(Dir, DirSize);
    FreeArray(Cursor, Seg->PageCount * sizeof(uint32_t));
    return;

Fail:
    FreeArray(Dir, DirSize);
    FreeArray(Cursor, Seg->PageCount * sizeof(uint32_t));
    FreeArray(Seg->Fixups, Seg->FixupCount * sizeof(uint16_t));
    FreeArray(Seg->FixupStart, (Seg->PageCount + 1) * sizeof(uint32_t));
    Seg->Fixups = NULL;
    Seg->FixupStart = NULL;
    Seg->FixupCount = 0;
}

NTSTATUS MmCreateImageSection(const char *Path, FILE_OBJECT *File, const void *Memory, uint64_t MemorySize,
                              SECTION **Section)
{
    char Key[sizeof(((MI_SEGMENT *)0)->Name)];
    UpperCopy(Key, Path, sizeof(Key));
    uint64_t FileSize = File ? IoGetFileSize(File) : MemorySize;
    if (!FileSize)
        return STATUS_INVALID_FILE_FOR_SECTION;

    // Read and check the headers.
    MI_SEGMENT Probe = { .File = File, .Memory = Memory, .FileSize = FileSize };
    uint64_t HeaderBytes = MIN(FileSize, MI_MAX_HEADER_BYTES);
    uint8_t *Headers = ExAllocatePoolWithTag(HeaderBytes, SEGMENT_TAG);
    if (!Headers)
        return STATUS_INSUFFICIENT_RESOURCES;
    const PE_NT_HEADERS64 *Nt;
    NTSTATUS Status = ReadSource(&Probe, 0, Headers, (uint32_t)HeaderBytes);
    if (NT_SUCCESS(Status))
        Status = MiValidateImageHeaders(Headers, HeaderBytes, FileSize, &Nt);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(Headers, SEGMENT_TAG);
        return Status == STATUS_END_OF_FILE ? STATUS_INVALID_IMAGE_FORMAT : Status;
    }

    const PE_OPTIONAL_HEADER64 *Opt = &Nt->OptionalHeader;
    uint64_t Size = ALIGN_UP(Opt->SizeOfImage, PAGE_SIZE);
    MI_SEGMENT *Seg = CreateSegment(MiSegmentImage, Size / PAGE_SIZE);
    if (!Seg) {
        ExFreePoolWithTag(Headers, SEGMENT_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Seg->FileSize = FileSize;
    Seg->Memory = Memory;
    Seg->Image = (MM_IMAGE_INFORMATION){
        .ImageBase = Opt->ImageBase,
        .SizeOfImage = Size,
        .StackReserve = Opt->SizeOfStackReserve,
        .StackCommit = Opt->SizeOfStackCommit,
        .EntryPointRva = Opt->AddressOfEntryPoint,
        .Characteristics = Nt->FileHeader.Characteristics,
        .Subsystem = Opt->Subsystem,
        .SubsystemMajorVersion = Opt->MajorSubsystemVersion,
        .SubsystemMinorVersion = Opt->MinorSubsystemVersion,
    };
    memcpy(Seg->Name, Key, sizeof(Seg->Name));
    const char *Short = Key;
    for (const char *p = Key; *p; p++)
        if (*p == '\\')
            Short = p + 1;
    DescribeImagePages(Seg, Nt, Short);
    Seg->File = File;                       // read through it, but owned by the caller until cached
    RandomiseImage(Seg, Headers, Nt);
    Seg->File = NULL;
    ExFreePoolWithTag(Headers, SEGMENT_TAG);

    // Into the cache, unless another thread was faster.
    KIRQL Old;
    KeAcquireSpinLock(&MiSegmentListLock, &Old);
    MI_SEGMENT *Winner = NULL;
    for (LIST_ENTRY *E = MiSegmentList.Flink; E != &MiSegmentList; E = E->Flink) {
        MI_SEGMENT *S = CONTAINING_RECORD(E, MI_SEGMENT, Link);
        if (S->Cached && MiStringsEqual(S->Name, Key)) {
            Winner = S;
            ReferenceSegment(S);
            break;
        }
    }
    if (!Winner) {
        Seg->File = File;
        Seg->Cached = true;
        Seg->RefCount = 2;                  // the cache and the new section
        InsertTailList(&MiSegmentList, &Seg->Link);
    }
    KeReleaseSpinLock(&MiSegmentListLock, Old);
    if (Winner) {
        DereferenceSegment(Seg);
        if (File)
            IoCloseFile(File);
        Seg = Winner;
    } else {
        KdPrint("mm: image section %s: %llu KiB at %p, shared by every process\n", Key, Size >> 10,
                (void *)Seg->Image.ImageBase);
    }
    return ImageSectionFromSegment(Seg, Section);
}

NTSTATUS MmGetImageInformation(SECTION *Section, MM_IMAGE_INFORMATION *Info)
{
    if (Section->Segment->Kind != MiSegmentImage)
        return STATUS_INVALID_PARAMETER;
    *Info = Section->Segment->Image;
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Views in process address spaces
// ---------------------------------------------------------------------------

// Whether a view may be mapped with Protect on a section created with
// SectionProtect (CreateFileMapping/MapViewOfFile rules): writing through
// to the section needs a writable section, executing an executable one;
// reading and writing by copy are always possible.
static bool ViewProtectionAllowed(uint32_t SectionProtect, uint32_t Protect)
{
    bool SectionWrite = SectionProtect == PAGE_READWRITE || SectionProtect == PAGE_EXECUTE_READWRITE;
    bool SectionExecute = SectionProtect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
    switch (Protect) {
    case PAGE_NOACCESS: case PAGE_READONLY: case PAGE_WRITECOPY:
        return true;
    case PAGE_READWRITE:
        return SectionWrite;
    case PAGE_EXECUTE: case PAGE_EXECUTE_READ: case PAGE_EXECUTE_WRITECOPY:
        return SectionExecute;
    case PAGE_EXECUTE_READWRITE:
        return SectionExecute && SectionWrite;
    default:
        return false;
    }
}

NTSTATUS MmMapViewOfSection(SECTION *Section, KPROCESS *Process, void **BaseAddress, uint64_t *SectionOffset,
                            size_t *ViewSize, uint32_t AllocationType, uint32_t Protect)
{
    KPROCESS *P = Process ? Process : KeGetCurrentThread()->ActiveProcess;
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    MI_SEGMENT *Seg = Section->Segment;
    bool Image = Seg->Kind == MiSegmentImage;
    if (!As)
        return STATUS_INVALID_PARAMETER;
    if (AllocationType & ~(MEM_TOP_DOWN | MEM_RESERVE))
        return STATUS_INVALID_PARAMETER;

    uint64_t Offset = SectionOffset ? *SectionOffset : 0;
    uint64_t Size = *ViewSize;
    uint32_t ViewProtect;
    if (Image) {
        if (Offset)
            return STATUS_INVALID_PARAMETER;
        Size = Seg->Image.SizeOfImage;      // images are always mapped whole
        ViewProtect = PAGE_EXECUTE_WRITECOPY;
    } else {
        if (!ViewProtectionAllowed(Section->PageProtection, Protect))
            return Protect & ~0xFFu ? STATUS_INVALID_PAGE_PROTECTION : STATUS_SECTION_PROTECTION;
        uint64_t Aligned = ALIGN_DOWN(Offset, MM_ALLOCATION_GRANULARITY);
        uint64_t SectionBytes = ALIGN_UP(Section->Size, PAGE_SIZE);
        if (Aligned >= SectionBytes)
            return STATUS_INVALID_VIEW_SIZE;
        if (!Size)
            Size = SectionBytes - Aligned;
        else if (Size > SectionBytes)
            return STATUS_INVALID_VIEW_SIZE;  // checked before the additions below can wrap
        else
            Size += Offset - Aligned;
        Size = ALIGN_UP(Size, PAGE_SIZE);
        if (Size > SectionBytes - Aligned)
            return STATUS_INVALID_VIEW_SIZE;
        Offset = Aligned;
        ViewProtect = Protect;
    }

    MMVAD *V = ExAllocatePoolZero(sizeof(MMVAD), VAD_TAG);
    uint16_t *State = ExAllocatePoolZero(Size / PAGE_SIZE * sizeof(uint16_t), VAD_TAG);
    if (!V || !State) {
        ExFreePoolWithTag(V, VAD_TAG);
        ExFreePoolWithTag(State, VAD_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (uint64_t i = 0; i < Size / PAGE_SIZE; i++)
        State[i] = (uint16_t)(MI_PAGE_COMMITTED | (Image ? Seg->ImagePages[i].Protect : ViewProtect));
    V->AllocationProtect = ViewProtect;
    V->Type = Image ? MEM_IMAGE : MEM_MAPPED;
    V->PageState = State;
    V->Section = Section;
    V->Segment = Seg;
    V->FirstPage = Offset / PAGE_SIZE;
    V->SharedWrite = ViewProtect == PAGE_READWRITE || ViewProtect == PAGE_EXECUTE_READWRITE;
    V->AllowExecute = Image || (Section->PageProtection &
                                (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));

    NTSTATUS Status = STATUS_SUCCESS;
    uint64_t Base = (uint64_t)*BaseAddress;
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    if (Base) {
        Base = ALIGN_DOWN(Base, MM_ALLOCATION_GRANULARITY);
        if (!MiRangeIsFree(As, Base, Base + Size))
            Status = STATUS_CONFLICTING_ADDRESSES;
        else if (Image && Base != Seg->Image.ImageBase)
            Status = STATUS_IMAGE_NOT_AT_BASE;
    } else if (Image && Seg->Image.ImageBase + Size > Seg->Image.ImageBase &&
               MiRangeIsFree(As, Seg->Image.ImageBase, Seg->Image.ImageBase + Size)) {
        Base = Seg->Image.ImageBase;
    } else {
        Base = MiFindFreeRange(As, Size, AllocationType & MEM_TOP_DOWN);
        if (!Base)
            Status = STATUS_NO_MEMORY;
        else if (Image)
            Status = STATUS_IMAGE_NOT_AT_BASE;
    }
    if (NT_SUCCESS(Status)) {
        V->Start = Base;
        V->End = Base + Size;
        MiInsertVad(As, V);
        ObReferenceObject(Section);
    }
    KeReleaseSpinLock(&As->Lock, Old);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(State, VAD_TAG);
        ExFreePoolWithTag(V, VAD_TAG);
        return Status;
    }
    *BaseAddress = (void *)Base;
    *ViewSize = Size;
    if (SectionOffset)
        *SectionOffset = Offset;
    return Status;
}

NTSTATUS MmUnmapViewOfSection(KPROCESS *Process, void *BaseAddress)
{
    KPROCESS *P = Process ? Process : KeGetCurrentThread()->ActiveProcess;
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As)
        return STATUS_INVALID_PARAMETER;
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    MMVAD *V = MiFindVad(As, (uint64_t)BaseAddress);
    if (!V || V->Type == MEM_PRIVATE || MiIsSharedUserDataVad(V)) {
        KeReleaseSpinLock(&As->Lock, Old);
        return STATUS_NOT_MAPPED_VIEW;   // the shared user data page stays (userdata.c)
    }
    MiReleaseRange(P, V, V->Start, V->End);
    MiRemoveVad(As, V);
    KeReleaseSpinLock(&As->Lock, Old);
    ObDereferenceObject(V->Section);
    ExFreePoolWithTag(V->PageState, VAD_TAG);
    ExFreePoolWithTag(V, VAD_TAG);
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Views in system space
// ---------------------------------------------------------------------------

typedef struct {
    LIST_ENTRY Link;
    uint64_t Base;
    uint64_t Pages;
    SECTION *Section;
} MI_SYSTEM_VIEW;

static KSPIN_LOCK MiSystemViewLock;
static LIST_ENTRY MiSystemViews = { &MiSystemViews, &MiSystemViews };

static void UnmapSystemPages(uint64_t Base, uint64_t Pages)
{
    for (uint64_t i = 0; i < Pages; i++) {
        uint64_t Pte = MiUnmapPage(0, Base + i * PAGE_SIZE);
        if (Pte & PTE_PRESENT)
            MiReleasePage(Pte & PTE_ADDR_MASK);
    }
}

NTSTATUS MmMapViewInSystemSpace(SECTION *Section, void **MappedBase, size_t *ViewSize)
{
    MI_SEGMENT *Seg = Section->Segment;
    uint64_t Pages = Seg->Kind == MiSegmentImage ? Seg->PageCount : ALIGN_UP(Section->Size, PAGE_SIZE) / PAGE_SIZE;
    MI_SYSTEM_VIEW *View = ExAllocatePoolZero(sizeof(*View), SEGMENT_TAG);
    uint64_t Base = (uint64_t)MmAllocateSystemVa(Pages);
    if (!View || !Base) {
        ExFreePoolWithTag(View, SEGMENT_TAG);
        if (Base)
            MmFreeSystemVa((void *)Base, Pages);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (uint64_t i = 0; i < Pages; i++) {
        uint64_t Pa;
        NTSTATUS Status = MiAcquireSegmentPage(Seg, i, true, &Pa);
        if (NT_SUCCESS(Status) && !MiMapPage(0, Base + i * PAGE_SIZE, Pa, PTE_NX | PTE_GLOBAL)) {
            MiReleasePage(Pa);
            Status = STATUS_INSUFFICIENT_RESOURCES;
        }
        if (!NT_SUCCESS(Status)) {
            UnmapSystemPages(Base, i);
            MmFreeSystemVa((void *)Base, Pages);
            ExFreePoolWithTag(View, SEGMENT_TAG);
            return Status;
        }
    }
    ObReferenceObject(Section);
    View->Base = Base;
    View->Pages = Pages;
    View->Section = Section;
    KIRQL Old;
    KeAcquireSpinLock(&MiSystemViewLock, &Old);
    InsertTailList(&MiSystemViews, &View->Link);
    KeReleaseSpinLock(&MiSystemViewLock, Old);
    *MappedBase = (void *)Base;
    *ViewSize = Pages * PAGE_SIZE;
    return STATUS_SUCCESS;
}

NTSTATUS MmUnmapViewInSystemSpace(void *MappedBase)
{
    MI_SYSTEM_VIEW *View = NULL;
    KIRQL Old;
    KeAcquireSpinLock(&MiSystemViewLock, &Old);
    for (LIST_ENTRY *E = MiSystemViews.Flink; E != &MiSystemViews; E = E->Flink) {
        MI_SYSTEM_VIEW *V = CONTAINING_RECORD(E, MI_SYSTEM_VIEW, Link);
        if (V->Base == (uint64_t)MappedBase) {
            RemoveEntryList(&V->Link);
            View = V;
            break;
        }
    }
    KeReleaseSpinLock(&MiSystemViewLock, Old);
    if (!View)
        return STATUS_NOT_MAPPED_VIEW;
    UnmapSystemPages(View->Base, View->Pages);
    MmFreeSystemVa((void *)View->Base, View->Pages);
    ObDereferenceObject(View->Section);
    ExFreePoolWithTag(View, SEGMENT_TAG);
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Section cache trimming
// ---------------------------------------------------------------------------

uint64_t MmTrimSectionCache(void)
{
    uint64_t Freed = 0;
    KIRQL Old;
    KeAcquireSpinLock(&MiSegmentListLock, &Old);
    for (LIST_ENTRY *E = MiSegmentList.Flink; E != &MiSegmentList; E = E->Flink) {
        MI_SEGMENT *Seg = CONTAINING_RECORD(E, MI_SEGMENT, Link);
        KIRQL SegOld;
        KeAcquireSpinLock(&Seg->Lock, &SegOld);
        for (uint64_t i = 0; i < Seg->PageCount; i++) {
            uint64_t Pa = Seg->Pages[i];
            // Only the segment holds it: no view maps it, so no PTE can
            // point to it. Modified pages wait for their write-back.
            if (Pa && MiGetPageReferenceCount(Pa) == 1 && !(Seg->Dirty && Seg->Dirty[i])) {
                Seg->Pages[i] = 0;
                Seg->ResidentPages--;
                MiReleasePage(Pa);
                Freed++;
            }
        }
        KeReleaseSpinLock(&Seg->Lock, SegOld);
    }
    KeReleaseSpinLock(&MiSegmentListLock, Old);
    MI_COUNT(SectionPages, -(int64_t)Freed);
    MI_COUNT(CachePagesFreed, Freed);
    return Freed;
}

// ---------------------------------------------------------------------------
// Initialisation
// ---------------------------------------------------------------------------

void MiInitializeSections(void)
{
    OBJECT_TYPE_INITIALIZER Init = { 0 };
    // Generic mapping documented for section objects.
    Init.GenericMapping = (GENERIC_MAPPING){
        STANDARD_RIGHTS_READ | SECTION_QUERY | SECTION_MAP_READ,
        STANDARD_RIGHTS_WRITE | SECTION_MAP_WRITE,
        STANDARD_RIGHTS_EXECUTE | SECTION_MAP_EXECUTE,
        SECTION_ALL_ACCESS };
    Init.ValidAccessMask = SECTION_ALL_ACCESS;
    Init.PoolTag = POOL_TAG('S', 'e', 'c', 't');
    Init.WaitObjectOffset = -1;
    Init.DeleteProcedure = SectionDelete;
    if (!NT_SUCCESS(ObCreateObjectType(u"Section", &Init, &MmSectionObjectType)))
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x4000, 0, 0, 0);
}
