// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The page file.
//
// PAGEFILE.SYS at the root of the boot volume, or else of the first disk
// volume that has one (the boot volume can be a CD), when it can be
// written, receives the private pages that the working-set
// manager takes from processes (pages a process wrote, which cannot be read
// again from a file). The file must already exist: its size is the page
// file's size, and it is written in place (the FAT driver does not grow
// files). It is divided into page-sized slots tracked by a bitmap.
//
// Paging out a page (the "transition" state described in general terms in
// "Windows Internals", memory management):
//   1. under the address-space lock, the PTE becomes "transition" (not
//      present, still holding the physical page) and the TLB is flushed;
//   2. without locks, the page is written to a free slot;
//   3. under the lock again, if the PTE is still the same transition entry,
//      it becomes a page-file entry (slot number) and the page is freed.
//      If the process touched the page meanwhile, the fault made it present
//      again and the slot is simply given back.
// Paging in happens in the page fault handler (virtual.c): it drops the
// lock, reads the slot into a new page, then retries the fault.
//
// A page file entry never outlives its address space: MiReleaseRange frees
// the slot. The page file cannot be opened from user mode while in use
// (it holds other processes' memory).

#include "mi.h"
#include <onoos/amd64.h>

#define MI_PAGE_FILE_PATH   "\\PAGEFILE.SYS"
#define MI_PAGE_FILE_MIN    (1ULL << 20)        // smaller files are ignored
#define MI_PAGE_OUT_BATCH   32
#define PAGEFILE_TAG        POOL_TAG('M', 'm', 'P', 'f')

typedef struct {
    IO_FILE *File;
    uint64_t Slots;
    uint64_t *Bitmap;
    uint64_t BitmapBytes;
    uint64_t Used;
    uint64_t Peak;
    uint64_t Hint;
    KSPIN_LOCK Lock;
    char Key[96];
} MI_PAGING_FILE;

static MI_PAGING_FILE MiPagingFile;

bool MiPageFileActive(void)
{
    return MiPagingFile.File != NULL;
}

bool MmIsPagingFile(const char *Key)
{
    return MiPagingFile.File && MiStringsEqual(MiPagingFile.Key, Key);
}

// ---------------------------------------------------------------------------
// Slots
// ---------------------------------------------------------------------------

bool MiAllocatePageFileSlot(uint64_t *Slot)
{
    MI_PAGING_FILE *F = &MiPagingFile;
    if (!F->File)
        return false;
    bool Found = false;
    KIRQL Old;
    KeAcquireSpinLock(&F->Lock, &Old);
    uint64_t Words = (F->Slots + 63) / 64;
    for (uint64_t n = 0; n < Words && !Found; n++) {
        uint64_t w = (F->Hint + n) % Words;
        uint64_t Free = ~F->Bitmap[w];
        if (!Free)
            continue;
        uint64_t Bit = (uint64_t)__builtin_ctzll(Free);
        uint64_t S = w * 64 + Bit;
        if (S >= F->Slots)
            continue;
        F->Bitmap[w] |= 1ULL << Bit;
        F->Hint = w;
        if (++F->Used > F->Peak)
            F->Peak = F->Used;
        *Slot = S;
        Found = true;
    }
    KeReleaseSpinLock(&F->Lock, Old);
    return Found;
}

void MiFreePageFileSlot(uint64_t Slot)
{
    MI_PAGING_FILE *F = &MiPagingFile;
    KIRQL Old;
    KeAcquireSpinLock(&F->Lock, &Old);
    if (Slot < F->Slots && (F->Bitmap[Slot / 64] & (1ULL << (Slot % 64)))) {
        F->Bitmap[Slot / 64] &= ~(1ULL << (Slot % 64));
        F->Used--;
    } else {
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x4100, Slot, F->Slots, 0);
    }
    KeReleaseSpinLock(&F->Lock, Old);
}

// ---------------------------------------------------------------------------
// I/O
// ---------------------------------------------------------------------------

NTSTATUS MiReadPageFile(uint64_t Slot, uint64_t Pa)
{
    uint32_t Done = 0;
    NTSTATUS Status = IoReadFile(MiPagingFile.File, Slot * PAGE_SIZE, MmPhysToVirt(Pa), PAGE_SIZE, &Done);
    if (NT_SUCCESS(Status) && Done != PAGE_SIZE)
        Status = STATUS_END_OF_FILE;
    if (NT_SUCCESS(Status))
        MI_COUNT(PagesReadFromPageFile, 1);
    return Status;
}

NTSTATUS MiWritePageFile(uint64_t Slot, uint64_t Pa)
{
    uint32_t Done = 0;
    NTSTATUS Status = IoWriteFile(MiPagingFile.File, Slot * PAGE_SIZE, MmPhysToVirt(Pa), PAGE_SIZE, &Done);
    if (NT_SUCCESS(Status) && Done != PAGE_SIZE)
        Status = STATUS_END_OF_FILE;
    return Status;
}

// ---------------------------------------------------------------------------
// Paging out
// ---------------------------------------------------------------------------

typedef struct {
    uint64_t Va;
    uint64_t Pa;
    uint64_t Slot;
    uint64_t Entry;                 // the transition entry written to the PTE
    bool Written;
} MI_PAGE_OUT;

// Takes up to MI_PAGE_OUT_BATCH private pages from As, starting at *Resume.
static unsigned CollectPages(MM_ADDRESS_SPACE *As, uint32_t Flags, uint64_t *Resume, MI_PAGE_OUT *Batch)
{
    KPROCESS *P = As->Process;
    unsigned N = 0;
    for (LIST_ENTRY *E = As->VadList.Flink; E != &As->VadList && N < MI_PAGE_OUT_BATCH; E = E->Flink) {
        MMVAD *V = CONTAINING_RECORD(E, MMVAD, Link);
        if (V->End <= *Resume)
            continue;
        uint64_t Va = V->Start > *Resume ? V->Start : *Resume;
        for (; Va < V->End && N < MI_PAGE_OUT_BATCH; Va += PAGE_SIZE) {
            uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
            if (!Pte) {
                Va = ALIGN_UP(Va + 1, 2ULL << 20) - PAGE_SIZE;
                continue;
            }
            uint64_t Entry = *Pte;
            if (!(Entry & PTE_PRESENT))
                continue;
            uint16_t State = V->PageState[(Va - V->Start) / PAGE_SIZE];
            bool Private = V->Type == MEM_PRIVATE || (State & MI_PAGE_PRIVATE);
            if (!Private || (!(Flags & MM_TRIM_ALL) && (Entry & PTE_ACCESSED)))
                continue;
            uint64_t Slot;
            if (!MiAllocatePageFileSlot(&Slot))
                return N;
            uint64_t Pa = Entry & PTE_ADDR_MASK;
            uint64_t Transition = Pa | MI_PTE_TRANSITION;
            __atomic_store_n(Pte, Transition, __ATOMIC_RELEASE);
            MiFlushProcessTlb(P, Va, 1);
            MiReferencePage(Pa);            // ours, for the write
            Batch[N++] = (MI_PAGE_OUT){ Va, Pa, Slot, Transition, false };
        }
        *Resume = Va;
    }
    if (N < MI_PAGE_OUT_BATCH)
        *Resume = ~0ULL;                    // the whole address space was scanned
    return N;
}

static uint64_t PageOutAddressSpace(MM_ADDRESS_SPACE *As, uint32_t Flags, uint64_t Target)
{
    KPROCESS *P = As->Process;
    MI_PAGE_OUT Batch[MI_PAGE_OUT_BATCH];
    uint64_t Done = 0, Resume = 0;
    while (Done < Target && Resume != ~0ULL) {
        KIRQL Old;
        KeAcquireSpinLock(&As->Lock, &Old);
        unsigned N = CollectPages(As, Flags, &Resume, Batch);
        KeReleaseSpinLock(&As->Lock, Old);
        if (!N)
            break;

        bool Failed = false;
        for (unsigned i = 0; i < N; i++) {
            NTSTATUS Status = MiWritePageFile(Batch[i].Slot, Batch[i].Pa);
            Batch[i].Written = NT_SUCCESS(Status);
            if (!Batch[i].Written && !Failed) {
                KdPrint("mm: page file write failed (0x%08x)\n", (unsigned)Status);
                Failed = true;
            }
        }

        KeAcquireSpinLock(&As->Lock, &Old);
        for (unsigned i = 0; i < N; i++) {
            MI_PAGE_OUT *B = &Batch[i];
            uint64_t *Pte = MiGetPte(P->DirectoryTableBase, B->Va, false);
            if (B->Written && Pte && *Pte == B->Entry) {
                *Pte = MiMakePageFilePte(B->Slot);
                MiReleasePage(B->Pa);       // the PTE's reference
                As->ResidentPages--;
                As->PagedOutPages++;
                Done++;
                MI_COUNT(PagesWrittenToPageFile, 1);
                MI_COUNT(TrimmedPages, 1);
            } else {
                // Touched meanwhile (made present again), freed, or not written.
                MiFreePageFileSlot(B->Slot);
            }
        }
        KeReleaseSpinLock(&As->Lock, Old);
        for (unsigned i = 0; i < N; i++)
            MiReleasePage(Batch[i].Pa);     // ours
        if (Failed)
            break;
    }
    return Done;
}

uint64_t MiPageOutWorkingSets(uint32_t Flags, uint64_t Target)
{
    if (!MiPageFileActive() || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return 0;
    MM_ADDRESS_SPACE *List[64];
    unsigned N = 0;
    KIRQL Old;
    KeAcquireSpinLock(&MiAddressSpaceListLock, &Old);
    for (LIST_ENTRY *E = MiAddressSpaceList.Flink; E != &MiAddressSpaceList && N < 64; E = E->Flink) {
        MM_ADDRESS_SPACE *As = CONTAINING_RECORD(E, MM_ADDRESS_SPACE, Link);
        if (As->Deleting)
            continue;
        __atomic_add_fetch(&As->PageOutRefs, 1, __ATOMIC_ACQ_REL);
        List[N++] = As;
    }
    KeReleaseSpinLock(&MiAddressSpaceListLock, Old);

    uint64_t Done = 0;
    for (unsigned i = 0; i < N; i++) {
        if (Done < Target)
            Done += PageOutAddressSpace(List[i], Flags, Target - Done);
        __atomic_sub_fetch(&List[i]->PageOutRefs, 1, __ATOMIC_ACQ_REL);
    }
    return Done;
}

uint64_t MmPageOutProcess(KPROCESS *Process, uint32_t Flags)
{
    MM_ADDRESS_SPACE *As = Process->AddressSpace;
    if (!As || !MiPageFileActive() || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return 0;
    return PageOutAddressSpace(As, Flags, ~0ULL);
}

// ---------------------------------------------------------------------------
// Initialisation and statistics
// ---------------------------------------------------------------------------

static NTSTATUS TryPagingFile(const char *Path, IO_FILE **Out);

void MmInitializePagingFile(void)
{
    // The boot volume first, then the partitions of the first disks.
    char Path[80];
    IO_FILE *File = NULL;
    if (!NT_SUCCESS(TryPagingFile(MI_PAGE_FILE_PATH, &File))) {
        for (unsigned Disk = 0; Disk < 4 && !File; Disk++)
            for (unsigned Part = 1; Part <= 4 && !File; Part++) {
                RtlFormatString(Path, sizeof(Path), "\\Device\\Harddisk%u\\Partition%u%s", Disk, Part,
                                MI_PAGE_FILE_PATH);
                TryPagingFile(Path, &File);
            }
    }
    if (!File) {
        KdPrint("mm: no usable page file: only clean and zero pages can be trimmed\n");
        return;
    }
    MI_PAGING_FILE *F = &MiPagingFile;
    uint64_t Slots = IoGetFileSize(File) / PAGE_SIZE;
    F->BitmapBytes = ALIGN_UP((Slots + 63) / 64 * 8, PAGE_SIZE);
    F->Bitmap = MmAllocateNonPagedMemory(F->BitmapBytes);   // zeroed
    if (!F->Bitmap) {
        IoCloseFile(File);
        return;
    }
    F->Slots = Slots;
    IoGetFileKey(File, F->Key, sizeof(F->Key));
    F->File = File;
    KdPrint("mm: page file %s: %llu KiB (%llu slots)\n", F->Key, (Slots * PAGE_SIZE) >> 10, Slots);
}

// Opens Path if it is a page file candidate: big enough and writable.
static NTSTATUS TryPagingFile(const char *Path, IO_FILE **Out)
{
    IO_FILE *File;
    NTSTATUS Status = IoOpenFile(Path, &File);
    if (!NT_SUCCESS(Status))
        return Status;
    uint64_t Size = IoGetFileSize(File);
    if (Size < MI_PAGE_FILE_MIN) {
        KdPrint("mm: %s is too small (%llu bytes), not used\n", Path, Size);
        IoCloseFile(File);
        return STATUS_INVALID_PARAMETER;
    }
    if (File->Vpb && File->Vpb->RealDevice && (File->Vpb->RealDevice->Characteristics & FILE_READ_ONLY_DEVICE)) {
        IoCloseFile(File);
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    // The volume must be writable: rewrite the first slot with its own data.
    uint64_t Probe = MmAllocatePhysicalPages(1);
    if (!Probe) {
        IoCloseFile(File);
        return STATUS_NO_MEMORY;
    }
    uint32_t Done = 0;
    Status = IoReadFile(File, 0, MmPhysToVirt(Probe), PAGE_SIZE, &Done);
    if (NT_SUCCESS(Status))
        Status = IoWriteFile(File, 0, MmPhysToVirt(Probe), PAGE_SIZE, &Done);
    MmFreePhysicalPages(Probe, 1);
    if (!NT_SUCCESS(Status)) {
        KdPrint("mm: %s cannot be written (0x%08x), not used\n", Path, (unsigned)Status);
        IoCloseFile(File);
        return Status;
    }
    *Out = File;
    return STATUS_SUCCESS;
}

void MiQueryPageFileStatistics(uint64_t *Total, uint64_t *Used, uint64_t *Peak)
{
    KIRQL Old;
    KeAcquireSpinLock(&MiPagingFile.Lock, &Old);
    *Total = MiPagingFile.Slots;
    *Used = MiPagingFile.Used;
    *Peak = MiPagingFile.Peak;
    KeReleaseSpinLock(&MiPagingFile.Lock, Old);
}
