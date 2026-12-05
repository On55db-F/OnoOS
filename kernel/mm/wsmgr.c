// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Working sets and memory statistics.
//
// The working set of a process is the set of its resident user pages. A
// page can be taken away from a process only if it can be brought back
// without loss:
//   - a page of a section that the process has not copied (image and file
//     pages, shared memory): the section keeps it, the process faults it
//     back in from there;
//   - a private page that holds only zeroes: it becomes demand-zero again.
//   - any other private page (written data, copied pages), when a page file
//     exists: it is written there first (pagefile.c).
//
// Pages are aged with the accessed bit of their PTE (Intel SDM vol. 3,
// 4.8 "Accessed and Dirty Flags"): one pass clears it, the next one trims
// the pages that were not touched in between (a "clock" approximation of
// least recently used, as described in general terms in "Windows
// Internals", working set management).
//
// The working-set manager thread runs every second. It writes back the pages
// modified through writable file views (like a lazy writer), and below the
// low-water mark it ages and trims every process, frees the file cache
// pages that no process maps (MmTrimSectionCache) and pages out unused
// private pages.

#include "mi.h"
#include <onoos/amd64.h>

#define MI_LOW_MEMORY_DIVISOR   32      // trim below 1/32 of memory free...
#define MI_LOW_MEMORY_MIN_PAGES 512     // ... or below 2 MiB

static bool PageIsZero(uint64_t Pa)
{
    const uint64_t *Words = MmPhysToVirt(Pa);
    for (unsigned i = 0; i < PAGE_SIZE / 8; i++)
        if (Words[i])
            return false;
    return true;
}

// Ages and trims one address space. Caller holds MiAddressSpaceListLock, so
// the address space cannot go away.
static uint64_t TrimAddressSpace(MM_ADDRESS_SPACE *As, uint32_t Flags)
{
    KPROCESS *P = As->Process;
    uint64_t Trimmed = 0;
    bool Aged = false;
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    for (LIST_ENTRY *E = As->VadList.Flink; E != &As->VadList; E = E->Flink) {
        MMVAD *V = CONTAINING_RECORD(E, MMVAD, Link);
        for (uint64_t Va = V->Start; Va < V->End; Va += PAGE_SIZE) {
            uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
            if (!Pte) {
                // No page table here: skip to the next 2 MiB.
                Va = ALIGN_UP(Va + 1, 2ULL << 20) - PAGE_SIZE;
                continue;
            }
            uint64_t Entry = *Pte;
            if (!(Entry & PTE_PRESENT))
                continue;
            uint16_t State = V->PageState[(Va - V->Start) / PAGE_SIZE];
            bool Accessed = Entry & PTE_ACCESSED;
            bool Candidate = (Flags & MM_TRIM_ALL) || ((Flags & MM_TRIM_UNUSED) && !Accessed);
            bool Shared = V->Type != MEM_PRIVATE && !(State & MI_PAGE_PRIVATE);

            if (Candidate && Shared) {
                // The section keeps the page: drop the process's mapping
                // (a page written through a writable file view is written
                // back to the file later).
                uint64_t Was = __atomic_exchange_n(Pte, 0, __ATOMIC_ACQ_REL);
                MiFlushProcessTlb(P, Va, 1);
                MiNoteViewPteDirty(V, Va, Was);
                MiReleasePage(Entry & PTE_ADDR_MASK);
                As->ResidentPages--;
                Trimmed++;
                MI_COUNT(TrimmedPages, 1);
                continue;
            }
            if (Candidate && V->Type == MEM_PRIVATE && (Flags & MM_TRIM_ZERO_PAGES)) {
                // Unmap first, then look: nobody can write to the page while
                // we check it (a fault waits for As->Lock).
                uint64_t Was = __atomic_exchange_n(Pte, 0, __ATOMIC_ACQ_REL);
                MiFlushProcessTlb(P, Va, 1);
                if (PageIsZero(Was & PTE_ADDR_MASK)) {
                    MiReleasePage(Was & PTE_ADDR_MASK);
                    As->ResidentPages--;
                    Trimmed++;
                    MI_COUNT(ZeroPagesReclaimed, 1);
                    continue;
                }
                *Pte = Was;
                Entry = Was;
            }
            if ((Flags & MM_TRIM_AGE) && (Entry & PTE_ACCESSED)) {
                __atomic_and_fetch(Pte, ~PTE_ACCESSED, __ATOMIC_RELAXED);
                Aged = true;
            }
        }
    }
    // A stale TLB entry only delays setting the accessed bit again; one
    // flush for the whole pass is enough.
    if (Aged)
        MiFlushProcessTlb(P, 0, ~0ULL);
    KeReleaseSpinLock(&As->Lock, Old);
    return Trimmed;
}

uint64_t MmTrimWorkingSets(KPROCESS *Process, uint32_t Flags)
{
    uint64_t Trimmed = 0;
    KIRQL Old;
    KeAcquireSpinLock(&MiAddressSpaceListLock, &Old);
    for (LIST_ENTRY *E = MiAddressSpaceList.Flink; E != &MiAddressSpaceList; E = E->Flink) {
        MM_ADDRESS_SPACE *As = CONTAINING_RECORD(E, MM_ADDRESS_SPACE, Link);
        if (!Process || As->Process == Process)
            Trimmed += TrimAddressSpace(As, Flags);
    }
    KeReleaseSpinLock(&MiAddressSpaceListLock, Old);
    return Trimmed;
}

// ---------------------------------------------------------------------------
// The working-set manager
// ---------------------------------------------------------------------------

static void WorkingSetManager(void *Context)
{
    uint64_t Low = MmGetTotalPageCount() / MI_LOW_MEMORY_DIVISOR;
    if (Low < MI_LOW_MEMORY_MIN_PAGES)
        Low = MI_LOW_MEMORY_MIN_PAGES;
    KdPrint("mm: working-set manager started (trims below %llu KiB free)\n", (Low * PAGE_SIZE) >> 10);
    LARGE_INTEGER Second = { .QuadPart = -10000000LL };
    for (;;) {
        KeDelayExecutionThread(KernelMode, false, &Second);
        MiWriteBackDirtyPages();
        uint64_t Free = MmGetFreePageCount();
        if (Free >= 2 * Low)
            continue;
        // Getting low: age (so that the next pass knows what is in use);
        // below the mark, take back unused pages and the file cache.
        uint32_t Flags = MM_TRIM_AGE;
        if (Free < Low)
            Flags |= MM_TRIM_UNUSED | MM_TRIM_ZERO_PAGES;
        uint64_t Trimmed = MmTrimWorkingSets(NULL, Flags);
        uint64_t Cache = Free < Low ? MmTrimSectionCache() : 0;
        uint64_t Out = 0;
        Free = MmGetFreePageCount();
        if (Free < Low)
            Out = MiPageOutWorkingSets(MM_TRIM_UNUSED, 2 * Low - Free);
        if (Trimmed || Cache || Out)
            KdPrint("mm: low memory (%llu KiB free): %llu pages trimmed, %llu cache pages freed, "
                    "%llu pages written to the page file\n", (Free * PAGE_SIZE) >> 10, Trimmed, Cache, Out);
    }
}

void MiInitializeSections(void);

void MmInitSystemPhase1(void)
{
    MiInitializeSections();
    if (!NT_SUCCESS(KeCreateSystemThread(WorkingSetManager, NULL, KE_SYSTEM_THREAD_PRIORITY + 2,
                                         "MmWorkingSetManager", NULL)))
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x4001, 0, 0, 0);
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

void MmQuerySystemStatistics(MM_SYSTEM_STATISTICS *S)
{
    memset(S, 0, sizeof(*S));
    S->TotalPages = MmGetTotalPageCount();
    S->FreePages = MmGetFreePageCount();
    S->CommittedPages = MiCounters.CommittedPages;
    MiQueryPageFileStatistics(&S->PageFilePages, &S->PageFileInUse, &S->PageFilePeak);
    S->CommitLimit = S->TotalPages + S->PageFilePages;
    S->SharedPages = MiCountSharedPages();
    S->SectionPages = MiCounters.SectionPages;
    S->Sections = MiCounters.Sections;
    S->ImageSections = MiCounters.ImageSections;
    S->PageFaults = MiCounters.PageFaults;
    S->DemandZeroFaults = MiCounters.DemandZeroFaults;
    S->CopyOnWriteFaults = MiCounters.CopyOnWriteFaults;
    S->PageReads = MiCounters.PageReads;
    S->TrimmedPages = MiCounters.TrimmedPages;
    S->ZeroPagesReclaimed = MiCounters.ZeroPagesReclaimed;
    S->CachePagesFreed = MiCounters.CachePagesFreed;
    S->PagesWrittenToPageFile = MiCounters.PagesWrittenToPageFile;
    S->PagesReadFromPageFile = MiCounters.PagesReadFromPageFile;
    S->MappedPagesWritten = MiCounters.MappedPagesWritten;
}
