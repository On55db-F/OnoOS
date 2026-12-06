// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Large pages for user mode: NtAllocateVirtualMemory with MEM_LARGE_PAGES
// (docs/LOCAL-AI.md, "Memory for model weights").
//
// Behaviour follows the documented Windows contract (VirtualAlloc,
// "Large-Page Support"): the caller needs SeLockMemoryPrivilege (checked in
// the system service), MEM_RESERVE | MEM_COMMIT together, a size that is a
// multiple of the large page minimum (2 MiB) and, if given, a base aligned
// to it. The memory is private, zeroed, physically backed at once and never
// paged out or trimmed; it is released as a whole only.
//
// Why it matters for local AI: model weights are gigabytes read over and
// over. With 4 KiB pages every 2 MiB of weights costs 512 TLB entries and a
// page walk per miss; with 2 MiB pages it costs one. Inference engines
// (llama.cpp, ONNX Runtime, PyTorch) already ask Windows for large pages
// when the privilege is there.
//
// Page tables: a 2 MiB page is a page-directory entry with PS set
// (Intel SDM vol. 3A 4.5, AMD APM vol. 2 5.3.4). The working-set manager
// and the page-out code walk with MiGetPte, which returns NULL under a
// large page and makes them skip 2 MiB at a time; FreeTables never frees a
// PS entry as a table.

#include <onoos/mm.h>
#include <onoos/ke.h>
#include "mi.h"

#define LP_PAGES  (MI_LARGE_PAGE_SIZE / PAGE_SIZE)     // 512
#define LP_TAG    POOL_TAG('M', 'm', 'L', 'p')

// Page-directory entry for Va (user space), creating the PML4/PDPT levels
// if Create is set. Caller holds the address-space lock.
static uint64_t *GetPde(uint64_t Pml4Pa, uint64_t Va, bool Create)
{
    uint64_t *Table = MmPhysToVirt(Pml4Pa);
    for (int Shift = 39; Shift > 21; Shift -= 9) {
        uint64_t *Entry = &Table[(Va >> Shift) & 511];
        if (!(*Entry & PTE_PRESENT)) {
            if (!Create)
                return NULL;
            uint64_t Pa = MmAllocatePhysicalPages(1);
            if (!Pa)
                return NULL;
            memset(MmPhysToVirt(Pa), 0, PAGE_SIZE);
            *Entry = Pa | PTE_PRESENT | PTE_WRITE | PTE_USER;
        } else if (*Entry & PTE_LARGE) {
            return NULL;    // 1 GiB page: never used in user space
        }
        Table = MmPhysToVirt(*Entry & PTE_ADDR_MASK);
    }
    return &Table[(Va >> 21) & 511];
}

uint64_t MiGetLargePagePhysical(uint64_t Pml4Pa, uint64_t Va)
{
    if (Va > MM_HIGHEST_USER_ADDRESS)
        return 0;
    uint64_t *Pde = GetPde(Pml4Pa, Va, false);
    if (!Pde || (*Pde & (PTE_PRESENT | PTE_LARGE)) != (PTE_PRESENT | PTE_LARGE))
        return 0;
    return (*Pde & PTE_ADDR_MASK & ~(MI_LARGE_PAGE_SIZE - 1)) | (Va & (MI_LARGE_PAGE_SIZE - 1));
}

static void FreeFrames(uint64_t *Frames, uint64_t Count)
{
    for (uint64_t i = 0; i < Count; i++)
        if (Frames[i])
            MmFreePhysicalPages(Frames[i], LP_PAGES);
    ExFreePoolWithTag(Frames, LP_TAG);
}

NTSTATUS MiAllocateLargePages(KPROCESS *P, void **BaseAddress, size_t *RegionSize, uint32_t AllocationType,
                              uint32_t Protect)
{
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    const uint32_t Both = MEM_RESERVE | MEM_COMMIT;
    if ((AllocationType & Both) != Both || (AllocationType & ~(Both | MEM_LARGE_PAGES | MEM_TOP_DOWN)))
        return STATUS_INVALID_PARAMETER;
    // Data only: weights and activations are never code (W^X stays simple).
    if (Protect != PAGE_READWRITE && Protect != PAGE_READONLY)
        return STATUS_INVALID_PAGE_PROTECTION;
    uint64_t Base = (uint64_t)*BaseAddress, Size = *RegionSize;
    if (Size == 0 || (Size & (MI_LARGE_PAGE_SIZE - 1)) || Size > MM_HIGHEST_USER_ADDRESS / 2 ||
        (Base & (MI_LARGE_PAGE_SIZE - 1)) || Base > MM_HIGHEST_USER_ADDRESS)
        return STATUS_INVALID_PARAMETER;
    uint64_t Count = Size / MI_LARGE_PAGE_SIZE;
    if (Count * LP_PAGES > MmGetFreePageCount())
        return STATUS_INSUFFICIENT_RESOURCES;

    // Physical frames first, zeroed, without holding the address-space lock.
    uint64_t *Frames = ExAllocatePoolZero(Count * sizeof(uint64_t), LP_TAG);
    MMVAD *V = ExAllocatePoolZero(sizeof(MMVAD), VAD_TAG);
    uint16_t *State = ExAllocatePoolZero(Size / PAGE_SIZE * sizeof(uint16_t), VAD_TAG);
    if (!Frames || !V || !State) {
        ExFreePoolWithTag(Frames, LP_TAG);
        ExFreePoolWithTag(V, VAD_TAG);
        ExFreePoolWithTag(State, VAD_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (uint64_t i = 0; i < Count; i++) {
        Frames[i] = MmAllocatePhysicalPagesAligned(LP_PAGES, LP_PAGES);
        if (!Frames[i]) {
            // Fragmented physical memory: like Windows, fail rather than
            // fall back to small pages behind the caller's back.
            FreeFrames(Frames, Count);
            ExFreePoolWithTag(V, VAD_TAG);
            ExFreePoolWithTag(State, VAD_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        memset(MmPhysToVirt(Frames[i]), 0, MI_LARGE_PAGE_SIZE);
    }

    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    NTSTATUS Status = STATUS_SUCCESS;
    uint64_t Start, Mapped = 0;
    if (Base) {
        Start = Base;
        if (Start < MM_LOWEST_USER_ADDRESS || Start + Size > MM_HIGHEST_USER_ADDRESS + 1) {
            Status = STATUS_INVALID_PARAMETER;
            goto Fail;
        }
        if (!MiRangeIsFree(As, Start, Start + Size)) {
            Status = STATUS_CONFLICTING_ADDRESSES;
            goto Fail;
        }
    } else {
        // One large page more than needed, so that an aligned start fits.
        uint64_t Found = MiFindFreeRange(As, Size + MI_LARGE_PAGE_SIZE, AllocationType & MEM_TOP_DOWN);
        if (!Found) {
            Status = STATUS_NO_MEMORY;
            goto Fail;
        }
        Start = ALIGN_UP(Found, MI_LARGE_PAGE_SIZE);
    }

    uint64_t Flags = PTE_PRESENT | PTE_USER | PTE_LARGE | PTE_NX | (Protect == PAGE_READWRITE ? PTE_WRITE : 0);
    for (; Mapped < Count; Mapped++) {
        uint64_t Va = Start + Mapped * MI_LARGE_PAGE_SIZE;
        uint64_t *Pde = GetPde(P->DirectoryTableBase, Va, true);
        if (!Pde) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto Unmap;
        }
        if (*Pde & PTE_PRESENT) {
            // A page table left by earlier small allocations: the range is
            // free, so it must be empty (no page, no page-file slot).
            uint64_t *Pt = MmPhysToVirt(*Pde & PTE_ADDR_MASK);
            for (unsigned i = 0; i < 512; i++) {
                if (Pt[i]) {
                    Status = STATUS_CONFLICTING_ADDRESSES;
                    goto Unmap;
                }
            }
            uint64_t TablePa = *Pde & PTE_ADDR_MASK;
            *Pde = 0;
            MiFlushProcessTlb(P, Va, 1);    // drops the cached directory entry too
            MmFreePhysicalPages(TablePa, 1);
        }
        *Pde = Frames[Mapped] | Flags;
    }

    V->Start = Start;
    V->End = Start + Size;
    V->AllocationProtect = Protect;
    V->Type = MEM_PRIVATE;
    V->PageState = State;
    V->LargePages = true;
    for (uint64_t i = 0; i < Size / PAGE_SIZE; i++)
        State[i] = (uint16_t)(MI_PAGE_COMMITTED | Protect);
    MiInsertVad(As, V);
    MiAddCommitted(As, (int64_t)(Size / PAGE_SIZE));
    KeReleaseSpinLock(&As->Lock, Old);
    ExFreePoolWithTag(Frames, LP_TAG);
    *BaseAddress = (void *)Start;
    *RegionSize = Size;
    return STATUS_SUCCESS;

Unmap:
    for (uint64_t i = 0; i < Mapped; i++) {
        uint64_t *Pde = GetPde(P->DirectoryTableBase, Start + i * MI_LARGE_PAGE_SIZE, false);
        if (Pde)
            *Pde = 0;
    }
    if (Mapped)
        MiFlushProcessTlb(P, Start, Mapped * LP_PAGES);
Fail:
    KeReleaseSpinLock(&As->Lock, Old);
    FreeFrames(Frames, Count);
    ExFreePoolWithTag(V, VAD_TAG);
    ExFreePoolWithTag(State, VAD_TAG);
    return Status;
}

// Unmaps and frees every large page of V. Caller holds As->Lock (from
// MiReleaseRange: MEM_RELEASE or the end of the process).
void MiReleaseLargePages(KPROCESS *P, MMVAD *V)
{
    uint64_t Count = (V->End - V->Start) / MI_LARGE_PAGE_SIZE;
    uint64_t Frames[16];
    for (uint64_t Done = 0; Done < Count;) {
        // In batches: one TLB shootdown per batch, frames freed after it.
        unsigned n = 0;
        uint64_t First = Done;
        for (; n < ARRAY_SIZE(Frames) && Done < Count; Done++) {
            uint64_t *Pde = GetPde(P->DirectoryTableBase, V->Start + Done * MI_LARGE_PAGE_SIZE, false);
            if (!Pde || (*Pde & (PTE_PRESENT | PTE_LARGE)) != (PTE_PRESENT | PTE_LARGE))
                KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x4000, (uint64_t)V, Done, Pde ? *Pde : 0);
            Frames[n++] = *Pde & PTE_ADDR_MASK & ~(MI_LARGE_PAGE_SIZE - 1);
            *Pde = 0;
        }
        MiFlushProcessTlb(P, V->Start + First * MI_LARGE_PAGE_SIZE, (uint64_t)n * LP_PAGES);
        for (unsigned i = 0; i < n; i++)
            MmFreePhysicalPages(Frames[i], LP_PAGES);
    }
    MiAddCommitted(P->AddressSpace, -(int64_t)((V->End - V->Start) / PAGE_SIZE));
    memset(V->PageState, 0, (V->End - V->Start) / PAGE_SIZE * sizeof(uint16_t));
}

// ---------------------------------------------------------------------------
// Boot self-test (kernel callers: no privilege check here, the system
// service does it).
// ---------------------------------------------------------------------------

void MmRunLargePageSelfTests(void (*Check)(bool Ok, const char *What))
{
    uint64_t FreeAtStart = MmGetFreePageCount();
    KPROCESS *P = ExAllocatePoolZero(sizeof(KPROCESS), LP_TAG);
    if (!P)
        return;
    KeInitializeProcess(P, KE_DEFAULT_PRIORITY, "lp-test");
    if (!NT_SUCCESS(MmCreateProcessAddressSpace(P))) {
        ExFreePoolWithTag(P, LP_TAG);
        Check(false, "mm: address space for the large page test");
        return;
    }
    uint64_t FreeBefore = MmGetFreePageCount();

    void *Base = NULL;
    size_t Size = MI_LARGE_PAGE_SIZE + 4096;
    Check(MmAllocateVirtualMemory(P, &Base, &Size, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, PAGE_READWRITE) ==
              STATUS_INVALID_PARAMETER,
          "mm: large pages refuse a size that is not a multiple of 2 MiB");
    Size = MI_LARGE_PAGE_SIZE;
    Check(MmAllocateVirtualMemory(P, &Base, &Size, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES,
                                  PAGE_EXECUTE_READWRITE) == STATUS_INVALID_PAGE_PROTECTION,
          "mm: large pages are never executable");
    Check(MmAllocateVirtualMemory(P, &Base, &Size, MEM_RESERVE | MEM_LARGE_PAGES, PAGE_READWRITE) ==
              STATUS_INVALID_PARAMETER,
          "mm: large pages need MEM_RESERVE | MEM_COMMIT");

    Size = 2 * MI_LARGE_PAGE_SIZE;
    NTSTATUS S = MmAllocateVirtualMemory(P, &Base, &Size, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES,
                                         PAGE_READWRITE);
    Check(NT_SUCCESS(S) && !((uint64_t)Base & (MI_LARGE_PAGE_SIZE - 1)) && Size == 2 * MI_LARGE_PAGE_SIZE,
          "mm: two 2 MiB pages allocated at a 2 MiB boundary");
    if (NT_SUCCESS(S)) {
        uint64_t Va = (uint64_t)Base;
        uint64_t Pa0 = MmGetUserPagePhysical(P, Va), Pa1 = MmGetUserPagePhysical(P, Va + 0x1FF000);
        Check(Pa0 && !(Pa0 & (MI_LARGE_PAGE_SIZE - 1)) && Pa1 == Pa0 + 0x1FF000,
              "mm: each large page is one aligned, contiguous 2 MiB frame");
        Check(MiGetLargePagePhysical(P->DirectoryTableBase, Va + MI_LARGE_PAGE_SIZE) != 0,
              "mm: mapped by page-directory entries (PS set)");

        KAPC_STATE Apc;
        KeStackAttachProcess(P, &Apc);
        uint64_t Pattern = 0x0123456789ABCDEFULL, Zero = 1, Back = 0;
        S = MmCopyFromUser(&Zero, (void *)(Va + 0x3FFFF8), sizeof(Zero));
        bool ZeroOk = NT_SUCCESS(S) && Zero == 0;
        S = MmCopyToUser((void *)(Va + 0x200000), &Pattern, sizeof(Pattern));
        if (NT_SUCCESS(S))
            S = MmCopyFromUser(&Back, (void *)(Va + 0x200000), sizeof(Back));
        KeUnstackDetachProcess(&Apc);
        Check(ZeroOk, "mm: large pages start zeroed");
        Check(NT_SUCCESS(S) && Back == Pattern, "mm: large pages are readable and writable");

        MEMORY_BASIC_INFORMATION Info;
        Check(NT_SUCCESS(MmQueryVirtualMemory(P, Base, &Info)) && Info.RegionSize == Size &&
                  Info.State == MEM_COMMIT && Info.Protect == PAGE_READWRITE,
              "mm: NtQueryVirtualMemory describes the large page region");

        void *Part = (void *)(Va + MI_LARGE_PAGE_SIZE);
        size_t PartSize = MI_LARGE_PAGE_SIZE;
        uint32_t OldProtect;
        Check(MmProtectVirtualMemory(P, &Part, &PartSize, PAGE_READONLY, &OldProtect) ==
                  STATUS_INVALID_PAGE_PROTECTION,
              "mm: large pages keep their protection");
        Check(MmFreeVirtualMemory(P, &Part, &PartSize, MEM_DECOMMIT) == STATUS_UNABLE_TO_FREE_VM,
              "mm: large pages cannot be decommitted in part");
        size_t Zero0 = 0;
        Check(NT_SUCCESS(MmFreeVirtualMemory(P, &Base, &Zero0, MEM_RELEASE)), "mm: large page region released");
        // The 1024 frames are back (a few pages may have gone to page
        // tables and to the pool).
        Check(MmGetFreePageCount() + 16 >= FreeBefore, "mm: large page frames returned on release");

        // Allocated again at the same place, where the page directory now
        // has empty entries, then left for the address-space teardown.
        void *Again = Base;
        Size = MI_LARGE_PAGE_SIZE;
        Check(NT_SUCCESS(MmAllocateVirtualMemory(P, &Again, &Size, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES,
                                                 PAGE_READONLY)) && Again == Base,
              "mm: large page allocated again at a chosen base");
    }
    MmDeleteProcessAddressSpace(P);
    ExFreePoolWithTag(P, LP_TAG);
    Check(MmGetFreePageCount() + 16 >= FreeAtStart, "mm: large pages and their tables returned with the process");
}
