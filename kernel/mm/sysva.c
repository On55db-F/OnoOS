// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// System virtual address space: a 64 GiB region of the kernel half, handed
// out in pages through a bitmap (one bit per page, 1 = in use). Used for
// device mappings (MmMapIoSpace), kernel stacks with guard pages, and
// virtually contiguous nonpaged allocations.

#include <onoos/mm.h>

#define SYSVA_PAGES (MI_SYSTEM_VA_SIZE / PAGE_SIZE)

static uint64_t *Bitmap;          // SYSVA_PAGES bits
static uint64_t Hint;
static KSPIN_LOCK SysVaLock;

void MiInitializeSystemVa(void)
{
    uint64_t Bytes = SYSVA_PAGES / 8;
    uint64_t Pa = MmAllocatePhysicalPages(Bytes / PAGE_SIZE);
    if (!Pa)
        KeBugCheck(KE_STOP_NO_MEMORY, 3, Bytes, 0, 0);
    Bitmap = MmPhysToVirt(Pa);
    memset(Bitmap, 0, Bytes);
    // Keep the first page unused so that a NULL-ish offset never maps.
    Bitmap[0] = 1;
    Hint = 1;
}

static inline bool Used(uint64_t P) { return Bitmap[P / 64] & (1ULL << (P % 64)); }
static inline void Mark(uint64_t P, bool U)
{
    if (U)
        Bitmap[P / 64] |= 1ULL << (P % 64);
    else
        Bitmap[P / 64] &= ~(1ULL << (P % 64));
}

void *MmAllocateSystemVa(uint64_t Pages)
{
    if (!Pages || Pages > SYSVA_PAGES)
        return NULL;
    KIRQL Old;
    KeAcquireSpinLock(&SysVaLock, &Old);
    for (int Pass = 0; Pass < 2; Pass++) {
        uint64_t Run = 0;
        for (uint64_t P = Pass ? 1 : Hint; P < SYSVA_PAGES; P++) {
            if (Run == 0 && (P % 64) == 0 && Bitmap[P / 64] == ~0ULL) {
                P += 63;
                continue;
            }
            if (Used(P)) {
                Run = 0;
                continue;
            }
            if (++Run == Pages) {
                uint64_t First = P + 1 - Pages;
                for (uint64_t Q = First; Q <= P; Q++)
                    Mark(Q, true);
                Hint = P + 1;
                KeReleaseSpinLock(&SysVaLock, Old);
                return (void *)(MI_SYSTEM_VA_BASE + First * PAGE_SIZE);
            }
        }
    }
    KeReleaseSpinLock(&SysVaLock, Old);
    return NULL;
}

void MmFreeSystemVa(void *Va, uint64_t Pages)
{
    uint64_t First = ((uint64_t)Va - MI_SYSTEM_VA_BASE) / PAGE_SIZE;
    if ((uint64_t)Va < MI_SYSTEM_VA_BASE || First + Pages > SYSVA_PAGES)
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x1000, (uint64_t)Va, Pages, 0);
    KIRQL Old;
    KeAcquireSpinLock(&SysVaLock, &Old);
    for (uint64_t P = First; P < First + Pages; P++) {
        if (!Used(P))
            KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x1001, (uint64_t)Va, Pages, P);
        Mark(P, false);
    }
    if (First < Hint)
        Hint = First;
    KeReleaseSpinLock(&SysVaLock, Old);
}

void *MmMapIoSpace(uint64_t PhysicalAddress, size_t Size, MEMORY_CACHING_TYPE CacheType)
{
    if (!Size)
        return NULL;
    uint64_t Offset = PhysicalAddress & (PAGE_SIZE - 1);
    uint64_t Pages = ALIGN_UP(Offset + Size, PAGE_SIZE) / PAGE_SIZE;
    uint8_t *Va = MmAllocateSystemVa(Pages);
    if (!Va)
        return NULL;
    uint64_t Cache = CacheType == MmCached ? PTE_CACHE_WB :
                     CacheType == MmWriteCombined ? PTE_CACHE_WC : PTE_CACHE_UC;
    uint64_t Base = PhysicalAddress - Offset;
    for (uint64_t i = 0; i < Pages; i++) {
        if (!MiMapPage(0, (uint64_t)Va + i * PAGE_SIZE, Base + i * PAGE_SIZE,
                       PTE_WRITE | PTE_NX | PTE_GLOBAL | Cache)) {
            for (uint64_t j = 0; j < i; j++)
                MiUnmapPage(0, (uint64_t)Va + j * PAGE_SIZE);
            MmFreeSystemVa(Va, Pages);
            return NULL;
        }
    }
    return Va + Offset;
}

void MmUnmapIoSpace(void *BaseAddress, size_t Size)
{
    uint64_t Offset = (uint64_t)BaseAddress & (PAGE_SIZE - 1);
    uint64_t Va = (uint64_t)BaseAddress - Offset;
    uint64_t Pages = ALIGN_UP(Offset + Size, PAGE_SIZE) / PAGE_SIZE;
    for (uint64_t i = 0; i < Pages; i++)
        MiUnmapPage(0, Va + i * PAGE_SIZE);
    MmFreeSystemVa((void *)Va, Pages);
}

// Maps freshly allocated pages at Va (already reserved). Returns false and
// undoes everything on failure.
static bool BackWithPages(uint64_t Va, uint64_t Pages)
{
    for (uint64_t i = 0; i < Pages; i++) {
        uint64_t Pa = MmAllocatePhysicalPages(1);
        if (!Pa || !MiMapPage(0, Va + i * PAGE_SIZE, Pa, PTE_WRITE | PTE_NX | PTE_GLOBAL)) {
            if (Pa)
                MmFreePhysicalPages(Pa, 1);
            for (uint64_t j = 0; j < i; j++)
                MmFreePhysicalPages(MiUnmapPage(0, Va + j * PAGE_SIZE) & PTE_ADDR_MASK, 1);
            return false;
        }
        memset((void *)(Va + i * PAGE_SIZE), 0, PAGE_SIZE);
    }
    return true;
}

static void Unback(uint64_t Va, uint64_t Pages)
{
    for (uint64_t i = 0; i < Pages; i++) {
        uint64_t Pte = MiUnmapPage(0, Va + i * PAGE_SIZE);
        if (Pte & PTE_PRESENT)
            MmFreePhysicalPages(Pte & PTE_ADDR_MASK, 1);
    }
}

void *MmAllocateNonPagedMemory(size_t Size)
{
    uint64_t Pages = ALIGN_UP(Size, PAGE_SIZE) / PAGE_SIZE;
    void *Va = MmAllocateSystemVa(Pages);
    if (!Va)
        return NULL;
    if (!BackWithPages((uint64_t)Va, Pages)) {
        MmFreeSystemVa(Va, Pages);
        return NULL;
    }
    return Va;
}

void MmFreeNonPagedMemory(void *Va, size_t Size)
{
    uint64_t Pages = ALIGN_UP(Size, PAGE_SIZE) / PAGE_SIZE;
    Unback((uint64_t)Va, Pages);
    MmFreeSystemVa(Va, Pages);
}

// Layout: [guard page, unmapped][stack pages ...] -> returns the top.
uint64_t MmCreateKernelStack(size_t Size, uint64_t *StackLimit)
{
    uint64_t Pages = ALIGN_UP(Size, PAGE_SIZE) / PAGE_SIZE;
    uint8_t *Va = MmAllocateSystemVa(Pages + 1);
    if (!Va)
        return 0;
    uint64_t Base = (uint64_t)Va + PAGE_SIZE;
    if (!BackWithPages(Base, Pages)) {
        MmFreeSystemVa(Va, Pages + 1);
        return 0;
    }
    if (StackLimit)
        *StackLimit = Base;
    return Base + Pages * PAGE_SIZE;
}

void MmDeleteKernelStack(uint64_t StackTop, size_t Size)
{
    uint64_t Pages = ALIGN_UP(Size, PAGE_SIZE) / PAGE_SIZE;
    uint64_t Base = StackTop - Pages * PAGE_SIZE;
    Unback(Base, Pages);
    MmFreeSystemVa((void *)(Base - PAGE_SIZE), Pages + 1);
}
