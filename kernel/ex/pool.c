// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel pool: a simple, non-paged, first-fit allocator with tags.
// Memory comes from the physical page allocator in 64 KiB (or larger)
// contiguous segments and is used through the direct map, so it is never
// executable. Free blocks are kept in an address-ordered list and merged
// with their neighbours. Protected by a spin lock: usable at IRQL <=
// DISPATCH_LEVEL (like NonPagedPool).

#include <onoos/ke.h>

static KSPIN_LOCK PoolLock;

#define POOL_ALIGN        16
#define POOL_SEGMENT_SIZE (64 * 1024)
#define POOL_MAGIC_USED   0x4C4F4F50u   // "POOL"
#define POOL_MAGIC_FREE   0x45455246u   // "FREE"

typedef struct POOL_HEADER {
    uint64_t Size;                // whole block, header included
    uint32_t Magic;
    uint32_t Tag;
    struct POOL_HEADER *Next;     // next free block (free blocks only)
    uint64_t Reserved;
} POOL_HEADER;

_Static_assert(sizeof(POOL_HEADER) % POOL_ALIGN == 0, "pool header must keep alignment");

static POOL_HEADER *FreeList;
static uint64_t BytesInUse, BytesReserved, LiveAllocations;

static void InsertFree(POOL_HEADER *Block)
{
    Block->Magic = POOL_MAGIC_FREE;
    Block->Tag = 0;

    POOL_HEADER *Prev = NULL, *Cur = FreeList;
    while (Cur && Cur < Block) {
        Prev = Cur;
        Cur = Cur->Next;
    }
    Block->Next = Cur;
    if (Prev)
        Prev->Next = Block;
    else
        FreeList = Block;

    // Merge with the following block, then with the preceding one.
    if (Cur && (uint8_t *)Block + Block->Size == (uint8_t *)Cur) {
        Block->Size += Cur->Size;
        Block->Next = Cur->Next;
    }
    if (Prev && (uint8_t *)Prev + Prev->Size == (uint8_t *)Block) {
        Prev->Size += Block->Size;
        Prev->Next = Block->Next;
    }
}

static bool Grow(uint64_t MinBytes)
{
    uint64_t Bytes = ALIGN_UP(MinBytes > POOL_SEGMENT_SIZE ? MinBytes : POOL_SEGMENT_SIZE, PAGE_SIZE);
    uint64_t Pa = MmAllocatePhysicalPages(Bytes / PAGE_SIZE);
    if (!Pa)
        return false;
    POOL_HEADER *Block = MmPhysToVirt(Pa);
    Block->Size = Bytes;
    BytesReserved += Bytes;
    InsertFree(Block);
    return true;
}

void ExInitializePool(void)
{
    if (!Grow(POOL_SEGMENT_SIZE))
        KeBugCheck(KE_STOP_NO_MEMORY, 2, 0, 0, 0);
}

static void *AllocateLocked(size_t Size, uint32_t Tag)
{
    uint64_t Need = ALIGN_UP(Size, POOL_ALIGN) + sizeof(POOL_HEADER);

    for (int Attempt = 0; Attempt < 2; Attempt++) {
        POOL_HEADER *Prev = NULL;
        for (POOL_HEADER *Cur = FreeList; Cur; Prev = Cur, Cur = Cur->Next) {
            if (Cur->Magic != POOL_MAGIC_FREE)
                KeBugCheck(KE_STOP_POOL_CORRUPTION, (uint64_t)Cur, Cur->Magic, 0, 0);
            if (Cur->Size < Need)
                continue;

            POOL_HEADER *Next = Cur->Next;
            if (Cur->Size - Need >= sizeof(POOL_HEADER) + POOL_ALIGN) {
                POOL_HEADER *Rest = (POOL_HEADER *)((uint8_t *)Cur + Need);
                Rest->Size = Cur->Size - Need;
                Rest->Magic = POOL_MAGIC_FREE;
                Rest->Tag = 0;
                Rest->Next = Next;
                Next = Rest;
                Cur->Size = Need;
            }
            if (Prev)
                Prev->Next = Next;
            else
                FreeList = Next;

            Cur->Magic = POOL_MAGIC_USED;
            Cur->Tag = Tag;
            Cur->Next = NULL;
            BytesInUse += Cur->Size;
            LiveAllocations++;
            return Cur + 1;
        }
        if (!Grow(Need))
            return NULL;
    }
    return NULL;
}

void *ExAllocatePoolWithTag(size_t Size, uint32_t Tag)
{
    if (Size == 0 || Size > (1ULL << 40))
        return NULL;
    KIRQL Old;
    KeAcquireSpinLock(&PoolLock, &Old);
    void *P = AllocateLocked(Size, Tag);
    KeReleaseSpinLock(&PoolLock, Old);
    return P;
}

void *ExAllocatePoolZero(size_t Size, uint32_t Tag)
{
    void *P = ExAllocatePoolWithTag(Size, Tag);
    if (P)
        memset(P, 0, Size);
    return P;
}

void ExFreePoolWithTag(void *Pointer, uint32_t Tag)
{
    if (!Pointer)
        return;
    POOL_HEADER *Block = (POOL_HEADER *)Pointer - 1;
    if (Block->Magic != POOL_MAGIC_USED || (Tag && Block->Tag != Tag))
        KeBugCheck(KE_STOP_POOL_CORRUPTION, (uint64_t)Pointer, Block->Magic, Block->Tag, Tag);
    KIRQL Old;
    KeAcquireSpinLock(&PoolLock, &Old);
    BytesInUse -= Block->Size;
    LiveAllocations--;
    InsertFree(Block);
    KeReleaseSpinLock(&PoolLock, Old);
}

void ExGetPoolStatistics(uint64_t *InUse, uint64_t *Reserved, uint64_t *Allocations)
{
    *InUse = BytesInUse;
    *Reserved = BytesReserved;
    *Allocations = LiveAllocations;
}
