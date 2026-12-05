// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel pool: a simple, non-paged, first-fit allocator with tags.
// Memory comes from the physical page allocator in 64 KiB (or larger)
// contiguous segments and is used through the direct map, so it is never
// executable. Free blocks are kept in an address-ordered list and merged
// with their neighbours. Protected by a spin lock: usable at IRQL <=
// DISPATCH_LEVEL (like NonPagedPool).
//
// Hardening against heap exploitation (cost: a few ALU operations per
// allocation and free, no extra memory):
//   - every header carries a check value: a keyed hash of its address, size,
//     magic and tag with a secret chosen at boot. A header rewritten by an
//     overflow from the previous block is caught at the next free or
//     allocation walk (STOP POOL_CORRUPTION) instead of being trusted;
//   - free-list links are stored XOR-ed with the secret and the block's own
//     address ("safe linking"): an overflow cannot plant a usable pointer
//     without knowing the secret, and every decoded link must point into a
//     pool segment, above the current block (the list is address-ordered);
//   - double frees, frees of non-pool addresses and size or tag mismatches
//     are detected under the lock (two processors freeing the same block
//     at the same time cannot both pass);
//   - per-tag counters (cheap, fixed table) for leak hunting
//     (ExGetPoolTagStatistics, used by the system call fuzzer).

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
    uint64_t EncodedNext;         // next free block, encoded (free blocks only)
    uint64_t Check;               // keyed hash of the fields above
} POOL_HEADER;

_Static_assert(sizeof(POOL_HEADER) % POOL_ALIGN == 0, "pool header must keep alignment");

static POOL_HEADER *FreeList;
static uint64_t BytesInUse, BytesReserved, LiveAllocations;
static uint64_t PoolSecret = 0x5A17C0DE5A17C0DEULL;   // replaced at ExInitializePool

// Pool segments (physical runs used through the direct map), for range checks.
#define POOL_MAX_SEGMENTS 256
static struct { uint64_t Start, End; } Segments[POOL_MAX_SEGMENTS];
static uint32_t SegmentCount;

static NORETURN void Corrupt(const void *Block, uint64_t What, uint64_t A, uint64_t B)
{
    KeBugCheck(KE_STOP_POOL_CORRUPTION, (uint64_t)Block, What, A, B);
}

static uint64_t HeaderCheck(const POOL_HEADER *H)
{
    uint64_t V = (uint64_t)H ^ PoolSecret;
    V ^= H->Size * 0x9E3779B97F4A7C15ULL;
    V ^= ((uint64_t)H->Magic << 32 | H->Tag) * 0xC2B2AE3D27D4EB4FULL;
    return V ^ (V >> 29);
}

static void Seal(POOL_HEADER *H)
{
    H->Check = HeaderCheck(H);
}

static bool InPool(uint64_t Start, uint64_t Size)
{
    for (uint32_t i = 0; i < SegmentCount; i++)
        if (Start >= Segments[i].Start && Start < Segments[i].End && Size <= Segments[i].End - Start)
            return true;
    return false;
}

static void Verify(const POOL_HEADER *H, uint32_t Magic)
{
    if (H->Magic != Magic || H->Check != HeaderCheck(H) || H->Size < sizeof(POOL_HEADER) + POOL_ALIGN ||
        (H->Size % POOL_ALIGN) || !InPool((uint64_t)H, H->Size))
        Corrupt(H, H->Magic == POOL_MAGIC_USED || H->Magic == POOL_MAGIC_FREE ? 1 : 2, H->Magic, H->Size);
}

static POOL_HEADER *GetNext(const POOL_HEADER *H)
{
    uint64_t Next = H->EncodedNext ^ PoolSecret ^ (uint64_t)H;
    if (Next && (Next <= (uint64_t)H || !InPool(Next, sizeof(POOL_HEADER))))
        Corrupt(H, 3, Next, 0);
    return (POOL_HEADER *)Next;
}

static void SetNext(POOL_HEADER *H, POOL_HEADER *Next)
{
    H->EncodedNext = (uint64_t)Next ^ PoolSecret ^ (uint64_t)H;
}

// --- Per-tag counters ------------------------------------------------------------

#define POOL_TAG_SLOTS 128
static POOL_TAG_STATISTICS TagStats[POOL_TAG_SLOTS];

static void CountTag(uint32_t Tag, int64_t Bytes)
{
    uint32_t i = (Tag * 2654435761u) % POOL_TAG_SLOTS;
    for (uint32_t n = 0; n < POOL_TAG_SLOTS; n++, i = (i + 1) % POOL_TAG_SLOTS) {
        if (TagStats[i].Tag == Tag || TagStats[i].Tag == 0) {
            TagStats[i].Tag = Tag;
            TagStats[i].Allocations += Bytes > 0 ? 1 : -1;
            TagStats[i].Bytes += Bytes;
            return;
        }
    }
    // Table full: the tag is not counted (statistics only).
}

uint32_t ExGetPoolTagStatistics(POOL_TAG_STATISTICS *Out, uint32_t Max)
{
    KIRQL Old;
    KeAcquireSpinLock(&PoolLock, &Old);
    uint32_t n = 0;
    for (uint32_t i = 0; i < POOL_TAG_SLOTS && n < Max; i++)
        if (TagStats[i].Tag)
            Out[n++] = TagStats[i];
    KeReleaseSpinLock(&PoolLock, Old);
    return n;
}

static void InsertFree(POOL_HEADER *Block)
{
    Block->Magic = POOL_MAGIC_FREE;
    Block->Tag = 0;

    POOL_HEADER *Prev = NULL, *Cur = FreeList;
    while (Cur && Cur < Block) {
        Verify(Cur, POOL_MAGIC_FREE);
        Prev = Cur;
        Cur = GetNext(Cur);
    }
    if (Cur == Block || (Prev && (uint8_t *)Prev + Prev->Size > (uint8_t *)Block) ||
        (Cur && (uint8_t *)Block + Block->Size > (uint8_t *)Cur))
        Corrupt(Block, 4, (uint64_t)Prev, (uint64_t)Cur);   // overlaps a free block: double free
    SetNext(Block, Cur);
    if (Prev)
        SetNext(Prev, Block);
    else
        FreeList = Block;

    // Merge with the following block, then with the preceding one.
    if (Cur && (uint8_t *)Block + Block->Size == (uint8_t *)Cur) {
        Verify(Cur, POOL_MAGIC_FREE);
        Block->Size += Cur->Size;
        SetNext(Block, GetNext(Cur));
        Cur->Magic = 0;
    }
    Seal(Block);
    if (Prev && (uint8_t *)Prev + Prev->Size == (uint8_t *)Block) {
        Prev->Size += Block->Size;
        SetNext(Prev, GetNext(Block));
        Block->Magic = 0;
        Seal(Prev);
    } else if (Prev) {
        Seal(Prev);
    }
}

// Records a new segment. Physically adjacent segments are merged into one
// range, because InsertFree merges free blocks across them.
static bool AddSegment(uint64_t Start, uint64_t End)
{
    for (uint32_t i = 0; i < SegmentCount; i++) {
        if (Segments[i].End == Start || Segments[i].Start == End) {
            if (Segments[i].End == Start)
                Segments[i].End = End;
            else
                Segments[i].Start = Start;
            // The grown range may now touch another one: fold it in.
            for (uint32_t j = 0; j < SegmentCount; j++) {
                if (j != i && (Segments[j].End == Segments[i].Start || Segments[j].Start == Segments[i].End)) {
                    if (Segments[j].End == Segments[i].Start)
                        Segments[i].Start = Segments[j].Start;
                    else
                        Segments[i].End = Segments[j].End;
                    Segments[j] = Segments[--SegmentCount];
                    break;
                }
            }
            return true;
        }
    }
    if (SegmentCount == POOL_MAX_SEGMENTS)
        return false;
    Segments[SegmentCount].Start = Start;
    Segments[SegmentCount].End = End;
    SegmentCount++;
    return true;
}

static bool Grow(uint64_t MinBytes)
{
    uint64_t Bytes = ALIGN_UP(MinBytes > POOL_SEGMENT_SIZE ? MinBytes : POOL_SEGMENT_SIZE, PAGE_SIZE);
    uint64_t Pa = MmAllocatePhysicalPages(Bytes / PAGE_SIZE);
    if (!Pa)
        return false;
    POOL_HEADER *Block = MmPhysToVirt(Pa);
    if (!AddSegment((uint64_t)Block, (uint64_t)Block + Bytes)) {
        MmFreePhysicalPages(Pa, Bytes / PAGE_SIZE);
        return false;
    }
    Block->Size = Bytes;
    BytesReserved += Bytes;
    InsertFree(Block);
    return true;
}

void ExInitializePool(void)
{
    PoolSecret = KeGetRandom64() | 1;
    if (!Grow(POOL_SEGMENT_SIZE))
        KeBugCheck(KE_STOP_NO_MEMORY, 2, 0, 0, 0);
}

static void *AllocateLocked(size_t Size, uint32_t Tag)
{
    uint64_t Need = ALIGN_UP(Size, POOL_ALIGN) + sizeof(POOL_HEADER);

    for (int Attempt = 0; Attempt < 2; Attempt++) {
        POOL_HEADER *Prev = NULL;
        for (POOL_HEADER *Cur = FreeList; Cur; Prev = Cur, Cur = GetNext(Cur)) {
            Verify(Cur, POOL_MAGIC_FREE);
            if (Cur->Size < Need)
                continue;

            POOL_HEADER *Next = GetNext(Cur);
            if (Cur->Size - Need >= sizeof(POOL_HEADER) + POOL_ALIGN) {
                POOL_HEADER *Rest = (POOL_HEADER *)((uint8_t *)Cur + Need);
                Rest->Size = Cur->Size - Need;
                Rest->Magic = POOL_MAGIC_FREE;
                Rest->Tag = 0;
                SetNext(Rest, Next);
                Seal(Rest);
                Next = Rest;
                Cur->Size = Need;
            }
            if (Prev) {
                SetNext(Prev, Next);
                Seal(Prev);
            } else {
                FreeList = Next;
            }

            Cur->Magic = POOL_MAGIC_USED;
            Cur->Tag = Tag;
            Cur->EncodedNext = 0;
            Seal(Cur);
            BytesInUse += Cur->Size;
            LiveAllocations++;
            CountTag(Tag, (int64_t)Cur->Size);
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
    if (((uint64_t)Pointer % POOL_ALIGN) || !InPool((uint64_t)Block, sizeof(POOL_HEADER)))
        Corrupt(Pointer, 5, Tag, 0);   // not a pool address
    KIRQL Old;
    KeAcquireSpinLock(&PoolLock, &Old);
    if (Block->Magic == POOL_MAGIC_FREE)
        Corrupt(Pointer, 6, Block->Tag, Tag);   // double free
    Verify(Block, POOL_MAGIC_USED);
    if (Tag && Block->Tag != Tag)
        Corrupt(Pointer, 7, Block->Tag, Tag);
    CountTag(Block->Tag, -(int64_t)Block->Size);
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
