// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Physical page allocator: one bit per 4 KiB page (1 = in use), built from
// the UEFI memory map. Memory below 1 MiB is kept out of the allocator; its
// usable pages are handed out one by one by MiAllocateLowPage (real-mode
// start-up trampolines of the application processors).
//
// Next to the bitmap, a reference count per page: 1 when allocated, raised
// by MiReferencePage for every extra user of the page (a page of a section
// mapped by several processes, a prototype page kept by its segment) and
// lowered by MiReleasePage, which frees the page when it reaches zero.

#include <onoos/mm.h>

static KSPIN_LOCK PfnLock;

static uint8_t *Bitmap;
static volatile uint32_t *RefCounts;   // one per page
static uint64_t PageCount;     // pages covered by the bitmap
static uint64_t FreePages;
static uint64_t TotalPages;    // usable pages reported by the firmware
static uint64_t SearchHint;

#define LOW_RESERVED_PAGES (0x100000 / PAGE_SIZE)
static uint8_t LowUsable[LOW_RESERVED_PAGES / 8];   // usable RAM below 1 MiB, not handed out

bool MiIsUsableType(uint32_t Type)
{
    // Free once boot services have exited. Loader code/data holds the kernel
    // image, the loader block, the memory map and the boot page tables.
    return Type == LbMemConventional || Type == LbMemBootServicesCode ||
           Type == LbMemBootServicesData;
}

static bool IsRamType(uint32_t Type)
{
    switch (Type) {
    case LbMemLoaderCode: case LbMemLoaderData:
    case LbMemBootServicesCode: case LbMemBootServicesData:
    case LbMemRuntimeServicesCode: case LbMemRuntimeServicesData:
    case LbMemConventional: case LbMemAcpiReclaim: case LbMemAcpiNvs:
    case LbMemPersistent:
        return true;
    default:
        return false;
    }
}

// Highest address to map. RamOnly: end of RAM. Otherwise also the framebuffer
// and the low 4 GiB (local APIC, IOAPIC, ...), rounded up to 1 GiB.
uint64_t MiPhysicalTop(LOADER_BLOCK *Lb, bool RamOnly)
{
    uint64_t Top = 0;
    MI_FOR_EACH_DESCRIPTOR(Lb, D) {
        if (IsRamType(D->Type)) {
            uint64_t End = D->PhysicalStart + D->NumberOfPages * PAGE_SIZE;
            if (End > Top)
                Top = End;
        }
    }
    if (RamOnly)
        return Top;
    if (Top < (4ULL << 30))
        Top = 4ULL << 30;
    if (Lb->Framebuffer.Base && Lb->Framebuffer.Base + Lb->Framebuffer.Size > Top)
        Top = Lb->Framebuffer.Base + Lb->Framebuffer.Size;
    return ALIGN_UP(Top, 1ULL << 30);
}

static inline void SetUsed(uint64_t Page)  { Bitmap[Page / 8] |= (uint8_t)(1u << (Page % 8)); }
static inline void SetFree(uint64_t Page)  { Bitmap[Page / 8] &= (uint8_t)~(1u << (Page % 8)); }
static inline bool IsUsed(uint64_t Page)   { return Bitmap[Page / 8] & (1u << (Page % 8)); }

void MiInitializePfnDatabase(LOADER_BLOCK *Lb)
{
    PageCount = MiPhysicalTop(Lb, true) / PAGE_SIZE;
    uint64_t BitmapBytes = ALIGN_UP((PageCount + 7) / 8, PAGE_SIZE);
    uint64_t RefBytes = ALIGN_UP(PageCount * sizeof(uint32_t), PAGE_SIZE);
    uint64_t DatabaseBytes = BitmapBytes + RefBytes;

    // Place the bitmap and the reference counts in the first free region
    // above 1 MiB that fits.
    uint64_t BitmapPa = 0;
    MI_FOR_EACH_DESCRIPTOR(Lb, D) {
        if (D->Type != LbMemConventional)
            continue;
        uint64_t Start = D->PhysicalStart < 0x100000 ? 0x100000 : D->PhysicalStart;
        uint64_t End = D->PhysicalStart + D->NumberOfPages * PAGE_SIZE;
        if (End > Start && End - Start >= DatabaseBytes) {
            BitmapPa = Start;
            break;
        }
    }
    if (!BitmapPa)
        KeBugCheck(KE_STOP_NO_MEMORY, DatabaseBytes, 0, 0, 0);

    Bitmap = MmPhysToVirt(BitmapPa);
    memset(Bitmap, 0xFF, BitmapBytes);
    RefCounts = MmPhysToVirt(BitmapPa + BitmapBytes);
    memset((void *)RefCounts, 0, RefBytes);

    MI_FOR_EACH_DESCRIPTOR(Lb, D) {
        if (!MiIsUsableType(D->Type))
            continue;
        uint64_t First = D->PhysicalStart / PAGE_SIZE;
        for (uint64_t p = First; p < First + D->NumberOfPages && p < PageCount; p++) {
            TotalPages++;
            if (p < LOW_RESERVED_PAGES) {
                if (D->Type == LbMemConventional && p != 0)
                    LowUsable[p / 8] |= (uint8_t)(1u << (p % 8));
                continue;
            }
            SetFree(p);
            FreePages++;
        }
    }

    for (uint64_t p = BitmapPa / PAGE_SIZE; p < (BitmapPa + DatabaseBytes) / PAGE_SIZE; p++) {
        SetUsed(p);
        RefCounts[p] = 1;
        FreePages--;
    }
    SearchHint = LOW_RESERVED_PAGES;
}

static uint64_t AllocateLocked(uint64_t Count)
{
    if (!Count || Count > FreePages)
        return 0;
    for (int Pass = 0; Pass < 2; Pass++) {
        uint64_t Start = Pass == 0 ? SearchHint : LOW_RESERVED_PAGES;
        uint64_t Run = 0;
        for (uint64_t p = Start; p < PageCount; p++) {
            if (IsUsed(p)) {
                Run = 0;
                continue;
            }
            if (++Run == Count) {
                uint64_t First = p + 1 - Count;
                for (uint64_t q = First; q <= p; q++) {
                    SetUsed(q);
                    RefCounts[q] = 1;
                }
                FreePages -= Count;
                SearchHint = p + 1;
                return First * PAGE_SIZE;
            }
        }
    }
    return 0;
}

uint64_t MmAllocatePhysicalPages(uint64_t Count)
{
    KIRQL Old;
    KeAcquireSpinLock(&PfnLock, &Old);
    uint64_t Pa = AllocateLocked(Count);
    KeReleaseSpinLock(&PfnLock, Old);
    return Pa;
}

// Large pages (mm/largepage.c): a run of Count free pages whose first page
// number is a multiple of Align. Whole bytes of the bitmap are tested at a
// time when the run is byte aligned (2 MiB = 64 bitmap bytes).
uint64_t MmAllocatePhysicalPagesAligned(uint64_t Count, uint64_t Align)
{
    if (!Count || !Align || (Align & (Align - 1)))
        return 0;
    KIRQL Old;
    KeAcquireSpinLock(&PfnLock, &Old);
    uint64_t Found = 0;
    if (Count <= FreePages) {
        for (uint64_t First = ALIGN_UP(LOW_RESERVED_PAGES, Align); First + Count <= PageCount; First += Align) {
            uint64_t p = First;
            while (p < First + Count) {
                if (!(p & 7) && p + 8 <= First + Count) {
                    if (Bitmap[p / 8])
                        break;
                    p += 8;
                } else {
                    if (IsUsed(p))
                        break;
                    p++;
                }
            }
            if (p == First + Count) {
                Found = First;
                break;
            }
        }
    }
    if (Found) {
        for (uint64_t q = Found; q < Found + Count; q++) {
            SetUsed(q);
            RefCounts[q] = 1;
        }
        FreePages -= Count;
    }
    KeReleaseSpinLock(&PfnLock, Old);
    return Found * PAGE_SIZE;
}

void MmFreePhysicalPages(uint64_t Pa, uint64_t Count)
{
    KIRQL Old;
    KeAcquireSpinLock(&PfnLock, &Old);
    for (uint64_t p = Pa / PAGE_SIZE; p < Pa / PAGE_SIZE + Count; p++) {
        if (p >= PageCount || !IsUsed(p))
            KeBugCheck(KE_STOP_NO_MEMORY, Pa, Count, p, 1);   // double free
        SetFree(p);
        RefCounts[p] = 0;
        FreePages++;
    }
    if (Pa / PAGE_SIZE < SearchHint)
        SearchHint = Pa / PAGE_SIZE;
    KeReleaseSpinLock(&PfnLock, Old);
}

// Returns a usable page below 1 MiB (never page 0), or 0 if none is left.
// The page stays allocated for good.
uint64_t MiAllocateLowPage(void)
{
    KIRQL Old;
    KeAcquireSpinLock(&PfnLock, &Old);
    uint64_t Pa = 0;
    for (uint64_t p = 0xA0000 / PAGE_SIZE - 1; p > 0; p--) {   // below the legacy video area
        if (LowUsable[p / 8] & (1u << (p % 8))) {
            LowUsable[p / 8] &= (uint8_t)~(1u << (p % 8));
            Pa = p * PAGE_SIZE;
            break;
        }
    }
    KeReleaseSpinLock(&PfnLock, Old);
    return Pa;
}

uint64_t MmGetFreePageCount(void)  { return FreePages; }
uint64_t MmGetTotalPageCount(void) { return TotalPages; }

// ---------------------------------------------------------------------------
// Reference counts
// ---------------------------------------------------------------------------

static inline uint64_t CheckedIndex(uint64_t Pa, unsigned Why)
{
    uint64_t p = Pa / PAGE_SIZE;
    if (p >= PageCount || !RefCounts[p])
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x3000 + Why, Pa, p < PageCount ? RefCounts[p] : 0, 0);
    return p;
}

void MiReferencePage(uint64_t Pa)
{
    uint64_t p = CheckedIndex(Pa, 1);
    __atomic_add_fetch(&RefCounts[p], 1, __ATOMIC_RELAXED);
}

void MiReleasePage(uint64_t Pa)
{
    uint64_t p = CheckedIndex(Pa, 2);
    if (__atomic_sub_fetch(&RefCounts[p], 1, __ATOMIC_ACQ_REL) == 0) {
        RefCounts[p] = 1;           // MmFreePhysicalPages expects an allocated page
        MmFreePhysicalPages(p * PAGE_SIZE, 1);
    }
}

uint32_t MiGetPageReferenceCount(uint64_t Pa)
{
    uint64_t p = Pa / PAGE_SIZE;
    return p < PageCount ? RefCounts[p] : 0;
}

// Pages in use by more than one reference (shared between address spaces,
// or mapped while their segment keeps them).
uint64_t MiCountSharedPages(void)
{
    uint64_t Count = 0;
    for (uint64_t p = LOW_RESERVED_PAGES; p < PageCount; p++)
        if (RefCounts[p] > 1)
            Count++;
    return Count;
}
