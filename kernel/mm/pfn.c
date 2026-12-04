// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Physical page allocator: one bit per 4 KiB page (1 = in use), built from
// the UEFI memory map. Memory below 1 MiB is kept reserved (real-mode
// trampolines for application processors will need it later).

#include <onoos/mm.h>

static KSPIN_LOCK PfnLock;

static uint8_t *Bitmap;
static uint64_t PageCount;     // pages covered by the bitmap
static uint64_t FreePages;
static uint64_t TotalPages;    // usable pages reported by the firmware
static uint64_t SearchHint;

#define LOW_RESERVED_PAGES (0x100000 / PAGE_SIZE)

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

    // Place the bitmap in the first free region above 1 MiB that fits.
    uint64_t BitmapPa = 0;
    MI_FOR_EACH_DESCRIPTOR(Lb, D) {
        if (D->Type != LbMemConventional)
            continue;
        uint64_t Start = D->PhysicalStart < 0x100000 ? 0x100000 : D->PhysicalStart;
        uint64_t End = D->PhysicalStart + D->NumberOfPages * PAGE_SIZE;
        if (End > Start && End - Start >= BitmapBytes) {
            BitmapPa = Start;
            break;
        }
    }
    if (!BitmapPa)
        KeBugCheck(KE_STOP_NO_MEMORY, BitmapBytes, 0, 0, 0);

    Bitmap = MmPhysToVirt(BitmapPa);
    memset(Bitmap, 0xFF, BitmapBytes);

    MI_FOR_EACH_DESCRIPTOR(Lb, D) {
        if (!MiIsUsableType(D->Type))
            continue;
        uint64_t First = D->PhysicalStart / PAGE_SIZE;
        for (uint64_t p = First; p < First + D->NumberOfPages && p < PageCount; p++) {
            TotalPages++;
            if (p < LOW_RESERVED_PAGES)
                continue;
            SetFree(p);
            FreePages++;
        }
    }

    for (uint64_t p = BitmapPa / PAGE_SIZE; p < (BitmapPa + BitmapBytes) / PAGE_SIZE; p++) {
        SetUsed(p);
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
                for (uint64_t q = First; q <= p; q++)
                    SetUsed(q);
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

void MmFreePhysicalPages(uint64_t Pa, uint64_t Count)
{
    KIRQL Old;
    KeAcquireSpinLock(&PfnLock, &Old);
    for (uint64_t p = Pa / PAGE_SIZE; p < Pa / PAGE_SIZE + Count; p++) {
        if (p >= PageCount || !IsUsed(p))
            KeBugCheck(KE_STOP_NO_MEMORY, Pa, Count, p, 1);   // double free
        SetFree(p);
        FreePages++;
    }
    if (Pa / PAGE_SIZE < SearchHint)
        SearchHint = Pa / PAGE_SIZE;
    KeReleaseSpinLock(&PfnLock, Old);
}

uint64_t MmGetFreePageCount(void)  { return FreePages; }
uint64_t MmGetTotalPageCount(void) { return TotalPages; }
