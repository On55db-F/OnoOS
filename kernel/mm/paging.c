// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel page tables (4-level paging). Replaces the loader's tables with:
//   - the direct map of physical memory at ONOOS_DIRECT_MAP_BASE, read/write
//     and never executable (2 MiB pages);
//   - the kernel image with W^X per PE section: code RX, read-only data R,
//     data RW, all non-code pages NX;
//   - no identity map: address 0 and the whole lower half are unmapped;
//   - a page directory pointer table in every upper-half PML4 slot, so that
//     process address spaces can share the kernel half by copying the slots.
// Also the low-level page table helpers used by the rest of Mm.

#include <onoos/mm.h>
#include <onoos/amd64.h>
#include <onoos/pe.h>

static uint64_t KernelPml4Pa;
static KSPIN_LOCK MiPageTableLock;   // kernel-half page tables

uint64_t MmGetKernelDirectoryTableBase(void) { return KernelPml4Pa; }

static uint64_t *AllocTable(void)
{
    uint64_t Pa = MmAllocatePhysicalPages(1);
    if (!Pa)
        KeBugCheck(KE_STOP_NO_MEMORY, 1, 0, 0, 0);
    uint64_t *Table = MmPhysToVirt(Pa);
    memset(Table, 0, PAGE_SIZE);
    return Table;
}

static uint64_t *NextLevel(uint64_t *Table, unsigned Index)
{
    if (!(Table[Index] & PTE_PRESENT)) {
        uint64_t *New = AllocTable();
        // Intermediate levels are permissive; leaf entries carry the rights.
        Table[Index] = MmVirtToPhysDirect(New) | PTE_PRESENT | PTE_WRITE;
    }
    return MmPhysToVirt(Table[Index] & PTE_ADDR_MASK);
}

static void Map4K(uint64_t *Pml4, uint64_t Va, uint64_t Pa, uint64_t Flags)
{
    uint64_t *Pdpt = NextLevel(Pml4, (Va >> 39) & 511);
    uint64_t *Pd = NextLevel(Pdpt, (Va >> 30) & 511);
    uint64_t *Pt = NextLevel(Pd, (Va >> 21) & 511);
    Pt[(Va >> 12) & 511] = (Pa & PTE_ADDR_MASK) | Flags | PTE_PRESENT;
}

static void Map2M(uint64_t *Pml4, uint64_t Va, uint64_t Pa, uint64_t Flags)
{
    uint64_t *Pdpt = NextLevel(Pml4, (Va >> 39) & 511);
    uint64_t *Pd = NextLevel(Pdpt, (Va >> 30) & 511);
    Pd[(Va >> 21) & 511] = (Pa & PTE_ADDR_MASK) | Flags | PTE_PRESENT | PTE_LARGE;
}

static void MapKernelImage(uint64_t *Pml4, LOADER_BLOCK *Lb)
{
    uint8_t *Image = (uint8_t *)Lb->KernelVirtualBase;
    PE_DOS_HEADER *Dos = (PE_DOS_HEADER *)Image;
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + Dos->PeHeaderOffset);

    // Headers: read-only, not executable.
    uint64_t HeaderBytes = ALIGN_UP(Nt->OptionalHeader.SizeOfHeaders, PAGE_SIZE);
    for (uint64_t Off = 0; Off < HeaderBytes; Off += PAGE_SIZE)
        Map4K(Pml4, Lb->KernelVirtualBase + Off, Lb->KernelPhysicalBase + Off, PTE_NX);

    PE_SECTION_HEADER *Sec = PeFirstSection(Nt);
    for (unsigned i = 0; i < Nt->FileHeader.NumberOfSections; i++, Sec++) {
        uint64_t Flags = 0;
        if (Sec->Characteristics & PE_SCN_MEM_WRITE)
            Flags |= PTE_WRITE;
        if (!(Sec->Characteristics & PE_SCN_MEM_EXECUTE))
            Flags |= PTE_NX;
        char Name[9];
        memcpy(Name, Sec->Name, 8);
        Name[8] = 0;
        if ((Flags & PTE_WRITE) && !(Flags & PTE_NX))
            KdPrint("mm: warning: section %s is writable and executable\n", Name);

        uint64_t Start = ALIGN_DOWN(Sec->VirtualAddress, PAGE_SIZE);
        uint64_t End = ALIGN_UP((uint64_t)Sec->VirtualAddress + Sec->VirtualSize, PAGE_SIZE);
        for (uint64_t Off = Start; Off < End; Off += PAGE_SIZE)
            Map4K(Pml4, Lb->KernelVirtualBase + Off, Lb->KernelPhysicalBase + Off, Flags);

        KdPrint("mm:   %-8s %p-%p %s%s%s\n", Name,
                (void *)(Lb->KernelVirtualBase + Start), (void *)(Lb->KernelVirtualBase + End - 1),
                "R", (Flags & PTE_WRITE) ? "W" : "-", (Flags & PTE_NX) ? "-" : "X");
    }
}

// PAT: 0 WB, 1 WC, 2 UC-, 3 UC, 4 WB, 5 WT, 6 UC-, 7 UC (Intel SDM 11.12).
static void ProgramPat(void)
{
    uint64_t Pat = 0x06ULL | (0x01ULL << 8) | (0x07ULL << 16) | (0x00ULL << 24) |
                   (0x06ULL << 32) | (0x04ULL << 40) | (0x07ULL << 48) | (0x00ULL << 56);
    __asm__ volatile("wbinvd" ::: "memory");
    KeWriteMsr(MSR_PAT, Pat);
    KeWriteCr3(KeReadCr3());
}

void MiInitializePageTables(LOADER_BLOCK *Lb)
{
    ProgramPat();
    uint64_t *Pml4 = AllocTable();

    uint64_t Top = MiPhysicalTop(Lb, false);
    for (uint64_t Pa = 0; Pa < Top; Pa += 2ULL << 20)
        Map2M(Pml4, ONOOS_DIRECT_MAP_BASE + Pa, Pa, PTE_WRITE | PTE_NX);
    KdPrint("mm: direct map %p-%p (RW-, 2 MiB pages)\n",
            (void *)ONOOS_DIRECT_MAP_BASE, (void *)(ONOOS_DIRECT_MAP_BASE + Top - 1));

    MapKernelImage(Pml4, Lb);

    for (unsigned i = 256; i < 512; i++)
        NextLevel(Pml4, i);

    KernelPml4Pa = MmVirtToPhysDirect(Pml4);
    KeWriteCr3(KernelPml4Pa);
    KdPrint("mm: kernel page tables active (CR3=%p), identity map removed\n", (void *)KernelPml4Pa);
}

// ---------------------------------------------------------------------------
// Page table helpers
// ---------------------------------------------------------------------------

static uint64_t *TableOf(uint64_t Entry) { return MmPhysToVirt(Entry & PTE_ADDR_MASK); }

// Returns the PTE for Va (4 KiB page), creating the intermediate tables if
// Create is set. NULL if a table is missing or a large page covers Va.
uint64_t *MiGetPte(uint64_t Pml4Pa, uint64_t Va, bool Create)
{
    if (!Pml4Pa)
        Pml4Pa = KeReadCr3() & PTE_ADDR_MASK;
    uint64_t *Table = MmPhysToVirt(Pml4Pa);
    bool User = Va < MM_USER_PROBE_ADDRESS;
    for (int Shift = 39; Shift > 12; Shift -= 9) {
        uint64_t *Entry = &Table[(Va >> Shift) & 511];
        if (!(*Entry & PTE_PRESENT)) {
            if (!Create)
                return NULL;
            uint64_t Pa = MmAllocatePhysicalPages(1);
            if (!Pa)
                return NULL;
            memset(MmPhysToVirt(Pa), 0, PAGE_SIZE);
            // Intermediate levels are permissive; leaf entries carry the rights.
            *Entry = Pa | PTE_PRESENT | PTE_WRITE | (User ? PTE_USER : 0);
        } else if (*Entry & PTE_LARGE) {
            return NULL;
        }
        Table = TableOf(*Entry);
    }
    return &Table[(Va >> 12) & 511];
}

void MiFlushTlbPage(uint64_t Va)
{
    KeInvalidatePage(Va);
}

// One processor for now: only the current address space (and the kernel
// half) can have TLB entries, since loading CR3 drops the non-global ones.
// With several processors this becomes a TLB shootdown to every processor
// running in Process.
void MiFlushProcessTlb(KPROCESS *Process, uint64_t Va, uint64_t Pages)
{
    if (Process && Process != KeGetCurrentThread()->ActiveProcess)
        return;
    if (Process && Pages > 32) {            // user pages are never global
        KeWriteCr3(KeReadCr3());
        return;
    }
    for (uint64_t i = 0; i < Pages; i++)
        KeInvalidatePage(Va + i * PAGE_SIZE);
}

bool MiMapPage(uint64_t Pml4Pa, uint64_t Va, uint64_t Pa, uint64_t Flags)
{
    bool Kernel = Va >= MM_USER_PROBE_ADDRESS;
    KIRQL Old = 0;
    if (Kernel)
        KeAcquireSpinLock(&MiPageTableLock, &Old);
    uint64_t *Pte = MiGetPte(Pml4Pa, Va, true);
    if (Pte) {
        *Pte = (Pa & PTE_ADDR_MASK) | Flags | PTE_PRESENT;
        MiFlushTlbPage(Va);
    }
    if (Kernel)
        KeReleaseSpinLock(&MiPageTableLock, Old);
    return Pte != NULL;
}

uint64_t MiUnmapPage(uint64_t Pml4Pa, uint64_t Va)
{
    bool Kernel = Va >= MM_USER_PROBE_ADDRESS;
    KIRQL Old = 0;
    if (Kernel)
        KeAcquireSpinLock(&MiPageTableLock, &Old);
    uint64_t *Pte = MiGetPte(Pml4Pa, Va, false);
    uint64_t Value = 0;
    if (Pte) {
        Value = *Pte;
        *Pte = 0;
        MiFlushTlbPage(Va);
    }
    if (Kernel)
        KeReleaseSpinLock(&MiPageTableLock, Old);
    return Value;
}

uint64_t MmGetPhysicalAddress(const void *Va)
{
    uint64_t V = (uint64_t)Va;
    uint64_t *Table = MmPhysToVirt(KeReadCr3() & PTE_ADDR_MASK);
    for (int Shift = 39; Shift >= 12; Shift -= 9) {
        uint64_t Entry = Table[(V >> Shift) & 511];
        if (!(Entry & PTE_PRESENT))
            return 0;
        if (Shift == 12 || (Entry & PTE_LARGE)) {
            uint64_t Mask = (1ULL << Shift) - 1;
            return ((Entry & PTE_ADDR_MASK) & ~Mask) | (V & Mask);
        }
        Table = TableOf(Entry);
    }
    return 0;
}
