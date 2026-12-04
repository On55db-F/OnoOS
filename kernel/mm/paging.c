// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel page tables (4-level paging). Replaces the loader's tables with:
//   - the direct map of physical memory at ONOOS_DIRECT_MAP_BASE, read/write
//     and never executable (2 MiB pages);
//   - the kernel image with W^X per PE section: code RX, read-only data R,
//     data RW, all non-code pages NX;
//   - no identity map: address 0 and the whole lower half are unmapped.

#include <onoos/mm.h>
#include <onoos/amd64.h>
#include <onoos/pe.h>

static uint64_t KernelPml4Pa;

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

void MiInitializePageTables(LOADER_BLOCK *Lb)
{
    uint64_t *Pml4 = AllocTable();

    uint64_t Top = MiPhysicalTop(Lb, false);
    for (uint64_t Pa = 0; Pa < Top; Pa += 2ULL << 20)
        Map2M(Pml4, ONOOS_DIRECT_MAP_BASE + Pa, Pa, PTE_WRITE | PTE_NX);
    KdPrint("mm: direct map %p-%p (RW-, 2 MiB pages)\n",
            (void *)ONOOS_DIRECT_MAP_BASE, (void *)(ONOOS_DIRECT_MAP_BASE + Top - 1));

    MapKernelImage(Pml4, Lb);

    KernelPml4Pa = MmVirtToPhysDirect(Pml4);
    KeWriteCr3(KernelPml4Pa);
    KdPrint("mm: kernel page tables active (CR3=%p), identity map removed\n", (void *)KernelPml4Pa);
}
