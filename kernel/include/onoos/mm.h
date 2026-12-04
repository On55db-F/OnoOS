// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Memory manager (Mm) internal definitions.

#ifndef ONOOS_MM_H
#define ONOOS_MM_H

#include <onoos/kernel.h>

// Page table entry bits (Intel SDM vol. 3, chapter 4.5).
#define PTE_PRESENT   (1ULL << 0)
#define PTE_WRITE     (1ULL << 1)
#define PTE_USER      (1ULL << 2)
#define PTE_LARGE     (1ULL << 7)
#define PTE_GLOBAL    (1ULL << 8)
#define PTE_NX        (1ULL << 63)
#define PTE_ADDR_MASK 0x000FFFFFFFFFF000ULL

void MiInitializePfnDatabase(LOADER_BLOCK *Lb);
void MiInitializePageTables(LOADER_BLOCK *Lb);
uint64_t MiPhysicalTop(LOADER_BLOCK *Lb, bool RamOnly);
bool MiIsUsableType(uint32_t Type);

#define MI_FOR_EACH_DESCRIPTOR(Lb, D)                                                    \
    for (LB_MEMORY_DESCRIPTOR *D = MmPhysToVirt((Lb)->MemoryMap);                          \
         (uint64_t)D < (uint64_t)MmPhysToVirt((Lb)->MemoryMap) + (Lb)->MemoryMapSize;     \
         D = (LB_MEMORY_DESCRIPTOR *)((uint8_t *)D + (Lb)->DescriptorSize))

#endif
