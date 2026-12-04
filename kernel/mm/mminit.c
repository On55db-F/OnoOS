// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later

#include <onoos/mm.h>

void MmInitialize(LOADER_BLOCK *Lb)
{
    uint64_t Ram = MiPhysicalTop(Lb, true);
    KdPrint("mm: memory map: %llu descriptors, RAM top %llu MiB\n",
            Lb->MemoryMapSize / Lb->DescriptorSize, Ram >> 20);

    MiInitializePfnDatabase(Lb);
    KdPrint("mm: %llu MiB usable, %llu MiB free\n",
            (MmGetTotalPageCount() * PAGE_SIZE) >> 20, (MmGetFreePageCount() * PAGE_SIZE) >> 20);

    MiInitializePageTables(Lb);
    MiInitializeSystemVa();
}
