// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The shared user data page (KUSER_SHARED_DATA, include/onoos/kuser.h).
//
// One physical page, held by a memory-backed section object, is mapped in
// every user address space at MM_SHARED_USER_DATA_VA as a read-only,
// non-executable view, as soon as the address space is created (before any
// other allocation can take the address). The kernel writes it through the
// direct map (ex/shareddata.c). The page stays resident: memory sections
// are never written to the page file, and this module keeps a reference on
// the page for the life of the system.
//
// User mode can neither unmap nor re-protect the view (MmUnmapViewOfSection,
// MmProtectVirtualMemory and NtFreeVirtualMemory refuse it): a writable or
// remapped page would let a process lie to itself about time and version,
// and would make the address unusable as a constant.

#include "mi.h"
#include <onoos/kuser.h>

SECTION *MmSharedUserDataSection;
static uint64_t MiSharedUserDataPa;

void *MmInitializeSharedUserData(void)
{
    SECTION *Section;
    NTSTATUS Status = MmCreateSection(KernelMode, NULL, PAGE_SIZE, PAGE_READONLY, SEC_COMMIT, NULL, &Section);
    if (NT_SUCCESS(Status))
        Status = MiAcquireSegmentPage(Section->Segment, 0, true, &MiSharedUserDataPa);
    if (!NT_SUCCESS(Status))
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x3000, (uint64_t)(uint32_t)Status, 0, 0);
    MmSharedUserDataSection = Section;   // address spaces created from now on map it
    return MmPhysToVirt(MiSharedUserDataPa);
}

NTSTATUS MiMapSharedUserData(KPROCESS *Process)
{
    if (!MmSharedUserDataSection)
        return STATUS_SUCCESS;   // early self-tests, before phase 1 set it up
    void *Base = (void *)MM_SHARED_USER_DATA_VA;
    size_t Size = PAGE_SIZE;
    NTSTATUS Status = MmMapViewOfSection(MmSharedUserDataSection, Process, &Base, NULL, &Size, 0, PAGE_READONLY);
    if (NT_SUCCESS(Status) && (uint64_t)Base != MM_SHARED_USER_DATA_VA)
        Status = STATUS_CONFLICTING_ADDRESSES;
    return Status;
}

bool MiIsSharedUserDataVad(const MMVAD *V)
{
    return V->Section && V->Section == MmSharedUserDataSection;
}
