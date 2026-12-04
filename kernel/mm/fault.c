// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Checked access to user memory: range checks plus the fault-safe copy
// routines of usercopy.S. Callers never touch user pointers directly.

#include <onoos/mm.h>

NTSTATUS MiCopyUser(void *Dest, const void *Src, size_t Length);
NTSTATUS MiZeroUser(void *Dest, size_t Length);
extern const uint8_t MiCopyUserInsn[], MiZeroUserInsn[], MiUserAccessFault[];

bool MiFixupUserAccess(KTRAP_FRAME *Frame)
{
    if (Frame->Rip == (uint64_t)MiCopyUserInsn || Frame->Rip == (uint64_t)MiZeroUserInsn) {
        Frame->Rip = (uint64_t)MiUserAccessFault;
        return true;
    }
    return false;
}

static bool IsUserRange(const void *Address, size_t Length)
{
    uint64_t A = (uint64_t)Address;
    return A + Length >= A && A + Length <= MM_USER_PROBE_ADDRESS;
}

NTSTATUS MmProbeForRead(const void *Address, size_t Length, uint32_t Alignment)
{
    if (!Length)
        return STATUS_SUCCESS;
    if (Alignment > 1 && ((uint64_t)Address & (Alignment - 1)))
        return STATUS_DATATYPE_MISALIGNMENT;
    return IsUserRange(Address, Length) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

NTSTATUS MmProbeForWrite(void *Address, size_t Length, uint32_t Alignment)
{
    return MmProbeForRead(Address, Length, Alignment);
}

NTSTATUS MmCopyFromUser(void *KernelDest, const void *UserSource, size_t Length)
{
    if (!Length)
        return STATUS_SUCCESS;
    if (!IsUserRange(UserSource, Length))
        return STATUS_ACCESS_VIOLATION;
    return MiCopyUser(KernelDest, UserSource, Length);
}

NTSTATUS MmCopyToUser(void *UserDest, const void *KernelSource, size_t Length)
{
    if (!Length)
        return STATUS_SUCCESS;
    if (!IsUserRange(UserDest, Length))
        return STATUS_ACCESS_VIOLATION;
    return MiCopyUser(UserDest, KernelSource, Length);
}

NTSTATUS MmZeroUser(void *UserDest, size_t Length)
{
    if (!Length)
        return STATUS_SUCCESS;
    if (!IsUserRange(UserDest, Length))
        return STATUS_ACCESS_VIOLATION;
    return MiZeroUser(UserDest, Length);
}
