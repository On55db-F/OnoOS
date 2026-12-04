// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Virtual memory system services: capture the caller's arguments, check the
// process handle, call the Mm routines, write the results back.

#include <onoos/mm.h>
#include <onoos/ps.h>

// Only the current process for now; other handles need the object manager.
static NTSTATUS ReferenceProcess(HANDLE Handle, KPROCESS **Process)
{
    if (Handle != NtCurrentProcess())
        return STATUS_INVALID_HANDLE;
    *Process = KeGetCurrentProcess();
    return STATUS_SUCCESS;
}

NTSTATUS NtAllocateVirtualMemory(HANDLE ProcessHandle, void **UserBase, ULONG_PTR ZeroBits,
                                 SIZE_T *UserSize, ULONG AllocationType, ULONG Protect)
{
    KPROCESS *Process;
    void *Base;
    size_t Size;
    NTSTATUS Status;

    if (ZeroBits)
        return STATUS_INVALID_PARAMETER;   // not supported yet
    if (!NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, &Process)) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Base, UserBase, sizeof(Base))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Size, UserSize, sizeof(Size))))
        return Status;

    Status = MmAllocateVirtualMemory(Process, &Base, &Size, AllocationType, Protect);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!NT_SUCCESS(MmCopyToUser(UserBase, &Base, sizeof(Base))) ||
        !NT_SUCCESS(MmCopyToUser(UserSize, &Size, sizeof(Size))))
        return STATUS_ACCESS_VIOLATION;   // the memory stays allocated, as on Windows
    return STATUS_SUCCESS;
}

NTSTATUS NtFreeVirtualMemory(HANDLE ProcessHandle, void **UserBase, SIZE_T *UserSize, ULONG FreeType)
{
    KPROCESS *Process;
    void *Base;
    size_t Size;
    NTSTATUS Status;

    if (!NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, &Process)) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Base, UserBase, sizeof(Base))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Size, UserSize, sizeof(Size))))
        return Status;

    Status = MmFreeVirtualMemory(Process, &Base, &Size, FreeType);
    if (!NT_SUCCESS(Status))
        return Status;
    MmCopyToUser(UserBase, &Base, sizeof(Base));
    MmCopyToUser(UserSize, &Size, sizeof(Size));
    return STATUS_SUCCESS;
}

NTSTATUS NtProtectVirtualMemory(HANDLE ProcessHandle, void **UserBase, SIZE_T *UserSize,
                                ULONG NewProtect, ULONG *UserOldProtect)
{
    KPROCESS *Process;
    void *Base;
    size_t Size;
    uint32_t Old = 0;
    NTSTATUS Status;

    if (!NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, &Process)) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Base, UserBase, sizeof(Base))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Size, UserSize, sizeof(Size))) ||
        !NT_SUCCESS(Status = MmProbeForWrite(UserOldProtect, sizeof(*UserOldProtect), 4)))
        return Status;

    Status = MmProtectVirtualMemory(Process, &Base, &Size, NewProtect, &Old);
    if (!NT_SUCCESS(Status))
        return Status;
    MmCopyToUser(UserBase, &Base, sizeof(Base));
    MmCopyToUser(UserSize, &Size, sizeof(Size));
    return MmCopyToUser(UserOldProtect, &Old, sizeof(Old));
}
