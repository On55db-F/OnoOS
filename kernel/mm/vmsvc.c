// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Virtual memory system services: capture the caller's arguments, check the
// process handle, call the Mm routines, write the results back.

#include <onoos/mm.h>
#include <onoos/ps.h>
#include <onoos/ob.h>
#include <onoos/se.h>

// References the target process; release with ObDereferenceObject.
static NTSTATUS ReferenceProcess(HANDLE Handle, ACCESS_MASK Access, KPROCESS **Process)
{
    EPROCESS *P;
    NTSTATUS Status = ObReferenceObjectByHandle(Handle, Access, PsProcessType, UserMode, (void **)&P, NULL);
    if (NT_SUCCESS(Status))
        *Process = &P->Pcb;
    return Status;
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
    // Large pages are locked in memory: same privilege as on Windows.
    if ((AllocationType & MEM_LARGE_PAGES) && !SeSinglePrivilegeCheck(SeLuid(SE_LOCK_MEMORY_PRIVILEGE), UserMode))
        return STATUS_PRIVILEGE_NOT_HELD;
    if (!NT_SUCCESS(Status = MmCopyFromUser(&Base, UserBase, sizeof(Base))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Size, UserSize, sizeof(Size))) ||
        !NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, PROCESS_VM_OPERATION, &Process)))
        return Status;

    Status = MmAllocateVirtualMemory(Process, &Base, &Size, AllocationType, Protect);
    ObDereferenceObject(Process);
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

    if (!NT_SUCCESS(Status = MmCopyFromUser(&Base, UserBase, sizeof(Base))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Size, UserSize, sizeof(Size))) ||
        !NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, PROCESS_VM_OPERATION, &Process)))
        return Status;

    Status = MmFreeVirtualMemory(Process, &Base, &Size, FreeType);
    ObDereferenceObject(Process);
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

    if (!NT_SUCCESS(Status = MmCopyFromUser(&Base, UserBase, sizeof(Base))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Size, UserSize, sizeof(Size))) ||
        !NT_SUCCESS(Status = MmProbeForWrite(UserOldProtect, sizeof(*UserOldProtect), 4)) ||
        !NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, PROCESS_VM_OPERATION, &Process)))
        return Status;

    Status = MmProtectVirtualMemory(Process, &Base, &Size, NewProtect, &Old);
    ObDereferenceObject(Process);
    if (!NT_SUCCESS(Status))
        return Status;
    MmCopyToUser(UserBase, &Base, sizeof(Base));
    MmCopyToUser(UserSize, &Size, sizeof(Size));
    return MmCopyToUser(UserOldProtect, &Old, sizeof(Old));
}



NTSTATUS NtQueryVirtualMemory(HANDLE ProcessHandle, const void *Address, ULONG InformationClass,
                              void *UserBuffer, SIZE_T Length, SIZE_T *UserReturnLength)
{
    KPROCESS *Process;
    MEMORY_BASIC_INFORMATION Info;
    NTSTATUS Status;

    if (InformationClass != 0)   // MemoryBasicInformation
        return STATUS_INVALID_INFO_CLASS;
    if (Length < sizeof(Info))
        return STATUS_INFO_LENGTH_MISMATCH;
    if (!NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, PROCESS_QUERY_INFORMATION, &Process)))
        return Status;
    Status = MmQueryVirtualMemory(Process, Address, &Info);
    ObDereferenceObject(Process);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!NT_SUCCESS(Status = MmCopyToUser(UserBuffer, &Info, sizeof(Info))))
        return Status;
    if (UserReturnLength) {
        SIZE_T Returned = sizeof(Info);
        return MmCopyToUser(UserReturnLength, &Returned, sizeof(Returned));
    }
    return STATUS_SUCCESS;
}
