// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// NtQueryInformationProcess. Only the memory counters (ProcessVmCounters,
// the data behind GetProcessMemoryInfo) are implemented so far; the other
// documented information classes come with the subsystems that need them.

#include <onoos/ps.h>
#include <onoos/mm.h>

NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, ULONG InformationClass, void *UserBuffer, ULONG Length,
                                   ULONG *UserReturnLength)
{
    if (InformationClass != ProcessVmCounters)
        return STATUS_INVALID_INFO_CLASS;
    // VM_COUNTERS (without PrivateUsage) or VM_COUNTERS_EX.
    ULONG Size = Length >= sizeof(VM_COUNTERS_EX) ? sizeof(VM_COUNTERS_EX)
                                                  : (ULONG)__builtin_offsetof(VM_COUNTERS_EX, PrivateUsage);
    if (Length < Size)
        return STATUS_INFO_LENGTH_MISMATCH;

    EPROCESS *Process;
    NTSTATUS Status = ObReferenceObjectByHandle(ProcessHandle, PROCESS_QUERY_LIMITED_INFORMATION, PsProcessType,
                                                UserMode, (void **)&Process, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    VM_COUNTERS_EX Counters;
    Status = MmQueryProcessVmCounters(&Process->Pcb, &Counters);
    ObDereferenceObject(Process);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!NT_SUCCESS(Status = MmCopyToUser(UserBuffer, &Counters, Size)))
        return Status;
    if (UserReturnLength)
        return MmCopyToUser(UserReturnLength, &Size, sizeof(Size));
    return STATUS_SUCCESS;
}
