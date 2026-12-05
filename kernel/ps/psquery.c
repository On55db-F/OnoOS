// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// NtQueryInformationProcess. Only the memory counters (ProcessVmCounters,
// the data behind GetProcessMemoryInfo) and OnoOS's app sandbox class are
// implemented so far; the other
// documented information classes come with the subsystems that need them.

#include <onoos/ps.h>
#include <onoos/mm.h>
#include <onoos/sb.h>

// ProcessOnoAppSandboxInformation (OnoOS): the process's app sandbox.
static NTSTATUS QuerySandbox(HANDLE ProcessHandle, void *UserBuffer, ULONG Length, ULONG *UserReturnLength)
{
    ULONG Size = sizeof(ONO_APP_SANDBOX_INFORMATION);
    if (Length < Size)
        return STATUS_INFO_LENGTH_MISMATCH;
    EPROCESS *Process;
    NTSTATUS Status = ObReferenceObjectByHandle(ProcessHandle, PROCESS_QUERY_LIMITED_INFORMATION, PsProcessType,
                                                UserMode, (void **)&Process, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    static ONO_APP_SANDBOX_INFORMATION Zero;
    ONO_APP_SANDBOX_INFORMATION Info = Zero;
    SB_SANDBOX *Sb = Process->Sandbox;     // fixed for the process's life
    if (Sb) {
        Info.Profile = Sb->Profile;
        Info.Permissions = Sb->Permissions;
        Info.AppNumber = Sb->AppNumber;
        memcpy(Info.AppName, Sb->Name, sizeof(Info.AppName));
        memcpy(Info.AppKey, Sb->Key, sizeof(Info.AppKey));
        memcpy(Info.AppSid, Sb->AppSid, sizeof(Info.AppSid));
        memcpy(Info.NamedObjects, Sb->NamedObjectsPath, sizeof(Info.NamedObjects));
    }
    ObDereferenceObject(Process);
    if (!NT_SUCCESS(Status = MmCopyToUser(UserBuffer, &Info, Size)))
        return Status;
    if (UserReturnLength)
        return MmCopyToUser(UserReturnLength, &Size, sizeof(Size));
    return STATUS_SUCCESS;
}

NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, ULONG InformationClass, void *UserBuffer, ULONG Length,
                                   ULONG *UserReturnLength)
{
    if (InformationClass == ProcessOnoAppSandboxInformation)
        return QuerySandbox(ProcessHandle, UserBuffer, Length, UserReturnLength);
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
