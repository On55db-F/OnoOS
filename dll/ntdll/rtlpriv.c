// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// RtlAdjustPrivilege: enable or disable one privilege of the caller's token,
// on top of NtOpenProcessToken / NtAdjustTokenPrivileges.

#include "ntdllp.h"

NTSTATUS RtlAdjustPrivilege(ULONG Privilege, BOOLEAN Enable, BOOLEAN CurrentThread, BOOLEAN *WasEnabled)
{
    HANDLE Token;
    NTSTATUS Status = CurrentThread
                          ? NtOpenThreadToken(NtCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, false, &Token)
                          : NtOpenProcessToken(NtCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &Token);
    if (!NT_SUCCESS(Status))
        return Status;

    TOKEN_PRIVILEGES New = { 1, { { { Privilege, 0 }, Enable ? SE_PRIVILEGE_ENABLED : 0 } } };
    TOKEN_PRIVILEGES Old = { 0 };
    ULONG Length = 0;
    Status = NtAdjustTokenPrivileges(Token, false, &New, sizeof(Old), &Old, &Length);
    NtClose(Token);
    if (Status == STATUS_NOT_ALL_ASSIGNED)
        return STATUS_PRIVILEGE_NOT_HELD;
    if (!NT_SUCCESS(Status))
        return Status;
    // PreviousState lists the privilege only if it changed.
    if (WasEnabled)
        *WasEnabled = Old.PrivilegeCount ? (Old.Privileges[0].Attributes & SE_PRIVILEGE_ENABLED) != 0 : Enable;
    return STATUS_SUCCESS;
}
