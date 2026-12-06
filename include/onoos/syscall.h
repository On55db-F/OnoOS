// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoOS system service table, shared by the kernel (dispatch table) and
// ntdll.dll (system-call stubs). Both are generated from the one list below,
// so the numbers can never disagree.
//
// System-call ABI (x86-64, SYSCALL/SYSRET only):
//   EAX = service number, arguments 1-4 in R10, RDX, R8, R9 (the stub copies
//   RCX to R10 because SYSCALL overwrites RCX), arguments 5 and up on the user
//   stack at RSP+0x28, +0x30, ... (after the return address of the stub and
//   the 32-byte home area), as for a normal Microsoft x64 call.
//   The result (NTSTATUS) is returned in RAX. RCX, R11 and the other volatile
//   registers (RDX, R8-R10) are not preserved; non-volatile registers are.
//
// Service numbers are private to OnoOS: applications must call the exported
// ntdll functions, never SYSCALL directly (the same rule as on Windows, where
// the numbers change between releases).

#ifndef ONOOS_SYSCALL_H
#define ONOOS_SYSCALL_H

#define ONOOS_MAX_SYSCALL_ARGUMENTS 16

// X(Number, Name, ArgumentCount). Append new services at the end.
#define ONOOS_SYSTEM_SERVICES(X)                \
    X(0x0000, NtTerminateProcess, 2)            \
    X(0x0001, NtTerminateThread, 2)             \
    X(0x0002, NtDisplayString, 1)               \
    X(0x0003, NtAllocateVirtualMemory, 6)       \
    X(0x0004, NtFreeVirtualMemory, 4)           \
    X(0x0005, NtProtectVirtualMemory, 5)        \
    X(0x0006, NtYieldExecution, 0)              \
    X(0x0007, NtQuerySystemTime, 1)             \
    X(0x0008, NtQueryVirtualMemory, 6)          \
    X(0x0009, NtClose, 1)                       \
    X(0x000A, NtDuplicateObject, 7)             \
    X(0x000B, NtWaitForSingleObject, 3)         \
    X(0x000C, NtWaitForMultipleObjects, 5)      \
    X(0x000D, NtDelayExecution, 2)              \
    X(0x000E, NtCreateEvent, 5)                 \
    X(0x000F, NtOpenEvent, 3)                   \
    X(0x0010, NtSetEvent, 2)                    \
    X(0x0011, NtResetEvent, 2)                  \
    X(0x0012, NtClearEvent, 1)                  \
    X(0x0013, NtCreateSection, 7)               \
    X(0x0014, NtOpenSection, 3)                 \
    X(0x0015, NtMapViewOfSection, 10)           \
    X(0x0016, NtUnmapViewOfSection, 2)          \
    X(0x0017, NtQuerySection, 5)                \
    X(0x0018, NtQueryInformationProcess, 5)     \
    X(0x0019, NtOpenProcessToken, 3)            \
    X(0x001A, NtOpenProcessTokenEx, 4)          \
    X(0x001B, NtOpenThreadToken, 4)             \
    X(0x001C, NtOpenThreadTokenEx, 5)           \
    X(0x001D, NtQueryInformationToken, 5)       \
    X(0x001E, NtSetInformationToken, 4)         \
    X(0x001F, NtAdjustTokenPrivileges, 6)       \
    X(0x0020, NtDuplicateToken, 6)              \
    X(0x0021, NtAccessCheck, 8)                 \
    X(0x0022, NtPrivilegeCheck, 3)              \
    X(0x0023, NtQuerySecurityObject, 5)         \
    X(0x0024, NtSetSecurityObject, 3)           \
    X(0x0025, NtQueueApcThread, 5)              \
    X(0x0026, NtTestAlert, 0)                   \
    X(0x0027, NtAlertThread, 1)                 \
    X(0x0028, NtContinue, 2)                    \
    X(0x0029, NtImpersonateThread, 3)           \
    X(0x002A, NtSetInformationThread, 4)        \
    X(0x002B, NtCreateToken, 13)                \
    X(0x002C, NtFilterToken, 6)                 \
    X(0x002D, NtAccessCheckByType, 11)          \
    X(0x002E, NtAccessCheckByTypeResultList, 11) \
    X(0x002F, NtAllocateLocallyUniqueId, 1)     \
    X(0x0030, NtImpersonateAnonymousToken, 1)   \
    X(0x0031, NtCompareTokens, 3)               \
    X(0x0032, NtAdjustGroupsToken, 6)           \
    X(0x0033, NtCreateFile, 11)                 \
    X(0x0034, NtOpenFile, 6)                    \
    X(0x0035, NtReadFile, 9)                    \
    X(0x0036, NtWriteFile, 9)                   \
    X(0x0037, NtQueryInformationFile, 5)        \
    X(0x0038, NtSetInformationFile, 5)          \
    X(0x0039, NtFlushVirtualMemory, 4)         \
    X(0x003A, NtCreateLogonSession, 1)          \
    X(0x003B, NtDeleteLogonSession, 1)          \
    /* 0x50-0x6F: security, ALPC and the LSA (security thread). */ \
    X(0x0050, NtCreateLowBoxToken, 9)          \
    X(0x0051, NtAlpcCreatePort, 3)             \
    X(0x0052, NtAlpcConnectPort, 11)           \
    X(0x0053, NtAlpcAcceptConnectPort, 9)      \
    X(0x0054, NtAlpcSendWaitReceivePort, 8)    \
    X(0x0055, NtAlpcImpersonateClientOfPort, 3) \
    X(0x0056, NtAlpcDisconnectPort, 2)         \
    X(0x0057, NtGetRandomBytes, 2)             \
    X(0x0058, NtSecurePrompt, 3)               \
    X(0x0059, NtQuerySystemInformation, 4)

#define ONOOS_SYSTEM_SERVICE_COUNT 0x70

#endif
