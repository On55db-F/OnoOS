// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Native API exported by ntdll.dll, for native programs (onoinit) and the
// other system DLLs. Prototypes follow the Microsoft Learn documentation of
// the Nt*/Zw* and Rtl* routines. Only what OnoOS implements is declared.

#ifndef ONOOS_NTAPI_H
#define ONOOS_NTAPI_H

#include <stdarg.h>
#include <onoos/ntdef.h>
#include <onoos/peb.h>

#ifdef ONOOS_BUILDING_NTDLL
#define NTSYSAPI
#else
#define NTSYSAPI __declspec(dllimport)
#endif

// System services (one SYSCALL each, see include/onoos/syscall.h).
NTSYSAPI NTSTATUS NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus);
NTSYSAPI NTSTATUS NtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus);
NTSYSAPI NTSTATUS NtDisplayString(const UNICODE_STRING *String);
NTSYSAPI NTSTATUS NtAllocateVirtualMemory(HANDLE ProcessHandle, void **BaseAddress, ULONG_PTR ZeroBits,
                                          SIZE_T *RegionSize, ULONG AllocationType, ULONG Protect);
NTSYSAPI NTSTATUS NtFreeVirtualMemory(HANDLE ProcessHandle, void **BaseAddress, SIZE_T *RegionSize,
                                      ULONG FreeType);
NTSYSAPI NTSTATUS NtProtectVirtualMemory(HANDLE ProcessHandle, void **BaseAddress, SIZE_T *RegionSize,
                                         ULONG NewProtect, ULONG *OldProtect);
NTSYSAPI NTSTATUS NtYieldExecution(void);
NTSYSAPI NTSTATUS NtQuerySystemTime(LARGE_INTEGER *SystemTime);

// Run-time library.
NTSYSAPI void RtlInitUnicodeString(UNICODE_STRING *Destination, const WCHAR *Source);
NTSYSAPI void RtlInitAnsiString(ANSI_STRING *Destination, const char *Source);
NTSYSAPI SIZE_T RtlCompareMemory(const void *Source1, const void *Source2, SIZE_T Length);
NTSYSAPI ONOOS_PEB *RtlGetCurrentPeb(void);

// Loader.
NTSYSAPI NTSTATUS LdrGetProcedureAddress(void *DllBase, const ANSI_STRING *Name, ULONG Ordinal, void **Address);

// C run-time routines that ntdll exports (as on Windows).
NTSYSAPI int _vsnprintf(char *Buffer, size_t Count, const char *Format, va_list Args);
NTSYSAPI int _snprintf(char *Buffer, size_t Count, const char *Format, ...);
NTSYSAPI size_t strlen(const char *String);
NTSYSAPI size_t wcslen(const WCHAR *String);
NTSYSAPI void *memcpy(void *Destination, const void *Source, size_t Count);
NTSYSAPI void *memmove(void *Destination, const void *Source, size_t Count);
NTSYSAPI void *memset(void *Destination, int Value, size_t Count);
NTSYSAPI int memcmp(const void *A, const void *B, size_t Count);

static inline ONOOS_TEB *NtCurrentTeb(void)
{
    ONOOS_TEB *Teb;
    __asm__("movq %%gs:0x30, %0" : "=r"(Teb));
    return Teb;
}

// Entry point of a native executable (subsystem NATIVE), called by ntdll
// once the process is initialised. Its return value is the exit status.
typedef NTSTATUS (*PNATIVE_PROCESS_STARTUP)(ONOOS_PEB *Peb);

#endif
