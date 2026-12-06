// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// NtQuerySystemInformation: the information classes OnoOS implements and
// their structures. Class numbers and layouts are the documented x64 ones
// (NtQuerySystemInformation and ZwQuerySystemInformation on Microsoft
// Learn, winternl.h, and published descriptions of the structures).
//
// Only classes that reveal nothing about other processes or users are
// implemented, which is why NtQuerySystemInformation is open to sandboxed
// apps too (kernel/sb/sandbox.c).

#ifndef ONOOS_NTSYSINFO_H
#define ONOOS_NTSYSINFO_H

#include <onoos/ntdef.h>

#define SystemBasicInformation              0x00
#define SystemProcessorInformation          0x01
#define SystemTimeOfDayInformation          0x03
#define SystemKernelDebuggerInformation     0x23
#define SystemCodeIntegrityInformation      0x67
#define SystemSecureBootInformation         0x91

typedef struct {
    ULONG Reserved;
    ULONG TimerResolution;              // 100 ns units
    ULONG PageSize;
    ULONG NumberOfPhysicalPages;
    ULONG LowestPhysicalPageNumber;
    ULONG HighestPhysicalPageNumber;
    ULONG AllocationGranularity;
    ULONG Pad0;
    uint64_t MinimumUserModeAddress;
    uint64_t MaximumUserModeAddress;
    uint64_t ActiveProcessorsAffinityMask;
    int8_t NumberOfProcessors;
    uint8_t Pad1[7];
} SYSTEM_BASIC_INFORMATION;
_Static_assert(sizeof(SYSTEM_BASIC_INFORMATION) == 0x40, "SYSTEM_BASIC_INFORMATION layout");

typedef struct {
    USHORT ProcessorArchitecture;       // PROCESSOR_ARCHITECTURE_AMD64
    USHORT ProcessorLevel;              // CPUID family
    USHORT ProcessorRevision;           // model << 8 | stepping
    USHORT MaximumProcessors;
    ULONG ProcessorFeatureBits;
} SYSTEM_PROCESSOR_INFORMATION;
_Static_assert(sizeof(SYSTEM_PROCESSOR_INFORMATION) == 12, "SYSTEM_PROCESSOR_INFORMATION layout");

typedef struct {
    LARGE_INTEGER BootTime;
    LARGE_INTEGER CurrentTime;
    LARGE_INTEGER TimeZoneBias;
    ULONG TimeZoneId;
    ULONG Reserved;
    uint64_t BootTimeBias;
    uint64_t SleepTimeBias;
} SYSTEM_TIMEOFDAY_INFORMATION;
_Static_assert(sizeof(SYSTEM_TIMEOFDAY_INFORMATION) == 48, "SYSTEM_TIMEOFDAY_INFORMATION layout");

typedef struct {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
} SYSTEM_KERNEL_DEBUGGER_INFORMATION;

#define CODEINTEGRITY_OPTION_ENABLED        0x01
#define CODEINTEGRITY_OPTION_TESTSIGN       0x02

typedef struct {
    ULONG Length;                       // set by the caller: sizeof(SYSTEM_CODEINTEGRITY_INFORMATION)
    ULONG CodeIntegrityOptions;
} SYSTEM_CODEINTEGRITY_INFORMATION;

typedef struct {
    BOOLEAN SecureBootEnabled;
    BOOLEAN SecureBootCapable;
} SYSTEM_SECUREBOOT_INFORMATION;

#endif
