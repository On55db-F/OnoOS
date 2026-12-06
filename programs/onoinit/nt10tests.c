// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// End-to-end checks of the NT 10.0 interface (include/onoos/ntversion.h):
// version reporting, KUSER_SHARED_DATA and NtQuerySystemInformation.

#include <onoos/kuser.h>
#include "onoinit.h"

#define NT10_FAIL(What) do { Print("onoinit: NT 10.0 check failed: %s\n", What); return false; } while (0)

static bool CheckVersion(void)
{
    RTL_OSVERSIONINFOEXW V = { .dwOSVersionInfoSize = sizeof(V) };
    if (!NT_SUCCESS(RtlGetVersion((RTL_OSVERSIONINFOW *)&V)))
        NT10_FAIL("RtlGetVersion");
    if (V.dwMajorVersion != 10 || V.dwMinorVersion != 0 || V.dwBuildNumber != ONOOS_NT_BUILD_NUMBER ||
        V.dwPlatformId != VER_PLATFORM_WIN32_NT || V.wProductType != VER_NT_WORKSTATION || V.szCSDVersion[0])
        NT10_FAIL("RtlGetVersion does not report NT 10.0");
    RTL_OSVERSIONINFOW Bad = { .dwOSVersionInfoSize = 12 };
    if (RtlGetVersion(&Bad) != STATUS_INVALID_PARAMETER)
        NT10_FAIL("RtlGetVersion accepts a wrong structure size");

    ULONG Major, Minor, Build;
    RtlGetNtVersionNumbers(&Major, &Minor, &Build);
    if (Major != 10 || Minor != 0 || Build != (ONOOS_NT_BUILD_NUMBER | ONOOS_NT_BUILD_FREE_MARK))
        NT10_FAIL("RtlGetNtVersionNumbers");

    const ONOOS_PEB *Peb = RtlGetCurrentPeb();
    if (Peb->OSMajorVersion != 10 || Peb->OSBuildNumber != ONOOS_NT_BUILD_NUMBER ||
        Peb->ImageSubsystemMajorVersion != 10 || Peb->ImageSubsystem != 1 /* native */ ||
        Peb->NumberOfProcessors != SharedUserData->ActiveProcessorCount)
        NT10_FAIL("PEB version fields");

    // What applications ask: "Windows 10 or later", "Windows 11 (build 22000) or later".
    RTL_OSVERSIONINFOEXW W = { .dwOSVersionInfoSize = sizeof(W), .dwMajorVersion = 10 };
    uint64_t Mask = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
    Mask = VerSetConditionMask(Mask, VER_MINORVERSION, VER_GREATER_EQUAL);
    if (RtlVerifyVersionInfo(&W, VER_MAJORVERSION | VER_MINORVERSION, Mask) != STATUS_SUCCESS)
        NT10_FAIL("RtlVerifyVersionInfo: 10.0 or later");
    W.dwBuildNumber = 22000;
    uint64_t BuildMask = VerSetConditionMask(Mask, VER_BUILDNUMBER, VER_GREATER_EQUAL);
    if (RtlVerifyVersionInfo(&W, VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER, BuildMask) !=
        STATUS_SUCCESS)
        NT10_FAIL("RtlVerifyVersionInfo: build 22000 or later");
    W.dwMajorVersion = 11;
    if (RtlVerifyVersionInfo(&W, VER_MAJORVERSION | VER_MINORVERSION, Mask) != STATUS_REVISION_MISMATCH)
        NT10_FAIL("RtlVerifyVersionInfo: 11.0 or later must fail");
    W.dwMajorVersion = 6;
    W.dwMinorVersion = 3;
    if (RtlVerifyVersionInfo(&W, VER_MAJORVERSION | VER_MINORVERSION, Mask) != STATUS_SUCCESS)
        NT10_FAIL("RtlVerifyVersionInfo: 6.3 or later (minor 0 < 3 must not matter)");
    uint64_t Equal = VerSetConditionMask(VerSetConditionMask(0, VER_MAJORVERSION, VER_EQUAL), VER_MINORVERSION,
                                         VER_EQUAL);
    if (RtlVerifyVersionInfo(&W, VER_MAJORVERSION | VER_MINORVERSION, Equal) != STATUS_REVISION_MISMATCH)
        NT10_FAIL("RtlVerifyVersionInfo: exactly 6.3 must fail");
    if (RtlVerifyVersionInfo(&W, VER_MAJORVERSION, 0) != STATUS_INVALID_PARAMETER)
        NT10_FAIL("RtlVerifyVersionInfo without conditions");
    return true;
}

static bool CheckSharedUserData(void)
{
    const volatile KUSER_SHARED_DATA *D = SharedUserData;
    if (D->NtMajorVersion != 10 || D->NtMinorVersion != 0 || D->NtBuildNumber != ONOOS_NT_BUILD_NUMBER ||
        D->NtProductType != VER_NT_WORKSTATION || !D->ProductTypeIsValid ||
        D->NativeProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64 || D->ImageNumberLow != 0x8664)
        NT10_FAIL("KUSER_SHARED_DATA version fields");
    if (!RtlIsProcessorFeaturePresent(PF_NX_ENABLED) || !RtlIsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE) ||
        !RtlIsProcessorFeaturePresent(PF_COMPARE_EXCHANGE_DOUBLE) || RtlIsProcessorFeaturePresent(1000))
        NT10_FAIL("processor features");
    if (D->KdDebuggerEnabled || D->NtSystemRoot[0] != 'C' || !D->ActiveProcessorCount || !D->NumberOfPhysicalPages)
        NT10_FAIL("KUSER_SHARED_DATA system fields");

    // The page is read-only for good: no write access, no unmapping, no freeing.
    void *Base = (void *)MM_SHARED_USER_DATA_VA;
    SIZE_T Size = 4096;
    ULONG Old;
    if (NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &Base, &Size, PAGE_READWRITE, &Old)))
        NT10_FAIL("KUSER_SHARED_DATA could be made writable");
    Base = (void *)MM_SHARED_USER_DATA_VA;
    Size = 4096;
    if (NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &Base, &Size, PAGE_EXECUTE_READ, &Old)))
        NT10_FAIL("KUSER_SHARED_DATA could be made executable");
    if (NT_SUCCESS(NtUnmapViewOfSection(NtCurrentProcess(), (void *)MM_SHARED_USER_DATA_VA)))
        NT10_FAIL("KUSER_SHARED_DATA could be unmapped");
    Base = (void *)MM_SHARED_USER_DATA_VA;
    Size = 0;
    if (NT_SUCCESS(NtFreeVirtualMemory(NtCurrentProcess(), &Base, &Size, MEM_RELEASE)))
        NT10_FAIL("KUSER_SHARED_DATA could be freed");

    // Times move, without system calls, and agree with the kernel.
    ULONG Tick0 = NtGetTickCount();
    LARGE_INTEGER Freq, Qpc0, Qpc1, Sys;
    if (!RtlQueryPerformanceFrequency(&Freq) || Freq.QuadPart <= 0 || !RtlQueryPerformanceCounter(&Qpc0))
        NT10_FAIL("performance counter");
    LARGE_INTEGER Delay = { .QuadPart = -30 * 10000LL };   // 30 ms
    NtDelayExecution(0, &Delay);
    ULONG Tick1 = NtGetTickCount();
    RtlQueryPerformanceCounter(&Qpc1);
    uint64_t QpcMs = (uint64_t)(Qpc1.QuadPart - Qpc0.QuadPart) * 1000 / (uint64_t)Freq.QuadPart;
    if (Tick1 - Tick0 < 25 || Tick1 - Tick0 > 5000)
        NT10_FAIL("NtGetTickCount does not follow the clock");
    if (QpcMs < 25 || QpcMs > 5000)
        NT10_FAIL("QueryPerformanceCounter does not follow the clock");
    NtQuerySystemTime(&Sys);
    int64_t Shared = (int64_t)KuserReadSystemTime(&D->SystemTime);
    if (Sys.QuadPart - Shared > 20 * 10000LL || Shared - Sys.QuadPart > 20 * 10000LL)
        NT10_FAIL("KUSER_SHARED_DATA SystemTime differs from NtQuerySystemTime");
    Print("onoinit: nt10: tick count +%u ms, QPC +%llu ms at %llu Hz (%s), %u processors\n",
          (unsigned)(Tick1 - Tick0), (unsigned long long)QpcMs, (unsigned long long)Freq.QuadPart,
          D->QpcBypassEnabled ? "TSC in user mode" : "interrupt time", (unsigned)D->ActiveProcessorCount);
    return true;
}

static bool CheckSystemInformation(void)
{
    SYSTEM_BASIC_INFORMATION B;
    ULONG Length = 0;
    if (!NT_SUCCESS(NtQuerySystemInformation(SystemBasicInformation, &B, sizeof(B), &Length)) ||
        Length != sizeof(B) || B.PageSize != 4096 || B.AllocationGranularity != 0x10000 ||
        (ULONG)B.NumberOfProcessors != SharedUserData->ActiveProcessorCount ||
        B.MinimumUserModeAddress != 0x10000 || !B.ActiveProcessorsAffinityMask)
        NT10_FAIL("SystemBasicInformation");
    if (NtQuerySystemInformation(SystemBasicInformation, &B, sizeof(B) - 1, &Length) != STATUS_INFO_LENGTH_MISMATCH)
        NT10_FAIL("SystemBasicInformation with a short buffer");
    SYSTEM_PROCESSOR_INFORMATION P;
    if (!NT_SUCCESS(NtQuerySystemInformation(SystemProcessorInformation, &P, sizeof(P), NULL)) ||
        P.ProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64 || P.ProcessorLevel < 6)
        NT10_FAIL("SystemProcessorInformation");
    SYSTEM_TIMEOFDAY_INFORMATION T;
    if (!NT_SUCCESS(NtQuerySystemInformation(SystemTimeOfDayInformation, &T, sizeof(T), NULL)) ||
        T.BootTime.QuadPart <= 0 || T.BootTime.QuadPart >= T.CurrentTime.QuadPart)
        NT10_FAIL("SystemTimeOfDayInformation");
    SYSTEM_KERNEL_DEBUGGER_INFORMATION K;
    if (!NT_SUCCESS(NtQuerySystemInformation(SystemKernelDebuggerInformation, &K, sizeof(K), NULL)) ||
        K.KernelDebuggerEnabled || !K.KernelDebuggerNotPresent)
        NT10_FAIL("SystemKernelDebuggerInformation");
    SYSTEM_CODEINTEGRITY_INFORMATION C = { .Length = sizeof(C) };
    if (!NT_SUCCESS(NtQuerySystemInformation(SystemCodeIntegrityInformation, &C, sizeof(C), NULL)) ||
        !(C.CodeIntegrityOptions & CODEINTEGRITY_OPTION_ENABLED))
        NT10_FAIL("SystemCodeIntegrityInformation");
    SYSTEM_SECUREBOOT_INFORMATION S;
    if (!NT_SUCCESS(NtQuerySystemInformation(SystemSecureBootInformation, &S, sizeof(S), NULL)))
        NT10_FAIL("SystemSecureBootInformation");
    if (NtQuerySystemInformation(0x7FFF, &B, sizeof(B), NULL) != STATUS_INVALID_INFO_CLASS)
        NT10_FAIL("unknown information class");
    if (NT_SUCCESS(NtQuerySystemInformation(SystemBasicInformation, (void *)0xFFFF800000000000ULL, sizeof(B), NULL)))
        NT10_FAIL("NtQuerySystemInformation wrote to a kernel address");
    Print("onoinit: nt10: CPU family %u model 0x%x, Secure Boot %s, code integrity 0x%x\n", P.ProcessorLevel,
          P.ProcessorRevision >> 8, S.SecureBootEnabled ? "on" : "off", (unsigned)C.CodeIntegrityOptions);
    return true;
}

bool CheckNt10(void)
{
    if (!CheckVersion() || !CheckSharedUserData() || !CheckSystemInformation())
        return false;
    Print("onoinit: nt10: NT 10.0.%u reported (RtlGetVersion, PEB, KUSER_SHARED_DATA), shared user data "
          "read-only, NtQuerySystemInformation work\n", ONOOS_NT_BUILD_NUMBER);
    return true;
}
