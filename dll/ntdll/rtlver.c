// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// NT 10.0 version reporting and the KUSER_SHARED_DATA readers of ntdll.
//
// RtlGetVersion answers from the PEB (OSMajorVersion and the following
// fields), which the kernel fills from include/onoos/ntversion.h. The tick
// count, the performance counter and the processor features are read from
// the shared user data page (include/onoos/kuser.h): no system call, so
// GetTickCount, QueryPerformanceCounter and IsProcessorFeaturePresent stay
// cheap enough for games and real-time code to call in tight loops.
//
// Clean-room: behaviour from the Microsoft Learn documentation of
// RtlGetVersion, VerifyVersionInfoW/RtlVerifyVersionInfo,
// VerSetConditionMask, QueryPerformanceCounter and GetTickCount.

#include "ntdllp.h"
#include <onoos/kuser.h>

NTSTATUS RtlGetVersion(RTL_OSVERSIONINFOW *Info)
{
    ULONG Size = Info->dwOSVersionInfoSize;
    if (Size != sizeof(RTL_OSVERSIONINFOW) && Size != sizeof(RTL_OSVERSIONINFOEXW))
        return STATUS_INVALID_PARAMETER;
    const ONOOS_PEB *Peb = RtlGetCurrentPeb();
    Info->dwMajorVersion = Peb->OSMajorVersion;
    Info->dwMinorVersion = Peb->OSMinorVersion;
    Info->dwBuildNumber = Peb->OSBuildNumber;
    Info->dwPlatformId = Peb->OSPlatformId;
    memset(Info->szCSDVersion, 0, sizeof(Info->szCSDVersion));   // no service pack on NT 10.0
    if (Size == sizeof(RTL_OSVERSIONINFOEXW)) {
        RTL_OSVERSIONINFOEXW *Ex = (RTL_OSVERSIONINFOEXW *)Info;
        Ex->wServicePackMajor = (USHORT)(Peb->OSCSDVersion >> 8);
        Ex->wServicePackMinor = (USHORT)(Peb->OSCSDVersion & 0xFF);
        Ex->wSuiteMask = (USHORT)SharedUserData->SuiteMask;
        Ex->wProductType = (uint8_t)SharedUserData->NtProductType;
        Ex->wReserved = 0;
    }
    return STATUS_SUCCESS;
}

void RtlGetNtVersionNumbers(ULONG *MajorVersion, ULONG *MinorVersion, ULONG *BuildNumber)
{
    // The real version, whatever a compatibility layer put in the PEB.
    if (MajorVersion)
        *MajorVersion = SharedUserData->NtMajorVersion;
    if (MinorVersion)
        *MinorVersion = SharedUserData->NtMinorVersion;
    if (BuildNumber)
        *BuildNumber = SharedUserData->NtBuildNumber | ONOOS_NT_BUILD_FREE_MARK;
}

uint64_t VerSetConditionMask(uint64_t ConditionMask, ULONG TypeMask, uint8_t Condition)
{
    Condition &= 7;
    if (!TypeMask || !Condition)
        return ConditionMask;
    for (unsigned Index = 0; Index < 8; Index++)
        if (TypeMask & (1u << Index)) {
            ConditionMask &= ~(7ULL << (Index * 3));
            ConditionMask |= (uint64_t)Condition << (Index * 3);
        }
    return ConditionMask;
}

static unsigned ConditionOf(uint64_t ConditionMask, ULONG Type)
{
    return (unsigned)(ConditionMask >> (__builtin_ctz(Type) * 3)) & 7;
}

static bool CompareNumbers(uint64_t Value, uint64_t Wanted, unsigned Condition)
{
    switch (Condition) {
    case VER_EQUAL:         return Value == Wanted;
    case VER_GREATER:       return Value > Wanted;
    case VER_GREATER_EQUAL: return Value >= Wanted;
    case VER_LESS:          return Value < Wanted;
    case VER_LESS_EQUAL:    return Value <= Wanted;
    default:                return false;
    }
}

NTSTATUS RtlVerifyVersionInfo(RTL_OSVERSIONINFOEXW *Wanted, ULONG TypeMask, uint64_t ConditionMask)
{
    if (!TypeMask || !ConditionMask || (TypeMask & ~0xFFu))
        return STATUS_INVALID_PARAMETER;
    for (unsigned Index = 0; Index < 8; Index++)
        if ((TypeMask & (1u << Index)) && !ConditionOf(ConditionMask, 1u << Index))
            return STATUS_INVALID_PARAMETER;

    RTL_OSVERSIONINFOEXW Ver = { .dwOSVersionInfoSize = sizeof(Ver) };
    NTSTATUS Status = RtlGetVersion((RTL_OSVERSIONINFOW *)&Ver);
    if (!NT_SUCCESS(Status))
        return Status;

    // Product type, suite mask, platform and build: independent tests.
    if ((TypeMask & VER_PRODUCT_TYPE) &&
        !CompareNumbers(Ver.wProductType, Wanted->wProductType, ConditionOf(ConditionMask, VER_PRODUCT_TYPE)))
        return STATUS_REVISION_MISMATCH;
    if (TypeMask & VER_SUITENAME) {
        unsigned C = ConditionOf(ConditionMask, VER_SUITENAME);
        bool Ok = C == VER_OR ? (Ver.wSuiteMask & Wanted->wSuiteMask) != 0
                : C == VER_AND ? (Ver.wSuiteMask & Wanted->wSuiteMask) == Wanted->wSuiteMask
                               : false;
        if (!Ok)
            return STATUS_REVISION_MISMATCH;
    }
    if ((TypeMask & VER_PLATFORMID) &&
        !CompareNumbers(Ver.dwPlatformId, Wanted->dwPlatformId, ConditionOf(ConditionMask, VER_PLATFORMID)))
        return STATUS_REVISION_MISMATCH;
    if ((TypeMask & VER_BUILDNUMBER) &&
        !CompareNumbers(Ver.dwBuildNumber, Wanted->dwBuildNumber, ConditionOf(ConditionMask, VER_BUILDNUMBER)))
        return STATUS_REVISION_MISMATCH;

    // Major, minor, service pack major and minor form one version number,
    // compared as a whole with the condition of the most significant part
    // tested ("10.0 or later" is true on 11.0 whatever its minor version).
    static const ULONG Parts[4] = { VER_MAJORVERSION, VER_MINORVERSION, VER_SERVICEPACKMAJOR,
                                    VER_SERVICEPACKMINOR };
    uint64_t Mine[4] = { Ver.dwMajorVersion, Ver.dwMinorVersion, Ver.wServicePackMajor, Ver.wServicePackMinor };
    uint64_t Theirs[4] = { Wanted->dwMajorVersion, Wanted->dwMinorVersion, Wanted->wServicePackMajor,
                           Wanted->wServicePackMinor };
    unsigned Condition = 0;
    uint64_t A = 0, B = 0;
    for (unsigned i = 0; i < 4; i++) {
        if (!(TypeMask & Parts[i]))
            continue;
        if (!Condition)
            Condition = ConditionOf(ConditionMask, Parts[i]);
        A = (A << 16) | (Mine[i] & 0xFFFF);
        B = (B << 16) | (Theirs[i] & 0xFFFF);
    }
    if (Condition && !CompareNumbers(A, B, Condition))
        return STATUS_REVISION_MISMATCH;
    return STATUS_SUCCESS;
}

// --- KUSER_SHARED_DATA readers --------------------------------------------------

ULONG NtGetTickCount(void)
{
    uint64_t Ticks = SharedUserData->TickCountQuad;
    return (ULONG)(((unsigned __int128)Ticks * SharedUserData->TickCountMultiplier) >> 24);
}

BOOLEAN RtlQueryPerformanceFrequency(LARGE_INTEGER *Frequency)
{
    Frequency->QuadPart = SharedUserData->QpcFrequency;
    return 1;
}

BOOLEAN RtlQueryPerformanceCounter(LARGE_INTEGER *Counter)
{
    if (SharedUserData->QpcBypassEnabled & SHARED_GLOBAL_FLAGS_QPC_BYPASS_ENABLED) {
        // Invariant TSC: the kernel's own performance counter, read in user mode.
        uint64_t Tsc = __builtin_ia32_rdtsc();
        Counter->QuadPart = (int64_t)((Tsc - SharedUserData->QpcBias) >> SharedUserData->QpcShift);
    } else {
        Counter->QuadPart = (int64_t)KuserReadSystemTime(&SharedUserData->InterruptTime);
    }
    return 1;
}

NTSTATUS NtQueryPerformanceCounter(LARGE_INTEGER *Counter, LARGE_INTEGER *Frequency)
{
    if (!Counter)
        return STATUS_ACCESS_VIOLATION;
    RtlQueryPerformanceCounter(Counter);
    if (Frequency)
        RtlQueryPerformanceFrequency(Frequency);
    return STATUS_SUCCESS;
}

BOOLEAN RtlIsProcessorFeaturePresent(ULONG Feature)
{
    return Feature < PROCESSOR_FEATURE_MAX && SharedUserData->ProcessorFeatures[Feature];
}
