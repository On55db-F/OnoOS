// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// NtQuerySystemInformation (include/onoos/ntsysinfo.h). The classes NT 10.0
// programs query first (GetSystemInfo, GetNativeSystemInfo, boot time,
// debugger, code integrity and Secure Boot state) are implemented; the
// others return STATUS_INVALID_INFO_CLASS until a subsystem needs them.
// None of them describes other processes or users.

#include <onoos/ex.h>
#include <onoos/ke.h>
#include <onoos/mm.h>
#include <onoos/ci.h>
#include <onoos/amd64.h>
#include <onoos/ntsysinfo.h>
#include <onoos/ntversion.h>

static NTSTATUS ExpCopyOut(void *UserBuffer, ULONG Length, const void *Data, ULONG Size, ULONG *UserReturnLength,
                           bool Exact)
{
    NTSTATUS Status = STATUS_SUCCESS;
    if (Exact ? Length != Size : Length < Size)
        Status = STATUS_INFO_LENGTH_MISMATCH;
    else if (!NT_SUCCESS(Status = MmCopyToUser(UserBuffer, Data, Size)))
        return Status;
    if (UserReturnLength) {
        NTSTATUS S = MmCopyToUser(UserReturnLength, &Size, sizeof(Size));
        if (!NT_SUCCESS(S))
            return S;
    }
    return Status;
}

static void ExpBasicInformation(SYSTEM_BASIC_INFORMATION *B)
{
    uint64_t Pages = MmGetTotalPageCount();
    B->TimerResolution = (ULONG)KE_100NS_PER_TICK;
    B->PageSize = PAGE_SIZE;
    B->NumberOfPhysicalPages = Pages > UINT32_MAX ? UINT32_MAX : (ULONG)Pages;
    B->LowestPhysicalPageNumber = 1;
    B->HighestPhysicalPageNumber = B->NumberOfPhysicalPages;
    B->AllocationGranularity = MM_ALLOCATION_GRANULARITY;
    B->MinimumUserModeAddress = MM_LOWEST_USER_ADDRESS;
    B->MaximumUserModeAddress = MM_HIGHEST_USER_ADDRESS;
    B->ActiveProcessorsAffinityMask = KeActiveProcessors;
    B->NumberOfProcessors = (int8_t)KeNumberProcessors;
}

static void ExpProcessorInformation(SYSTEM_PROCESSOR_INFORMATION *P)
{
    // Family, model and stepping as documented for CPUID leaf 1 (Intel SDM
    // vol. 2A, "Processor Version Information"): the extended fields count
    // for family 6 and 15.
    uint32_t R[4];
    KeCpuid(1, 0, R);
    uint32_t Stepping = R[0] & 0xF, Model = (R[0] >> 4) & 0xF, Family = (R[0] >> 8) & 0xF;
    if (Family == 0xF)
        Family += (R[0] >> 20) & 0xFF;
    if (Family == 0x6 || Family >= 0xF)
        Model |= ((R[0] >> 16) & 0xF) << 4;
    P->ProcessorArchitecture = PROCESSOR_ARCHITECTURE_AMD64;
    P->ProcessorLevel = (USHORT)Family;
    P->ProcessorRevision = (USHORT)((Model << 8) | Stepping);
    P->MaximumProcessors = (USHORT)KeNumberProcessors;
    P->ProcessorFeatureBits = 0;
}

NTSTATUS NtQuerySystemInformation(ULONG InformationClass, void *UserBuffer, ULONG Length, ULONG *UserReturnLength)
{
    switch (InformationClass) {
    case SystemBasicInformation: {
        static const SYSTEM_BASIC_INFORMATION Zero;
        SYSTEM_BASIC_INFORMATION B = Zero;
        ExpBasicInformation(&B);
        return ExpCopyOut(UserBuffer, Length, &B, sizeof(B), UserReturnLength, true);
    }
    case SystemProcessorInformation: {
        SYSTEM_PROCESSOR_INFORMATION P = { 0 };
        ExpProcessorInformation(&P);
        return ExpCopyOut(UserBuffer, Length, &P, sizeof(P), UserReturnLength, false);
    }
    case SystemTimeOfDayInformation: {
        // Shorter buffers get the start of the structure, as documented.
        SYSTEM_TIMEOFDAY_INFORMATION T = { 0 };
        KeQuerySystemTime(&T.CurrentTime);
        T.BootTime.QuadPart = T.CurrentTime.QuadPart - (int64_t)KeQueryInterruptTime();
        ULONG Size = Length < sizeof(T) ? Length : (ULONG)sizeof(T);
        return ExpCopyOut(UserBuffer, Length, &T, Size, UserReturnLength, false);
    }
    case SystemKernelDebuggerInformation: {
        // OnoOS has no kernel debugger that user mode could detect or use.
        SYSTEM_KERNEL_DEBUGGER_INFORMATION D = { .KernelDebuggerEnabled = 0, .KernelDebuggerNotPresent = 1 };
        return ExpCopyOut(UserBuffer, Length, &D, sizeof(D), UserReturnLength, false);
    }
    case SystemCodeIntegrityInformation: {
        // Kernel and driver signatures are always enforced (docs/CODE-INTEGRITY.md).
        SYSTEM_CODEINTEGRITY_INFORMATION C = {
            .Length = sizeof(C),
            .CodeIntegrityOptions = CODEINTEGRITY_OPTION_ENABLED | (CiIsTestSigning() ? CODEINTEGRITY_OPTION_TESTSIGN : 0),
        };
        return ExpCopyOut(UserBuffer, Length, &C, sizeof(C), UserReturnLength, false);
    }
    case SystemSecureBootInformation: {
        SYSTEM_SECUREBOOT_INFORMATION S = { .SecureBootEnabled = ExSecureBootEnabled,
                                            .SecureBootCapable = ExSecureBootEnabled };
        return ExpCopyOut(UserBuffer, Length, &S, sizeof(S), UserReturnLength, false);
    }
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}
