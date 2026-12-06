// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Contents of KUSER_SHARED_DATA (include/onoos/kuser.h): the NT 10.0
// version (include/onoos/ntversion.h), the processor features, and the
// times the clock interrupt keeps up to date. The page itself belongs to
// the memory manager (mm/userdata.c).
//
// Clean-room: field meanings from the public KUSER_SHARED_DATA and
// IsProcessorFeaturePresent documentation; CPUID bits from the Intel SDM
// vol. 2A (CPUID) and the AMD64 APM vol. 3.

#include <onoos/ex.h>
#include <onoos/ke.h>
#include <onoos/hal.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>
#include <onoos/kuser.h>
#include <onoos/pe.h>
#include <onoos/ntversion.h>

static KUSER_SHARED_DATA *ExpSharedData;   // kernel alias of the page, written only here
bool ExSecureBootEnabled;                   // set from the loader block (ke/init.c)

#define CR4_FSGSBASE_BIT (1ULL << 16)
#define CR4_OSXSAVE_BIT  (1ULL << 18)

static uint64_t ExpReadXcr0(void)
{
    uint32_t Lo, Hi;
    __asm__ volatile("xgetbv" : "=a"(Lo), "=d"(Hi) : "c"(0));
    return ((uint64_t)Hi << 32) | Lo;
}

// Writer side of the KSYSTEM_TIME protocol (kuser.h). Only processor 0
// writes, from the clock interrupt or before user mode starts.
static inline void ExpWriteSystemTime(volatile KSYSTEM_TIME *T, uint64_t Value)
{
    T->High2Time = (int32_t)(Value >> 32);
    __atomic_signal_fence(__ATOMIC_RELEASE);   // x86 keeps stores in order; the compiler must too
    T->LowPart = (uint32_t)Value;
    __atomic_signal_fence(__ATOMIC_RELEASE);
    T->High1Time = (int32_t)(Value >> 32);
}

static void ExpDetectProcessorFeatures(KUSER_SHARED_DATA *D)
{
    uint8_t *F = D->ProcessorFeatures;
    uint32_t R[4], Max, MaxExt;
    KeCpuid(0, 0, R);
    Max = R[0];
    KeCpuid(0x80000000, 0, R);
    MaxExt = R[0];

    KeCpuid(1, 0, R);
    uint32_t Ecx1 = R[2], Edx1 = R[3];
    uint32_t Ebx7 = 0, Ecx7 = 0;
    if (Max >= 7) {
        KeCpuid(7, 0, R);
        Ebx7 = R[1];
        Ecx7 = R[2];
    }
    uint32_t EcxExt = 0, EdxExt = 0;
    if (MaxExt >= 0x80000001) {
        KeCpuid(0x80000001, 0, R);
        EcxExt = R[2];
        EdxExt = R[3];
    }

    // x86-64 baseline (OnoOS requires it, see ROADMAP section 17).
    F[PF_COMPARE_EXCHANGE_DOUBLE] = 1;
    F[PF_MMX_INSTRUCTIONS_AVAILABLE] = !!(Edx1 & (1u << 23));
    F[PF_XMMI_INSTRUCTIONS_AVAILABLE] = !!(Edx1 & (1u << 25));
    F[PF_XMMI64_INSTRUCTIONS_AVAILABLE] = !!(Edx1 & (1u << 26));
    F[PF_RDTSC_INSTRUCTION_AVAILABLE] = !!(Edx1 & (1u << 4));
    F[PF_PAE_ENABLED] = 1;
    F[PF_NX_ENABLED] = 1;                       // NX is mandatory, every user page has it set or not on purpose
    F[PF_SSE_DAZ_MODE_AVAILABLE] = 1;           // every x86-64 processor has MXCSR.DAZ
    F[PF_SSE3_INSTRUCTIONS_AVAILABLE] = !!(Ecx1 & (1u << 0));
    F[PF_SSSE3_INSTRUCTIONS_AVAILABLE] = !!(Ecx1 & (1u << 9));
    F[PF_COMPARE_EXCHANGE128] = !!(Ecx1 & (1u << 13));
    F[PF_SSE4_1_INSTRUCTIONS_AVAILABLE] = !!(Ecx1 & (1u << 19));
    F[PF_SSE4_2_INSTRUCTIONS_AVAILABLE] = !!(Ecx1 & (1u << 20));
    F[PF_RDRAND_INSTRUCTION_AVAILABLE] = !!(Ecx1 & (1u << 30));
    F[PF_ERMS_AVAILABLE] = !!(Ebx7 & (1u << 9));
    F[PF_RDPID_INSTRUCTION_AVAILABLE] = !!(Ecx7 & (1u << 22));
    F[PF_RDTSCP_INSTRUCTION_AVAILABLE] = !!(EdxExt & (1u << 27));
    F[PF_MONITORX_INSTRUCTION_AVAILABLE] = !!(EcxExt & (1u << 29));
    // User-mode RDFSBASE & co. only when the kernel turned them on.
    F[PF_RDWRFSGSBASE_AVAILABLE] = (Ebx7 & 1u) && (KeReadCr4() & CR4_FSGSBASE_BIT);

    // AVX state is usable only when the kernel saves it for every thread
    // (CR4.OSXSAVE and the XCR0 bits, set by ke/amd64/cpu.c): report what
    // is enabled, not merely what the processor has.
    if ((Ecx1 & (1u << 27)) && (KeReadCr4() & CR4_OSXSAVE_BIT)) {
        uint64_t Xcr0 = ExpReadXcr0();
        bool Avx = (Ecx1 & (1u << 28)) && (Xcr0 & 0x6) == 0x6;           // SSE + AVX state
        bool Avx512 = Avx && (Ebx7 & (1u << 16)) && (Xcr0 & 0xE0) == 0xE0; // opmask, ZMM_Hi256, Hi16_ZMM
        F[PF_XSAVE_ENABLED] = 1;
        F[PF_AVX_INSTRUCTIONS_AVAILABLE] = Avx;
        F[PF_AVX2_INSTRUCTIONS_AVAILABLE] = Avx && (Ebx7 & (1u << 5));
        F[PF_AVX512F_INSTRUCTIONS_AVAILABLE] = Avx512;
        D->XState.EnabledFeatures = Xcr0;
        if (Max >= 0xD) {
            KeCpuid(0xD, 0, R);
            D->XState.Size = R[1];              // XSAVE area size for the features in XCR0
        }
    } else {
        D->XState.EnabledFeatures = 0x3;        // x87 + SSE, saved by FXSAVE
        D->XState.Size = 512;
    }

    // An invariant TSC (CPUID 0x80000007 EDX[8]) ticks at a constant rate
    // in every power state: user mode may then read it directly for
    // QueryPerformanceCounter, without a system call.
    bool InvariantTsc = false;
    if (MaxExt >= 0x80000007) {
        KeCpuid(0x80000007, 0, R);
        InvariantTsc = R[3] & (1u << 8);
    }
    uint64_t TscHz = HalTscFrequency();
    if (InvariantTsc && TscHz && F[PF_RDTSC_INSTRUCTION_AVAILABLE]) {
        D->QpcFrequency = (int64_t)TscHz;
        D->QpcBypassEnabled = SHARED_GLOBAL_FLAGS_QPC_BYPASS_ENABLED;
    } else {
        D->QpcFrequency = 10000000;             // InterruptTime, in 100 ns units
        D->QpcBypassEnabled = 0;
    }
    D->QpcBias = 0;
    D->QpcShift = 0;
}

void ExInitializeSharedUserData(bool SecureBoot)
{
    ExSecureBootEnabled = SecureBoot;
    KUSER_SHARED_DATA *D = MmInitializeSharedUserData();
    memset(D, 0, sizeof(*D));

    D->TickCountMultiplier = (uint32_t)((1000u / KE_CLOCK_HZ) << 24);   // ms per tick, 8.24
    D->ImageNumberLow = D->ImageNumberHigh = PE_MACHINE_AMD64;
    static const char Root[] = "C:\\ONOOS";
    for (unsigned i = 0; i < sizeof(Root); i++)
        D->NtSystemRoot[i] = (uint16_t)Root[i];

    D->NtMajorVersion = ONOOS_NT_MAJOR_VERSION;
    D->NtMinorVersion = ONOOS_NT_MINOR_VERSION;
    D->NtBuildNumber = ONOOS_NT_BUILD_NUMBER;
    D->NtProductType = ONOOS_NT_PRODUCT_TYPE;
    D->ProductTypeIsValid = 1;
    D->SuiteMask = ONOOS_NT_SUITE_MASK;
    D->NativeProcessorArchitecture = PROCESSOR_ARCHITECTURE_AMD64;
    D->KdDebuggerEnabled = 0;
    D->SafeBootMode = 0;
    uint64_t Pages = MmGetTotalPageCount();
    D->NumberOfPhysicalPages = Pages > UINT32_MAX ? UINT32_MAX : (uint32_t)Pages;
    D->ActiveProcessorCount = KeNumberProcessors;
    D->ActiveGroupCount = 1;
    D->Cookie = (uint32_t)KeGetRandom64();
    ExpDetectProcessorFeatures(D);

    ExpSharedData = D;
    ExUpdateSharedUserTime(KeTickCount);
    KdPrint("ex: KUSER_SHARED_DATA at 0x%llx: NT %u.%u.%u, %u processors, QPC %s at %llu Hz\n",
            (unsigned long long)MM_SHARED_USER_DATA_VA, D->NtMajorVersion, D->NtMinorVersion, D->NtBuildNumber,
            D->ActiveProcessorCount, D->QpcBypassEnabled ? "TSC" : "interrupt time",
            (unsigned long long)D->QpcFrequency);
}

// Clock interrupt, processor 0, every tick (ke/clock.c).
void ExUpdateSharedUserTime(uint64_t Tick)
{
    KUSER_SHARED_DATA *D = ExpSharedData;
    if (!D)
        return;
    uint64_t Interrupt = Tick * KE_100NS_PER_TICK;
    LARGE_INTEGER Now;
    KeQuerySystemTime(&Now);
    ExpWriteSystemTime(&D->InterruptTime, Interrupt);
    ExpWriteSystemTime(&D->SystemTime, (uint64_t)Now.QuadPart);
    // TickCount: High2Time first, then the low half and High1Time in one
    // 64-bit store, so that 64-bit readers (TickCountQuad) see it at once.
    D->TickCount.High2Time = (int32_t)(Tick >> 32);
    __atomic_signal_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&D->TickCountQuad, Tick, __ATOMIC_RELAXED);
    D->TickCountLowDeprecated = (uint32_t)Tick;
}
