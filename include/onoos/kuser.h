// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// KUSER_SHARED_DATA: one page the kernel shares, read-only, with every
// process at the fixed address 0x7FFE0000. NT 10.0 programs and runtimes
// read it directly, without a system call: the tick count, the interrupt
// and system times, the NT version, the processor features. That is also
// why GetTickCount, QueryPerformanceFrequency and IsProcessorFeaturePresent
// cost a few instructions instead of a trip into the kernel.
//
// Only the fields OnoOS fills are named. Their offsets are the documented
// x64 ones (the KUSER_SHARED_DATA structure of the Windows Driver Kit
// reference on Microsoft Learn, and published studies of the structure);
// the static assertions below pin them. Unnamed space is reserved and zero.
//
// The page is never writable from user mode: the view cannot be unmapped or
// re-protected (kernel/mm/userdata.c), and the kernel writes it through its
// own alias (kernel/ex/shareddata.c).

#ifndef ONOOS_KUSER_H
#define ONOOS_KUSER_H

#include <stdint.h>

#define MM_SHARED_USER_DATA_VA 0x7FFE0000ULL

// A 64-bit time that 32-bit readers can read without a lock: the writer
// stores High2Time, then LowPart, then High1Time; a reader reads High1Time,
// LowPart, High2Time and starts again when the two high parts differ.
typedef struct {
    uint32_t LowPart;
    int32_t  High1Time;
    int32_t  High2Time;
} KSYSTEM_TIME;

// IsProcessorFeaturePresent indexes (documented on Microsoft Learn).
#define PF_COMPARE_EXCHANGE_DOUBLE        2
#define PF_MMX_INSTRUCTIONS_AVAILABLE     3
#define PF_XMMI_INSTRUCTIONS_AVAILABLE    6
#define PF_RDTSC_INSTRUCTION_AVAILABLE    8
#define PF_PAE_ENABLED                    9
#define PF_XMMI64_INSTRUCTIONS_AVAILABLE  10
#define PF_SSE_DAZ_MODE_AVAILABLE         11
#define PF_NX_ENABLED                     12
#define PF_SSE3_INSTRUCTIONS_AVAILABLE    13
#define PF_COMPARE_EXCHANGE128            14
#define PF_COMPARE64_EXCHANGE128          15
#define PF_XSAVE_ENABLED                  17
#define PF_SECOND_LEVEL_ADDRESS_TRANSLATION 20
#define PF_RDWRFSGSBASE_AVAILABLE         22
#define PF_FASTFAIL_AVAILABLE             23
#define PF_RDRAND_INSTRUCTION_AVAILABLE   28
#define PF_RDTSCP_INSTRUCTION_AVAILABLE   32
#define PF_RDPID_INSTRUCTION_AVAILABLE    33
#define PF_MONITORX_INSTRUCTION_AVAILABLE 35
#define PF_SSSE3_INSTRUCTIONS_AVAILABLE   36
#define PF_SSE4_1_INSTRUCTIONS_AVAILABLE  37
#define PF_SSE4_2_INSTRUCTIONS_AVAILABLE  38
#define PF_AVX_INSTRUCTIONS_AVAILABLE     39
#define PF_AVX2_INSTRUCTIONS_AVAILABLE    40
#define PF_AVX512F_INSTRUCTIONS_AVAILABLE 41
#define PF_ERMS_AVAILABLE                 42
#define PROCESSOR_FEATURE_MAX             64

// SharedDataFlags / QpcData bits used by OnoOS.
#define SHARED_GLOBAL_FLAGS_QPC_BYPASS_ENABLED 0x01u   // QpcBypassEnabled: user mode reads the TSC

typedef struct {
    uint64_t EnabledFeatures;            // 0x00 XCR0 bits the kernel saves for user threads
    uint64_t EnabledVolatileFeatures;    // 0x08
    uint32_t Size;                       // 0x10 bytes of an XSAVE area for those features
} KUSER_XSTATE_SUMMARY;

typedef struct _KUSER_SHARED_DATA {
    uint32_t     TickCountLowDeprecated;     // 0x000
    uint32_t     TickCountMultiplier;        // 0x004 ms per tick, 8.24 fixed point
    KSYSTEM_TIME InterruptTime;              // 0x008 100 ns since boot
    KSYSTEM_TIME SystemTime;                 // 0x014 100 ns since 1601-01-01 UTC
    KSYSTEM_TIME TimeZoneBias;               // 0x020 UTC - local, 100 ns
    uint16_t     ImageNumberLow;             // 0x02C IMAGE_FILE_MACHINE_AMD64
    uint16_t     ImageNumberHigh;            // 0x02E
    uint16_t     NtSystemRoot[260];          // 0x030 "C:\ONOOS"
    uint8_t      Reserved0[0x260 - 0x238];
    uint32_t     NtBuildNumber;              // 0x260
    uint32_t     NtProductType;              // 0x264 VER_NT_*
    uint8_t      ProductTypeIsValid;         // 0x268
    uint8_t      Reserved1;                  // 0x269
    uint16_t     NativeProcessorArchitecture; // 0x26A PROCESSOR_ARCHITECTURE_AMD64
    uint32_t     NtMajorVersion;             // 0x26C
    uint32_t     NtMinorVersion;             // 0x270
    uint8_t      ProcessorFeatures[PROCESSOR_FEATURE_MAX]; // 0x274 PF_*
    uint8_t      Reserved2[0x2D0 - 0x2B4];
    uint32_t     SuiteMask;                  // 0x2D0
    uint8_t      KdDebuggerEnabled;          // 0x2D4 always 0: OnoOS has no kernel debugger
    uint8_t      MitigationPolicies;         // 0x2D5
    uint8_t      Reserved3[0x2E8 - 0x2D6];
    uint32_t     NumberOfPhysicalPages;      // 0x2E8
    uint8_t      SafeBootMode;               // 0x2EC
    uint8_t      Reserved4[0x300 - 0x2ED];
    int64_t      QpcFrequency;               // 0x300 performance counter ticks per second
    uint8_t      Reserved5[0x320 - 0x308];
    union {                                  // 0x320 clock ticks since boot
        volatile KSYSTEM_TIME TickCount;
        volatile uint64_t TickCountQuad;
    };                                       // (16 bytes with its padding)
    uint32_t     Cookie;                     // 0x330 random per boot (RtlEncodeSystemPointer)
    uint8_t      Reserved6[0x3B8 - 0x334];
    uint64_t     QpcBias;                    // 0x3B8 subtracted from the TSC by user-mode readers
    uint32_t     ActiveProcessorCount;       // 0x3C0
    uint8_t      ActiveGroupCount;           // 0x3C4
    uint8_t      Reserved7;                  // 0x3C5
    uint8_t      QpcBypassEnabled;           // 0x3C6 SHARED_GLOBAL_FLAGS_QPC_BYPASS_ENABLED
    uint8_t      QpcShift;                   // 0x3C7
    uint8_t      Reserved8[0x3D8 - 0x3C8];
    KUSER_XSTATE_SUMMARY XState;             // 0x3D8 (start of XSTATE_CONFIGURATION)
    uint8_t      Reserved9[0x1000 - 0x3F0];
} KUSER_SHARED_DATA;

#define KUSER_OFFSET(F) __builtin_offsetof(KUSER_SHARED_DATA, F)
_Static_assert(KUSER_OFFSET(InterruptTime) == 0x008, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(SystemTime) == 0x014, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(NtSystemRoot) == 0x030, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(NtBuildNumber) == 0x260, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(NativeProcessorArchitecture) == 0x26A, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(NtMajorVersion) == 0x26C, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(NtMinorVersion) == 0x270, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(ProcessorFeatures) == 0x274, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(KdDebuggerEnabled) == 0x2D4, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(NumberOfPhysicalPages) == 0x2E8, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(QpcFrequency) == 0x300, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(TickCountQuad) == 0x320, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(Cookie) == 0x330, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(ActiveProcessorCount) == 0x3C0, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(QpcBypassEnabled) == 0x3C6, "KUSER_SHARED_DATA layout");
_Static_assert(KUSER_OFFSET(XState) == 0x3D8, "KUSER_SHARED_DATA layout");
_Static_assert(sizeof(KUSER_SHARED_DATA) == 0x1000, "KUSER_SHARED_DATA is one page");

// The user-mode view.
#define SharedUserData ((const volatile KUSER_SHARED_DATA *)MM_SHARED_USER_DATA_VA)

// Reads a KSYSTEM_TIME as a 64-bit value (lock-free, see above).
static inline uint64_t KuserReadSystemTime(const volatile KSYSTEM_TIME *T)
{
    for (;;) {
        int32_t High1 = T->High1Time;
        __atomic_signal_fence(__ATOMIC_ACQUIRE);
        uint32_t Low = T->LowPart;
        __atomic_signal_fence(__ATOMIC_ACQUIRE);
        int32_t High2 = T->High2Time;
        if (High1 == High2)
            return ((uint64_t)(uint32_t)High1 << 32) | Low;
        __builtin_ia32_pause();
    }
}

#endif
