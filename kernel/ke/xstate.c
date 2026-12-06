// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Extended processor state: x87, SSE, AVX/AVX2, AVX-512 and AMX registers of
// user threads (docs/LOCAL-AI.md, "CPU path").
//
// Written from the Intel 64 and IA-32 Architectures Software Developer's
// Manual (vol. 1 chapter 13 "Managing State Using the XSAVE Feature Set",
// vol. 3 "Extended Feature Disable") and the AMD64 Architecture Programmer's
// Manual (vol. 2 "XSAVE/XRSTOR").
//
// Design:
//   - XCR0 enables every user component the processor has among x87, SSE,
//     AVX, AVX-512 (opmask, ZMM_Hi256, Hi16_ZMM) and AMX (tile configuration
//     and tile data). MPX (deprecated), PKRU and the supervisor components
//     are never enabled. CET state is switched through its MSRs (cet.c).
//   - Every thread owns an XSAVE image in the standard (non-compacted)
//     format inside its KTHREAD (KI_XSTATE_INLINE_SIZE bytes): x87 to AVX-512
//     and the 64-byte AMX tile configuration. The kernel itself never uses
//     vector registers (except the crypto provider, which saves and
//     restores what it uses), so the registers always hold the current
//     thread's user values and are switched in KiSwitchTo.
//   - AMX tile data is 8 KiB per thread: paid only by threads that use it.
//     IA32_XFD arms a #NM on the first AMX instruction of a thread; the
//     handler moves the thread to a pool block big enough for the tiles
//     and disarms XFD for that thread only. Processors with AMX but without
//     XFD get AMX disabled rather than 11 KiB per thread.
//   - XSAVEOPT (when present) skips components that are still in their
//     initial state or not modified since the last XRSTOR from the same
//     area: a thread that never touched AVX-512 costs no 2 KiB copy.

#include <onoos/ke.h>
#include <onoos/amd64.h>

#define XSTATE_HEADER_OFFSET  512          // XSTATE_BV, XCOMP_BV, reserved
#define XSTATE_LEGACY         (XSTATE_X87 | XSTATE_SSE)
#define XSTATE_SUPPORTED      (XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512 | XSTATE_AMX)

static uint64_t KiXStateEnabled;     // XCR0, 0 without XSAVE (FXSAVE only)
static uint64_t KiXStateInlineMask;  // what every thread saves and restores
static uint64_t KiXfdMask;           // components armed in IA32_XFD (AMX tile data)
static uint32_t KiXStateInlineSize;  // bytes of the image for KiXStateInlineMask
static uint32_t KiXStateFullSize;    // bytes of the image for KiXStateEnabled
static bool KiXSaveOpt;              // XSAVEOPT available

static inline void XSetBv(uint32_t Index, uint64_t Value)
{
    __asm__ volatile("xsetbv" : : "c"(Index), "a"((uint32_t)Value), "d"((uint32_t)(Value >> 32)));
}

static inline uint64_t XGetBv(uint32_t Index)
{
    uint32_t Lo, Hi;
    __asm__ volatile("xgetbv" : "=a"(Lo), "=d"(Hi) : "c"(Index));
    return Lo | ((uint64_t)Hi << 32);
}

static inline void XSave(void *Area, uint64_t Mask)
{
    __asm__ volatile("xsave64 (%0)" : : "r"(Area), "a"((uint32_t)Mask), "d"((uint32_t)(Mask >> 32)) : "memory");
}

static inline void XSaveOpt(void *Area, uint64_t Mask)
{
    __asm__ volatile("xsaveopt64 (%0)" : : "r"(Area), "a"((uint32_t)Mask), "d"((uint32_t)(Mask >> 32))
                     : "memory");
}

static inline void XRstor(const void *Area, uint64_t Mask)
{
    __asm__ volatile("xrstor64 (%0)" : : "r"(Area), "a"((uint32_t)Mask), "d"((uint32_t)(Mask >> 32))
                     : "memory");
}

// End of the last component of Mask in the standard format.
static uint32_t StandardSize(uint64_t Mask)
{
    uint32_t End = 512 + 64;    // legacy region and header
    for (unsigned i = 2; i < 63; i++) {
        if (!(Mask & (1ULL << i)))
            continue;
        uint32_t R[4];
        KeCpuid(0xD, i, R);     // EAX size, EBX offset
        if (R[1] + R[0] > End)
            End = R[1] + R[0];
    }
    return End;
}

// Called by every processor from EnableFeatures (amd64/cpu.c), after CR4 has
// its other bits. The boot processor decides; the others copy it (the
// processors of one system are assumed to be identical, as for CR4).
void KiXStateInitializeProcessor(bool Boot)
{
    if (Boot) {
        uint32_t R[4];
        KeCpuid(1, 0, R);
        if (!(R[2] & (1u << 26))) {     // XSAVE
            KdPrint("ke: no XSAVE: x87/SSE state only (no AVX for applications)\n");
            return;
        }
        KeCpuid(0xD, 0, R);
        uint64_t Mask = (R[0] | ((uint64_t)R[3] << 32)) & XSTATE_SUPPORTED;
        // Components that only make sense together (SDM 13.3: XSETBV
        // faults on a partial AVX-512 or AMX set, or AVX without SSE).
        if ((Mask & XSTATE_LEGACY) != XSTATE_LEGACY)
            return;
        if (!(Mask & XSTATE_AVX))
            Mask &= ~(XSTATE_AVX512 | XSTATE_AMX);
        if ((Mask & XSTATE_AVX512) != XSTATE_AVX512)
            Mask &= ~XSTATE_AVX512;
        if ((Mask & XSTATE_AMX) != XSTATE_AMX)
            Mask &= ~XSTATE_AMX;

        KeCpuid(0xD, 1, R);
        KiXSaveOpt = R[0] & 1u;
        bool Xfd = R[0] & (1u << 4);
        if (Mask & XSTATE_AMX) {
            uint32_t T[4];
            KeCpuid(0xD, 18, T);
            if (Xfd && (T[2] & (1u << 2)))
                KiXfdMask = XSTATE_TILEDATA;
            else
                Mask &= ~XSTATE_AMX;    // every thread would pay 8 KiB of tiles
        }

        uint64_t Inline = Mask & ~KiXfdMask;
        uint32_t Size = StandardSize(Inline);
        if (Size > KI_XSTATE_INLINE_SIZE) {
            // Unknown layout: keep what fits (AVX is always at 576).
            KdPrint("ke: XSAVE layout needs %u bytes, more than %u: AVX-512 and AMX disabled\n", Size,
                    KI_XSTATE_INLINE_SIZE);
            Mask &= ~(XSTATE_AVX512 | XSTATE_AMX);
            KiXfdMask = 0;
            Inline = Mask;
            Size = StandardSize(Inline);
        }
        KiXStateEnabled = Mask;
        KiXStateInlineMask = Inline;
        KiXStateInlineSize = Size;
        KiXStateFullSize = StandardSize(Mask);
    }
    if (!KiXStateEnabled)
        return;
    KeWriteCr4(KeReadCr4() | CR4_OSXSAVE);
    XSetBv(0, KiXStateEnabled);
    if (KiXfdMask) {
        KeWriteMsr(MSR_XFD, KiXfdMask);
        KeWriteMsr(MSR_XFD_ERR, 0);
    }
    if (Boot)
        KdPrint("ke: XSAVE%s: XCR0 %llx (%s%s%s), %u-byte thread state%s\n", KiXSaveOpt ? "OPT" : "",
                (unsigned long long)KiXStateEnabled, KiXStateEnabled & XSTATE_AVX ? "AVX" : "SSE",
                KiXStateEnabled & XSTATE_AVX512 ? ", AVX-512" : "", KiXStateEnabled & XSTATE_AMX ? ", AMX" : "",
                KiXStateInlineSize, KiXfdMask ? ", AMX tiles on first use" : "");
}

// Initial user state: x87 and SSE exceptions masked, every other component
// in its initial state (XSTATE_BV = 0 in the zeroed header).
void KiXStateInitializeThread(KTHREAD *Thread)
{
    uint8_t *Area = (uint8_t *)(((uintptr_t)Thread->XStateBuffer + 63) & ~(uintptr_t)63);
    memset(Area, 0, KI_XSTATE_INLINE_SIZE);
    *(uint16_t *)&Area[0] = 0x037F;     // FCW
    *(uint32_t *)&Area[24] = 0x1F80;    // MXCSR (loaded by XRSTOR even when SSE is initial)
    Thread->XStateArea = Area;
    Thread->XStateMask = KiXStateInlineMask;
    Thread->XStateExtended = NULL;
}

// The pool block of a thread that used AMX. Called once the thread can no
// longer run (KiAfterSwitch for a terminated thread, KeDeleteThread).
void KiXStateReleaseThread(KTHREAD *Thread)
{
    void *Block = Thread->XStateExtended;
    if (!Block)
        return;
    Thread->XStateExtended = NULL;
    Thread->XStateArea = (uint8_t *)(((uintptr_t)Thread->XStateBuffer + 63) & ~(uintptr_t)63);
    Thread->XStateMask = KiXStateInlineMask;
    ExFreePoolWithTag(Block, POOL_TAG('X', 's', 't', 'a'));
}

// Called by KiSwitchTo with interrupts disabled. IA32_XFD on a processor is
// armed exactly when its current thread has no AMX area.
void KiXStateSwitch(KTHREAD *Old, KTHREAD *New)
{
    if (!KiXStateEnabled) {
        __asm__ volatile("fxsave64 (%0)" : : "r"(Old->XStateArea) : "memory");
        __asm__ volatile("fxrstor64 (%0)" : : "r"(New->XStateArea) : "memory");
        return;
    }
    if (KiXSaveOpt)
        XSaveOpt(Old->XStateArea, Old->XStateMask);
    else
        XSave(Old->XStateArea, Old->XStateMask);
    if (KiXfdMask && (Old->XStateExtended == NULL) != (New->XStateExtended == NULL))
        KeWriteMsr(MSR_XFD, New->XStateExtended ? 0 : KiXfdMask);
    XRstor(New->XStateArea, New->XStateMask);
}

// #NM from user mode, interrupts disabled. With CR0.TS always clear, the
// only source is IA32_XFD: the thread's first AMX instruction. Returns true
// when the thread can retry it.
bool KiXStateDeviceNotAvailable(void)
{
    if (!KiXfdMask)
        return false;
    uint64_t Error = KeReadMsr(MSR_XFD_ERR);
    if (!(Error & KiXfdMask))
        return false;
    KeWriteMsr(MSR_XFD_ERR, 0);
    KTHREAD *Thread = KeGetCurrentThread();
    if (Thread->XStateExtended)
        return false;       // XFD should not be armed for this thread

    KeEnableInterrupts();
    void *Block = ExAllocatePoolZero(KiXStateFullSize + 64, POOL_TAG('X', 's', 't', 'a'));
    KeDisableInterrupts();
    if (!Block)
        return false;       // reported as an unhandled exception

    // The registers hold the thread's state (a switch in between saved and
    // restored them): copy it with a plain XSAVE (the new area has never
    // been the target of an XRSTOR), then load the tiles in their initial
    // state (XSTATE_BV bits 17 and 18 are zero in the new header).
    uint8_t *Area = (uint8_t *)(((uintptr_t)Block + 63) & ~(uintptr_t)63);
    XSave(Area, Thread->XStateMask);
    Thread->XStateExtended = Block;
    Thread->XStateArea = Area;
    Thread->XStateMask = KiXStateEnabled;
    KeWriteMsr(MSR_XFD, 0);
    XRstor(Area, KiXStateEnabled);
    return true;
}

// ---------------------------------------------------------------------------
// Boot self-test: two threads on one processor fill the vector registers
// with their own pattern and check it survives preemption.
// ---------------------------------------------------------------------------

static volatile bool KiXTestStop;
static volatile uint32_t KiXTestErrors;
static volatile uint64_t KiXTestRounds[2];
static uint8_t __attribute__((aligned(64))) KiXTestIn[2][32 * 64];
static uint8_t __attribute__((aligned(64))) KiXTestOut[2][32 * 64];
static uint8_t __attribute__((aligned(64))) KiXTestMaskIn[2][8 * 8];
static uint8_t __attribute__((aligned(64))) KiXTestMaskOut[2][8 * 8];

#define YMM_LOAD(n)  "vmovdqu " #n "*32(%0), %%ymm" #n "\n"
#define YMM_STORE(n) "vmovdqu %%ymm" #n ", " #n "*32(%0)\n"
#define ZMM_LOAD(n)  "vmovdqu64 " #n "*64(%0), %%zmm" #n "\n"
#define ZMM_STORE(n) "vmovdqu64 %%zmm" #n ", " #n "*64(%0)\n"
#define K_LOAD(n)    "kmovq " #n "*8(%0), %%k" #n "\n"
#define K_STORE(n)   "kmovq %%k" #n ", " #n "*8(%0)\n"
#define X16(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15)
#define X32(M) X16(M) M(16) M(17) M(18) M(19) M(20) M(21) M(22) M(23) M(24) M(25) M(26) M(27) M(28) \
               M(29) M(30) M(31)
#define X8(M)  M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7)

static void LoadVectors(int Index, bool Avx512)
{
    if (Avx512) {
        __asm__ volatile(X32(ZMM_LOAD) : : "r"(KiXTestIn[Index]) : "memory");
        __asm__ volatile(X8(K_LOAD) : : "r"(KiXTestMaskIn[Index]) : "memory");
    } else {
        __asm__ volatile(X16(YMM_LOAD) : : "r"(KiXTestIn[Index]) : "memory");
    }
}

static void StoreVectors(int Index, bool Avx512)
{
    if (Avx512) {
        __asm__ volatile(X32(ZMM_STORE) : : "r"(KiXTestOut[Index]) : "memory");
        __asm__ volatile(X8(K_STORE) : : "r"(KiXTestMaskOut[Index]) : "memory");
    } else {
        __asm__ volatile(X16(YMM_STORE) : : "r"(KiXTestOut[Index]) : "memory");
    }
}

static void VectorThread(void *Context)
{
    int Index = (int)(uintptr_t)Context & 1;
    bool Avx512 = (uintptr_t)Context & 2;
    size_t Bytes = Avx512 ? 32 * 64 : 16 * 32;
    LoadVectors(Index, Avx512);
    while (!KiXTestStop) {
        for (volatile int Spin = 0; Spin < 2000; Spin++)
            ;
        StoreVectors(Index, Avx512);
        if (memcmp(KiXTestOut[Index], KiXTestIn[Index], Bytes) != 0 ||
            (Avx512 && memcmp(KiXTestMaskOut[Index], KiXTestMaskIn[Index], sizeof(KiXTestMaskIn[0])) != 0)) {
            __atomic_add_fetch(&KiXTestErrors, 1, __ATOMIC_RELAXED);
            LoadVectors(Index, Avx512);
        }
        KiXTestRounds[Index]++;
    }
    // Leave nothing behind in the registers for the next user of the thread
    // slot (the area dies with the thread anyway).
    __asm__ volatile("vzeroall");
}

static void RunVectorTest(bool Avx512, void (*Check)(bool, const char *), const char *What)
{
    for (int t = 0; t < 2; t++) {
        for (unsigned i = 0; i < sizeof(KiXTestIn[t]); i++)
            KiXTestIn[t][i] = (uint8_t)(i * 7 + t * 0x5B + 1);
        for (unsigned i = 0; i < sizeof(KiXTestMaskIn[t]); i++)
            KiXTestMaskIn[t][i] = (uint8_t)(i * 13 + t * 0x3C + 2);
    }
    KiXTestStop = false;
    KiXTestErrors = 0;
    KiXTestRounds[0] = KiXTestRounds[1] = 0;
    KTHREAD *T[2] = { NULL, NULL };
    bool Created = true;
    for (int t = 0; t < 2 && Created; t++) {
        T[t] = ExAllocatePoolZero(sizeof(KTHREAD), POOL_TAG('T', 'h', 'r', 'd'));
        Created = T[t] && NT_SUCCESS(KeInitializeThread(T[t], NULL, VectorThread,
                                                         (void *)(uintptr_t)(t | (Avx512 ? 2 : 0)),
                                                         KE_SYSTEM_THREAD_PRIORITY, "xstate-test"));
        if (Created) {
            // Same processor as each other: they must take turns.
            T[t]->Affinity = T[t]->UserAffinity = KeGetPcr()->SetMember;
        }
    }
    Check(Created, "xstate: test threads created");
    if (!Created)
        return;
    uint64_t Switches = T[0]->ContextSwitches + T[1]->ContextSwitches;
    KeReadyThread(T[0]);
    KeReadyThread(T[1]);
    LARGE_INTEGER Wait = { .QuadPart = -300 * 10000LL };    // 300 ms: several quanta each
    KeDelayExecutionThread(KernelMode, false, &Wait);
    KiXTestStop = true;
    for (int t = 0; t < 2; t++) {
        KeWaitForSingleObject(T[t], Executive, KernelMode, false, NULL);
        Switches = T[t]->ContextSwitches + Switches;
        KeDeleteThread(T[t]);      // frees the KTHREAD too
    }
    KdPrint("xstate: %s test: %llu and %llu rounds, %llu switches, %u errors\n", Avx512 ? "AVX-512" : "AVX",
            (unsigned long long)KiXTestRounds[0], (unsigned long long)KiXTestRounds[1],
            (unsigned long long)Switches, KiXTestErrors);
    Check(KiXTestErrors == 0 && KiXTestRounds[0] && KiXTestRounds[1], What);
}

void KiXStateSelfTest(void (*Check)(bool Ok, const char *What))
{
    uint32_t R[4];
    KeCpuid(1, 0, R);
    bool HasXSave = R[2] & (1u << 26);
    Check(!HasXSave || ((KeReadCr4() & CR4_OSXSAVE) && XGetBv(0) == KiXStateEnabled),
          "xstate: CR4.OSXSAVE set and XCR0 as configured");
    if (HasXSave) {
        KeCpuid(1, 0, R);
        Check((R[2] & (1u << 27)) != 0, "xstate: CPUID reports OSXSAVE to software");
    }
    Check(KiXStateInlineSize <= KI_XSTATE_INLINE_SIZE, "xstate: thread state fits in the KTHREAD");
    if (KiXfdMask)
        Check(KeReadMsr(MSR_XFD) == KiXfdMask, "xstate: AMX tile data armed in IA32_XFD");
    if (KiXStateEnabled & XSTATE_AVX)
        RunVectorTest(false, Check, "xstate: YMM registers kept across preemption");
    if (KiXStateEnabled & XSTATE_AVX512)
        RunVectorTest(true, Check, "xstate: ZMM and opmask registers kept across preemption");
}
