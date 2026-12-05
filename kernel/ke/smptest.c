// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot self-tests for multiprocessor support (IPIs, parallel threads,
// affinity, spin locks under contention, TLB shootdown, targeted DPCs), APCs
// and priority boosts. Run in the initialisation thread at PASSIVE_LEVEL
// after the application processors have started. The multiprocessor tests
// also run with one processor, where they check the degenerate cases.

#include <onoos/ke.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>

void KiSelfTestCheck(bool Ok, const char *What);
#define Check KiSelfTestCheck

static LARGE_INTEGER Ms(int64_t Milliseconds)
{
    LARGE_INTEGER L;
    L.QuadPart = -Milliseconds * 10000;
    return L;
}

// Creates a kernel thread restricted to Affinity before it first runs.
static KTHREAD *StartThread(KSTART_ROUTINE Routine, void *Context, KPRIORITY Priority, const char *Name,
                            KAFFINITY Affinity)
{
    KTHREAD *T = ExAllocatePoolZero(sizeof(KTHREAD), POOL_TAG('T', 'e', 's', 't'));
    if (!T || !NT_SUCCESS(KeInitializeThread(T, NULL, Routine, Context, Priority, Name)))
        KeBugCheck(KE_STOP_SELF_TEST_FAILED, (uint64_t)"smp: create a test thread", 0, 0, 0);
    T->Affinity = T->UserAffinity = Affinity;
    KeReadyThread(T);
    return T;
}

static void JoinThread(KTHREAD *T)
{
    KeWaitForSingleObject(T, Executive, KernelMode, false, NULL);
    KeDeleteThread(T);      // not AutoDelete: frees the KTHREAD
}

static uint64_t Now(void) { return KeQueryInterruptTime(); }

// --- IPIs ----------------------------------------------------------------------

static volatile uint32_t IpiRuns;
static volatile KAFFINITY IpiSeen;

static void CountIpi(void *Context)
{
    __atomic_add_fetch(&IpiRuns, 1, __ATOMIC_SEQ_CST);
    __atomic_or_fetch(&IpiSeen, KeGetPcr()->SetMember, __ATOMIC_SEQ_CST);
    if (KeAreInterruptsEnabled() || KeGetCurrentIrql() < DISPATCH_LEVEL)
        __atomic_add_fetch(&IpiRuns, 1000, __ATOMIC_SEQ_CST);   // wrong context
}

static void TestIpi(void)
{
    uint32_t N = KeNumberProcessors;
    KdPrint("  (%u processor(s) running, set %llx)\n", N, (unsigned long long)KeActiveProcessors);
    Check(N >= 1 && (uint32_t)__builtin_popcountll(KeActiveProcessors) == N &&
          (KeActiveProcessors & 1), "smp: processor count matches the active set");
    bool PcrsOk = true;
    for (uint32_t i = 0; i < N; i++) {
        KPCR *Pcr = KiProcessorBlock[i];
        PcrsOk &= Pcr && Pcr->Number == i && Pcr->Self == Pcr && Pcr->IdleThread &&
                  (i == 0 || Pcr->Started) && Pcr->Gdt && Pcr->Tss;
        for (uint32_t j = 0; j < i && PcrsOk; j++)
            PcrsOk &= KiProcessorBlock[j]->ApicId != Pcr->ApicId && KiProcessorBlock[j]->Tss != Pcr->Tss;
    }
    Check(PcrsOk, "smp: each processor has its own KPCR, TSS, GDT, APIC id and idle thread");

    for (int Round = 0; Round < 20; Round++) {
        IpiRuns = 0;
        IpiSeen = 0;
        KeIpiGenericCall(KeActiveProcessors, CountIpi, NULL);
        if (IpiRuns != N || IpiSeen != KeActiveProcessors)
            break;
    }
    Check(IpiRuns == N && IpiSeen == KeActiveProcessors,
          "smp: KeIpiGenericCall runs on every processor at IPI level, 20 rounds");
}

// --- Parallel execution and affinity --------------------------------------------

static volatile uint32_t Arrived;
static volatile KAFFINITY RanOn;

static void BarrierThread(void *Context)
{
    uint32_t N = (uint32_t)(uintptr_t)Context;
    __atomic_add_fetch(&Arrived, 1, __ATOMIC_SEQ_CST);
    // Only passes if all N threads run at the same time.
    uint64_t Deadline = Now() + 3000 * 10000ULL;
    while (__atomic_load_n(&Arrived, __ATOMIC_SEQ_CST) < N && Now() < Deadline)
        KePause();
    __atomic_or_fetch(&RanOn, KeGetPcr()->SetMember, __ATOMIC_SEQ_CST);
}

static void TestParallel(void)
{
    uint32_t N = KeNumberProcessors;
    KTHREAD *T[MAXIMUM_PROCESSORS];
    Arrived = 0;
    RanOn = 0;
    // One thread per processor, above this thread's priority so they all run.
    for (uint32_t i = 0; i < N; i++)
        T[i] = StartThread(BarrierThread, (void *)(uintptr_t)N, 9, "Barrier", ~(KAFFINITY)0);
    for (uint32_t i = 0; i < N; i++)
        JoinThread(T[i]);
    KdPrint("  (%u threads met at a spinning barrier on processors %llx)\n", Arrived,
            (unsigned long long)RanOn);
    Check(Arrived == N && (N == 1 || RanOn == KeActiveProcessors),
          "smp: one thread per processor, all running at the same time");

    bool Ok = true;
    for (uint32_t i = 0; i < N && Ok; i++) {
        KeSetSystemAffinityThread(AFFINITY_MASK(i));
        Ok = KeGetCurrentProcessorNumber() == i;
        LARGE_INTEGER D = Ms(1);
        KeDelayExecutionThread(KernelMode, false, &D);         // and stays there after a wait
        Ok &= KeGetCurrentProcessorNumber() == i;
    }
    KeRevertToUserAffinityThread();
    Check(Ok && KeGetCurrentThread()->Affinity == ~(KAFFINITY)0,
          "smp: KeSetSystemAffinityThread moves the thread to each processor in turn");
}

// --- Spin locks and interlocked operations under contention ----------------------

static KSPIN_LOCK CounterLock;
static volatile uint64_t LockedCounter, AtomicCounter;
static volatile uint32_t LockHolders, MaxHolders;

#define LOCK_ROUNDS 20000

static void LockWorker(void *Context)
{
    for (int i = 0; i < LOCK_ROUNDS; i++) {
        KIRQL Old;
        KeAcquireSpinLock(&CounterLock, &Old);
        uint32_t H = ++LockHolders;
        if (H > MaxHolders)
            MaxHolders = H;
        uint64_t V = LockedCounter;
        KePause();
        LockedCounter = V + 1;
        LockHolders--;
        KeReleaseSpinLock(&CounterLock, Old);
        __atomic_add_fetch(&AtomicCounter, 1, __ATOMIC_SEQ_CST);
    }
}

static void TestSpinLocks(void)
{
    uint32_t N = KeNumberProcessors < 4 ? 4 : KeNumberProcessors;
    if (N > 8)
        N = 8;
    KeInitializeSpinLock(&CounterLock);
    LockedCounter = AtomicCounter = 0;
    LockHolders = MaxHolders = 0;
    KTHREAD *T[8];
    for (uint32_t i = 0; i < N; i++)
        T[i] = StartThread(LockWorker, NULL, KE_SYSTEM_THREAD_PRIORITY, "Lock", ~(KAFFINITY)0);
    for (uint32_t i = 0; i < N; i++)
        JoinThread(T[i]);
    Check(LockedCounter == (uint64_t)N * LOCK_ROUNDS && AtomicCounter == (uint64_t)N * LOCK_ROUNDS &&
          MaxHolders == 1, "smp: spin lock mutual exclusion and atomic increments under contention");
}

// --- TLB shootdown ----------------------------------------------------------------

static volatile uint32_t *SharedVa;
static volatile uint32_t ReadBefore, ReadAfter;
static KEVENT ReaderReady, RemapDone;

static void TlbReader(void *Context)
{
    ReadBefore = *SharedVa;              // caches the translation on this processor
    KeSetEvent(&ReaderReady, 0, false);
    KeWaitForSingleObject(&RemapDone, Executive, KernelMode, false, NULL);
    ReadAfter = *SharedVa;               // must see the new page
}

static void TestTlbShootdown(void)
{
    uint64_t PaA = MmAllocatePhysicalPages(1), PaB = MmAllocatePhysicalPages(1);
    *(volatile uint32_t *)MmPhysToVirt(PaA) = 0xAAAA0001;
    *(volatile uint32_t *)MmPhysToVirt(PaB) = 0xBBBB0002;
    uint8_t *Va = MmAllocateSystemVa(1);
    MiMapPage(0, (uint64_t)Va, PaA, PTE_WRITE | PTE_NX);
    SharedVa = (volatile uint32_t *)Va;
    KeInitializeEvent(&ReaderReady, NotificationEvent, false);
    KeInitializeEvent(&RemapDone, NotificationEvent, false);

    uint32_t Other = KeNumberProcessors > 1 ? 1 : 0;
    KTHREAD *T = StartThread(TlbReader, NULL, KE_SYSTEM_THREAD_PRIORITY, "TlbRead", AFFINITY_MASK(Other));
    KeWaitForSingleObject(&ReaderReady, Executive, KernelMode, false, NULL);
    MiMapPage(0, (uint64_t)Va, PaB, PTE_WRITE | PTE_NX);       // shoots the old translation down
    KeSetEvent(&RemapDone, 0, false);
    JoinThread(T);
    Check(ReadBefore == 0xAAAA0001 && ReadAfter == 0xBBBB0002,
          "smp: remapping a kernel page is seen by another processor (TLB shootdown)");

    MiUnmapPage(0, (uint64_t)Va);
    MmFreeSystemVa(Va, 1);
    MmFreePhysicalPages(PaA, 1);
    MmFreePhysicalPages(PaB, 1);
}

// --- Targeted DPCs ------------------------------------------------------------------

static volatile int32_t DpcProcessor = -1;
static volatile KIRQL DpcIrql;
static KEVENT DpcDone;

static void TargetedDpc(KDPC *Dpc, void *Context, void *A1, void *A2)
{
    DpcProcessor = (int32_t)KeGetCurrentProcessorNumber();
    DpcIrql = KeGetCurrentIrql();
    KeSetEvent(&DpcDone, 0, false);
}

static void TestTargetedDpc(void)
{
    uint32_t Target = KeNumberProcessors - 1;
    KDPC Dpc;
    KeInitializeDpc(&Dpc, TargetedDpc, NULL);
    KeSetTargetProcessorDpc(&Dpc, Target);
    KeInitializeEvent(&DpcDone, NotificationEvent, false);
    bool Queued = KeInsertQueueDpc(&Dpc, NULL, NULL);
    LARGE_INTEGER Timeout = Ms(1000);
    NTSTATUS S = KeWaitForSingleObject(&DpcDone, Executive, KernelMode, false, &Timeout);
    Check(Queued && S == STATUS_WAIT_0 && DpcProcessor == (int32_t)Target && DpcIrql == DISPATCH_LEVEL,
          "smp: a DPC targeted at the last processor runs there at DISPATCH_LEVEL");
}

// --- APCs -----------------------------------------------------------------------------

static volatile int KernelRuns, NormalRuns;
static volatile KIRQL KernelIrql, NormalIrql;
static KTHREAD *volatile RanIn;

static void ApcKernelRoutine(KAPC *Apc, KNORMAL_ROUTINE *Normal, void **Context, void **A1, void **A2)
{
    KernelRuns++;
    KernelIrql = KeGetCurrentIrql();
    RanIn = KeGetCurrentThread();
}

static void ApcNormalRoutine(void *Context, void *A1, void *A2)
{
    NormalRuns += (int)(uintptr_t)Context + (int)(uintptr_t)A1 + (int)(uintptr_t)A2;
    NormalIrql = KeGetCurrentIrql();
    RanIn = KeGetCurrentThread();
}

static void TestApcToSelf(void)
{
    KTHREAD *Self = KeGetCurrentThread();
    KAPC Apc;

    // Special kernel APC: held back at DISPATCH_LEVEL, runs at APC_LEVEL
    // as soon as the IRQL drops.
    KernelRuns = 0;
    KeInitializeApc(&Apc, Self, ApcKernelRoutine, NULL, NULL, KernelMode, NULL);
    KIRQL Old;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    bool Inserted = KeInsertQueueApc(&Apc, NULL, NULL, 0);
    bool Deferred = KernelRuns == 0;
    KeLowerIrql(Old);
    Check(Inserted && Deferred && KernelRuns == 1 && KernelIrql == APC_LEVEL && RanIn == Self,
          "apc: special kernel APC runs at APC_LEVEL when the IRQL drops");

    // Normal kernel APC: kernel routine at APC_LEVEL, normal routine at
    // PASSIVE_LEVEL; held back inside a critical region.
    KernelRuns = NormalRuns = 0;
    KeInitializeApc(&Apc, Self, ApcKernelRoutine, NULL, ApcNormalRoutine, KernelMode, (void *)1);
    KeEnterCriticalRegion();
    KeInsertQueueApc(&Apc, (void *)2, (void *)3, 0);
    bool HeldBack = NormalRuns == 0 && KernelRuns == 0 && KeAreApcsDisabled();
    KeLeaveCriticalRegion();
    Check(HeldBack && KernelRuns == 1 && NormalRuns == 6 && NormalIrql == PASSIVE_LEVEL,
          "apc: normal kernel APC waits for the end of a critical region, runs at PASSIVE_LEVEL");

    // Guarded region: even special APCs wait.
    KernelRuns = 0;
    KeInitializeApc(&Apc, Self, ApcKernelRoutine, NULL, NULL, KernelMode, NULL);
    KeEnterGuardedRegion();
    KeInsertQueueApc(&Apc, NULL, NULL, 0);
    bool Guarded = KernelRuns == 0 && !KeInsertQueueApc(&Apc, NULL, NULL, 0);   // already queued
    KeLeaveGuardedRegion();
    Check(Guarded && KernelRuns == 1, "apc: guarded region holds back special APCs; double insert refused");

    // Removal before delivery.
    KernelRuns = 0;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    KeInsertQueueApc(&Apc, NULL, NULL, 0);
    bool Removed = KeRemoveQueueApc(&Apc);
    KeLowerIrql(Old);
    Check(Removed && KernelRuns == 0, "apc: a queued APC can be removed before it runs");
}

static KEVENT WaiterEvent;
static volatile NTSTATUS WaiterStatus;
static volatile KPRIORITY WokenPriority;

static void Waiter(void *Context)
{
    WaiterStatus = KeWaitForSingleObject(&WaiterEvent, Executive, KernelMode, false, NULL);
    WokenPriority = KeGetCurrentThread()->Priority;
}

static volatile bool StopSpinner;
static volatile uint64_t SpinnerLoops;

static void Spinner(void *Context)
{
    while (!StopSpinner)
        SpinnerLoops++;
}

static void TestApcToOtherThreads(void)
{
    // A thread blocked in a non-alertable kernel wait runs a kernel APC,
    // then goes back to its wait, invisible to it.
    KeInitializeEvent(&WaiterEvent, SynchronizationEvent, false);
    WaiterStatus = STATUS_PENDING;
    KTHREAD *W = StartThread(Waiter, NULL, KE_SYSTEM_THREAD_PRIORITY, "ApcWait", ~(KAFFINITY)0);
    LARGE_INTEGER D = Ms(20);
    KeDelayExecutionThread(KernelMode, false, &D);
    Check(W->State == Waiting, "apc: test thread is blocked in its wait");

    KAPC Apc;
    KernelRuns = NormalRuns = 0;
    RanIn = NULL;
    KeInitializeApc(&Apc, W, ApcKernelRoutine, NULL, ApcNormalRoutine, KernelMode, (void *)4);
    KeInsertQueueApc(&Apc, NULL, NULL, 0);
    uint64_t Deadline = Now() + 1000 * 10000ULL;
    while (NormalRuns == 0 && Now() < Deadline)
        KeDelayExecutionThread(KernelMode, false, &(LARGE_INTEGER){ .QuadPart = -10000 });
    KeDelayExecutionThread(KernelMode, false, &D);
    Check(NormalRuns == 4 && KernelRuns == 1 && RanIn == W && W->State == Waiting &&
          WaiterStatus == STATUS_PENDING,
          "apc: kernel APC runs inside another thread's wait, which then resumes");

    // Priority boost: the wait is satisfied with an increment.
    KeSetEvent(&WaiterEvent, 3, false);
    JoinThread(W);
    Check(WaiterStatus == STATUS_WAIT_0 && WokenPriority == KE_SYSTEM_THREAD_PRIORITY + 3,
          "boost: a satisfied wait lifts the thread by the increment above its base priority");

    // A thread spinning on another processor (or preempted here) gets the
    // APC through an IPI or when it next runs.
    StopSpinner = false;
    SpinnerLoops = 0;
    KAFFINITY Where = KeNumberProcessors > 1 ? AFFINITY_MASK(KeNumberProcessors - 1) : ~(KAFFINITY)0;
    KTHREAD *S = StartThread(Spinner, NULL, KE_SYSTEM_THREAD_PRIORITY, "ApcSpin", Where);
    while (SpinnerLoops == 0)
        KeYieldExecution();
    NormalRuns = 0;
    RanIn = NULL;
    KeInitializeApc(&Apc, S, ApcKernelRoutine, NULL, ApcNormalRoutine, KernelMode, (void *)5);
    KeInsertQueueApc(&Apc, NULL, NULL, 0);
    Deadline = Now() + 1000 * 10000ULL;
    while (NormalRuns == 0 && Now() < Deadline)
        KeDelayExecutionThread(KernelMode, false, &(LARGE_INTEGER){ .QuadPart = -10000 });
    StopSpinner = true;
    JoinThread(S);
    Check(NormalRuns == 5 && RanIn == S, "apc: kernel APC interrupts a running thread (IPI on SMP)");

    // Alerts end an alertable wait.
    KeInitializeEvent(&WaiterEvent, SynchronizationEvent, false);
    W = StartThread(Waiter, NULL, KE_SYSTEM_THREAD_PRIORITY, "AlertWait", ~(KAFFINITY)0);
    KeDelayExecutionThread(KernelMode, false, &D);
    bool WasWaiting = W->State == Waiting;
    KeAlertThread(W, KernelMode);   // not alertable: only marks it alerted
    KeDelayExecutionThread(KernelMode, false, &D);
    bool StillWaiting = W->State == Waiting && W->Alerted;
    KeSetEvent(&WaiterEvent, 0, false);
    JoinThread(W);
    Check(WasWaiting && StillWaiting && WaiterStatus == STATUS_WAIT_0,
          "alert: a non-alertable wait is not interrupted by KeAlertThread");
}

// --- Cross-processor wake-ups ------------------------------------------------------

static KEVENT Ping, Pong;

static void PingPong(void *Context)
{
    for (int i = 0; i < 200; i++) {
        KeWaitForSingleObject(&Ping, Executive, KernelMode, false, NULL);
        KeSetEvent(&Pong, 0, false);
    }
}

static void TestCrossProcessorWakeups(void)
{
    KeInitializeEvent(&Ping, SynchronizationEvent, false);
    KeInitializeEvent(&Pong, SynchronizationEvent, false);
    uint32_t Other = KeNumberProcessors - 1;
    KeSetSystemAffinityThread(AFFINITY_MASK(0));
    KTHREAD *T = StartThread(PingPong, NULL, KE_SYSTEM_THREAD_PRIORITY, "PingPong", AFFINITY_MASK(Other));
    bool Ok = true;
    uint64_t T0 = Now();
    for (int i = 0; i < 200 && Ok; i++) {
        KeSetEvent(&Ping, 0, false);
        LARGE_INTEGER Timeout = Ms(1000);
        Ok = KeWaitForSingleObject(&Pong, Executive, KernelMode, false, &Timeout) == STATUS_WAIT_0;
    }
    uint64_t Elapsed = (Now() - T0) / 10000;
    JoinThread(T);
    KeRevertToUserAffinityThread();
    KdPrint("  (200 round trips between processors 0 and %u in %llu ms)\n", Other, Elapsed);
    Check(Ok, "smp: 200 event round trips between two processors");
}

void KiRunMultiprocessorSelfTests(void)
{
    TestIpi();
    TestParallel();
    TestSpinLocks();
    TestTlbShootdown();
    TestTargetedDpc();
    TestCrossProcessorWakeups();
    TestApcToSelf();
    TestApcToOtherThreads();
}
