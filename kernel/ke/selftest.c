// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot self-tests for threads, the scheduler and dispatcher objects. Run in
// the initialisation thread at PASSIVE_LEVEL with interrupts enabled.

#include <onoos/ke.h>
#include <onoos/amd64.h>

void KiSelfTestCheck(bool Ok, const char *What);
#define Check KiSelfTestCheck

static LARGE_INTEGER Ms(int64_t Milliseconds)
{
    LARGE_INTEGER L;
    L.QuadPart = -Milliseconds * 10000;
    return L;
}

// --- Round robin between equal priorities --------------------------------

static volatile bool StopSpinning;
static volatile uint64_t SpinCount[2];

static void Spinner(void *Context)
{
    int Index = (int)(uintptr_t)Context;
    while (!StopSpinning)
        SpinCount[Index]++;
}

static void TestRoundRobin(void)
{
    KTHREAD *A = NULL, *B = NULL;
    StopSpinning = false;
    SpinCount[0] = SpinCount[1] = 0;
    Check(NT_SUCCESS(KeCreateSystemThread(Spinner, (void *)0, KE_SYSTEM_THREAD_PRIORITY, "SpinA", &A)) &&
          NT_SUCCESS(KeCreateSystemThread(Spinner, (void *)1, KE_SYSTEM_THREAD_PRIORITY, "SpinB", &B)),
          "threads: create two kernel threads");

    LARGE_INTEGER Delay = Ms(120);
    uint64_t T0 = KeQueryInterruptTime();
    NTSTATUS S = KeDelayExecutionThread(KernelMode, false, &Delay);
    uint64_t Slept = (KeQueryInterruptTime() - T0) / 10000;
    StopSpinning = true;

    void *Objects[2] = { A, B };
    NTSTATUS W = KeWaitForMultipleObjects(2, Objects, WaitAll, Executive, KernelMode, false, NULL, NULL);
    KdPrint("  (slept %llu ms; spinners %llu / %llu iterations, %llu / %llu switches)\n", Slept,
            SpinCount[0], SpinCount[1], A->ContextSwitches, B->ContextSwitches);
    Check(S == STATUS_SUCCESS && Slept >= 120, "sched: KeDelayExecutionThread sleeps at least the interval");
    Check(SpinCount[0] && SpinCount[1] && A->ContextSwitches >= 2 && B->ContextSwitches >= 2,
          "sched: equal-priority threads share the CPU by quantum (preemptive round robin)");
    Check(W == STATUS_WAIT_0 && A->State == Terminated && B->State == Terminated,
          "sched: WaitAll on two threads returns when both have terminated");
    KeDeleteThread(A);
    KeDeleteThread(B);
}

// --- Priority preemption ----------------------------------------------------

static volatile int HighRan;

static void HighPriorityThread(void *Context)
{
    HighRan = 1;
}

static void TestPreemption(void)
{
    HighRan = 0;
    KeCreateSystemThread(HighPriorityThread, NULL, 12, "High", NULL);
    // The self-IPI is delivered as soon as the IRQL drops; allow the APIC a
    // few cycles on real hardware.
    for (int i = 0; i < 1000 && !HighRan; i++)
        KePause();
    Check(HighRan == 1, "sched: a higher-priority thread preempts its creator at once");
}

// --- Events, semaphores, timeouts -----------------------------------------

static KEVENT PingEvent, PongEvent;
static volatile int PingPongRounds;

static void PongThread(void *Context)
{
    for (int i = 0; i < 50; i++) {
        KeWaitForSingleObject(&PingEvent, Executive, KernelMode, false, NULL);
        PingPongRounds++;
        KeSetEvent(&PongEvent, 0, false);
    }
}

static KSEMAPHORE Items;
static volatile int Consumed;

static void Consumer(void *Context)
{
    for (int i = 0; i < 20; i++) {
        KeWaitForSingleObject(&Items, Executive, KernelMode, false, NULL);
        Consumed++;
    }
}

static void TestEvents(void)
{
    KeInitializeEvent(&PingEvent, SynchronizationEvent, false);
    KeInitializeEvent(&PongEvent, SynchronizationEvent, false);
    PingPongRounds = 0;
    KTHREAD *T;
    KeCreateSystemThread(PongThread, NULL, KE_SYSTEM_THREAD_PRIORITY, "Pong", &T);
    bool Ok = true;
    for (int i = 0; i < 50 && Ok; i++) {
        KeSetEvent(&PingEvent, 0, false);
        LARGE_INTEGER Timeout = Ms(1000);
        Ok = KeWaitForSingleObject(&PongEvent, Executive, KernelMode, false, &Timeout) == STATUS_WAIT_0;
    }
    KeWaitForSingleObject(T, Executive, KernelMode, false, NULL);
    KeDeleteThread(T);
    Check(Ok && PingPongRounds == 50, "event: 50 synchronization-event round trips between two threads");

    KEVENT Never;
    KeInitializeEvent(&Never, NotificationEvent, false);
    LARGE_INTEGER Timeout = Ms(30);
    uint64_t T0 = KeQueryInterruptTime();
    NTSTATUS S = KeWaitForSingleObject(&Never, Executive, KernelMode, false, &Timeout);
    uint64_t Waited = (KeQueryInterruptTime() - T0) / 10000;
    Check(S == STATUS_TIMEOUT && Waited >= 30, "wait: timeout on an unsignalled event");
    LARGE_INTEGER Zero = { .QuadPart = 0 };
    Check(KeWaitForSingleObject(&Never, Executive, KernelMode, false, &Zero) == STATUS_TIMEOUT,
          "wait: zero timeout polls");

    KEVENT E[3];
    for (int i = 0; i < 3; i++)
        KeInitializeEvent(&E[i], NotificationEvent, false);
    KeSetEvent(&E[2], 0, false);
    void *Objs[3] = { &E[0], &E[1], &E[2] };
    Check(KeWaitForMultipleObjects(3, Objs, WaitAny, Executive, KernelMode, false, NULL, NULL) == STATUS_WAIT_0 + 2,
          "wait: WaitAny returns the index of the signalled object");

    KeInitializeSemaphore(&Items, 0, 100);
    Consumed = 0;
    KeCreateSystemThread(Consumer, NULL, KE_SYSTEM_THREAD_PRIORITY, "Consumer", &T);
    for (int i = 0; i < 20; i++)
        KeReleaseSemaphore(&Items, 0, 1, false);
    KeWaitForSingleObject(T, Executive, KernelMode, false, NULL);
    KeDeleteThread(T);
    int32_t Prev;
    KSEMAPHORE Small;
    KeInitializeSemaphore(&Small, 1, 1);
    Check(Consumed == 20 && KeReadStateSemaphore(&Items) == 0 &&
          KeReleaseSemaphoreEx(&Small, 1, &Prev) == STATUS_SEMAPHORE_LIMIT_EXCEEDED,
          "semaphore: producer/consumer, limit enforced");
}

// --- Mutants ------------------------------------------------------------------

static KMUTANT Mutex;
static volatile int Shared, Inside, MaxInside;

static void MutexWorker(void *Context)
{
    for (int i = 0; i < 200; i++) {
        KeWaitForSingleObject(&Mutex, Executive, KernelMode, false, NULL);
        if (++Inside > MaxInside)
            MaxInside = Inside;
        int V = Shared;
        if ((i & 15) == 0)
            KeYieldExecution();
        Shared = V + 1;
        Inside--;
        KeReleaseMutant(&Mutex, 0, false, false);
    }
}

static void AbandonWorker(void *Context)
{
    KeWaitForSingleObject(&Mutex, Executive, KernelMode, false, NULL);
    // Terminates while owning the mutex.
}

static void TestMutants(void)
{
    KeInitializeMutant(&Mutex, false);
    KeWaitForSingleObject(&Mutex, Executive, KernelMode, false, NULL);
    KeWaitForSingleObject(&Mutex, Executive, KernelMode, false, NULL);
    bool Recursive = KeReadStateMutant(&Mutex) == -1;
    KeReleaseMutant(&Mutex, 0, false, false);
    KeReleaseMutant(&Mutex, 0, false, false);
    Check(Recursive && KeReadStateMutant(&Mutex) == 1, "mutex: recursive acquisition by the owner");

    Shared = Inside = MaxInside = 0;
    KTHREAD *T[3];
    for (int i = 0; i < 3; i++)
        KeCreateSystemThread(MutexWorker, NULL, KE_SYSTEM_THREAD_PRIORITY, "Mutex", &T[i]);
    void *Objs[3] = { T[0], T[1], T[2] };
    KeWaitForMultipleObjects(3, Objs, WaitAll, Executive, KernelMode, false, NULL, NULL);
    for (int i = 0; i < 3; i++)
        KeDeleteThread(T[i]);
    Check(Shared == 600 && MaxInside == 1, "mutex: mutual exclusion between three threads");

    KTHREAD *A;
    KeCreateSystemThread(AbandonWorker, NULL, KE_SYSTEM_THREAD_PRIORITY, "Abandon", &A);
    KeWaitForSingleObject(A, Executive, KernelMode, false, NULL);
    KeDeleteThread(A);
    NTSTATUS S = KeWaitForSingleObject(&Mutex, Executive, KernelMode, false, NULL);
    KeReleaseMutant(&Mutex, 0, false, false);
    Check(S == STATUS_ABANDONED_WAIT_0, "mutex: abandoned when its owner terminates");
}

// --- Timers and DPCs ----------------------------------------------------------

static volatile int TimerDpcs;

static void TimerDpc(KDPC *Dpc, void *Context, void *A1, void *A2)
{
    TimerDpcs++;
}

static void TestTimers(void)
{
    KTIMER Timer;
    KDPC Dpc;
    KeInitializeTimerEx(&Timer, SynchronizationTimer);
    KeInitializeDpc(&Dpc, TimerDpc, NULL);
    TimerDpcs = 0;

    uint64_t T0 = KeQueryInterruptTime();
    KeSetTimer(&Timer, Ms(25), &Dpc);
    NTSTATUS S = KeWaitForSingleObject(&Timer, Executive, KernelMode, false, NULL);
    uint64_t Elapsed = (KeQueryInterruptTime() - T0) / 10000;
    Check(S == STATUS_WAIT_0 && Elapsed >= 25 && TimerDpcs == 1, "timer: one-shot timer signals and runs its DPC");

    KeSetTimerEx(&Timer, Ms(10), 10, &Dpc);
    for (int i = 0; i < 3; i++)
        KeWaitForSingleObject(&Timer, Executive, KernelMode, false, NULL);
    KeCancelTimer(&Timer);
    Check(TimerDpcs >= 4, "timer: periodic timer fires repeatedly");
}

void KiRunSchedulerSelfTests(void)
{
    TestPreemption();
    TestRoundRobin();
    TestEvents();
    TestMutants();
    TestTimers();
}
