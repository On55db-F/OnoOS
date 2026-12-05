// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot self-tests for threads, the scheduler and dispatcher objects. Run in
// the initialisation thread at PASSIVE_LEVEL with interrupts enabled.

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

// --- Round robin between equal priorities --------------------------------

static volatile bool StopSpinning;
static volatile uint64_t SpinCount[2];

static void Spinner(void *Context)
{
    int Index = (int)(uintptr_t)Context;
    while (!StopSpinning)
        SpinCount[Index]++;
}

// Creates a thread restricted to the current processor (round robin and
// preemption are per processor: on SMP the threads would otherwise run side
// by side).
static NTSTATUS CreateOnThisProcessor(KSTART_ROUTINE Routine, void *Context, KPRIORITY Priority,
                                      const char *Name, KTHREAD **Out)
{
    KTHREAD *T = ExAllocatePoolZero(sizeof(KTHREAD), POOL_TAG('T', 'h', 'r', 'd'));
    if (!T)
        return STATUS_INSUFFICIENT_RESOURCES;
    NTSTATUS S = KeInitializeThread(T, NULL, Routine, Context, Priority, Name);
    if (!NT_SUCCESS(S)) {
        ExFreePoolWithTag(T, 0);
        return S;
    }
    T->Affinity = T->UserAffinity = KeGetPcr()->SetMember;
    T->AutoDelete = Out == NULL;
    if (Out)
        *Out = T;
    KeReadyThread(T);
    return STATUS_SUCCESS;
}

static void TestRoundRobin(void)
{
    KTHREAD *A = NULL, *B = NULL;
    StopSpinning = false;
    SpinCount[0] = SpinCount[1] = 0;
    // Stay on one processor with the two spinners.
    KeSetSystemAffinityThread(KeGetPcr()->SetMember);
    Check(NT_SUCCESS(CreateOnThisProcessor(Spinner, (void *)0, KE_SYSTEM_THREAD_PRIORITY, "SpinA", &A)) &&
          NT_SUCCESS(CreateOnThisProcessor(Spinner, (void *)1, KE_SYSTEM_THREAD_PRIORITY, "SpinB", &B)),
          "threads: create two kernel threads");

    LARGE_INTEGER Delay = Ms(120);
    uint64_t T0 = KeQueryInterruptTime();
    NTSTATUS S = KeDelayExecutionThread(KernelMode, false, &Delay);
    uint64_t Slept = (KeQueryInterruptTime() - T0) / 10000;
    StopSpinning = true;

    void *Objects[2] = { A, B };
    NTSTATUS W = KeWaitForMultipleObjects(2, Objects, WaitAll, Executive, KernelMode, false, NULL, NULL);
    KeRevertToUserAffinityThread();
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
    KeSetSystemAffinityThread(KeGetPcr()->SetMember);
    CreateOnThisProcessor(HighPriorityThread, NULL, 12, "High", NULL);
    // The self-IPI is delivered as soon as the IRQL drops; allow the APIC a
    // few cycles on real hardware.
    for (int i = 0; i < 1000 && !HighRan; i++)
        KePause();
    int Ran = HighRan;
    KeRevertToUserAffinityThread();
    Check(Ran == 1, "sched: a higher-priority thread preempts its creator at once");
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
    // The timer is signalled and its DPC queued on the processor that expires
    // timers; with several processors the waiter can resume on another one
    // before that DPC has run, so give it a moment.
    for (int i = 0; i < 100 && TimerDpcs == 0; i++) {
        LARGE_INTEGER Tick = Ms(1);
        KeDelayExecutionThread(KernelMode, false, &Tick);
    }
    Check(S == STATUS_WAIT_0 && Elapsed >= 25 && TimerDpcs == 1, "timer: one-shot timer signals and runs its DPC");

    KeSetTimerEx(&Timer, Ms(10), 10, &Dpc);
    for (int i = 0; i < 3; i++)
        KeWaitForSingleObject(&Timer, Executive, KernelMode, false, NULL);
    KeCancelTimer(&Timer);
    for (int i = 0; i < 100 && TimerDpcs < 4; i++) {
        LARGE_INTEGER Tick = Ms(1);
        KeDelayExecutionThread(KernelMode, false, &Tick);
    }
    Check(TimerDpcs >= 4, "timer: periodic timer fires repeatedly");
}

// --- Virtual memory and user mode ---------------------------------------------

static uint64_t UserCode, UserStackTop;

static void UserModeThread(void *Context)
{
    KeEnterUserMode(UserCode, UserStackTop, 0);
}

static void TestVirtualMemory(void)
{
    uint64_t FreeBefore = MmGetFreePageCount();
    KPROCESS *P = ExAllocatePoolZero(sizeof(KPROCESS), POOL_TAG('T', 'e', 's', 't'));
    KeInitializeProcess(P, KE_DEFAULT_PRIORITY, "VmTest");
    Check(NT_SUCCESS(MmCreateProcessAddressSpace(P)), "vm: create a process address space");

    KAPC_STATE Apc;
    KeStackAttachProcess(P, &Apc);

    void *Base = NULL;
    size_t Size = 3 * PAGE_SIZE;
    NTSTATUS S = MmAllocateVirtualMemory(NULL, &Base, &Size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    Check(NT_SUCCESS(S) && Base && ((uint64_t)Base & 0xFFFF) == 0 && Size == 3 * PAGE_SIZE,
          "vm: reserve+commit picks a 64 KiB aligned base");

    uint32_t Value = 0x12345678, Back = 0;
    S = MmCopyToUser((uint8_t *)Base + PAGE_SIZE + 4, &Value, 4);
    NTSTATUS S2 = MmCopyFromUser(&Back, (uint8_t *)Base + PAGE_SIZE + 4, 4);
    uint32_t Zero = 1;
    MmCopyFromUser(&Zero, Base, 4);
    Check(S == STATUS_SUCCESS && S2 == STATUS_SUCCESS && Back == Value && Zero == 0,
          "vm: demand-zero pages through MmCopyToUser / MmCopyFromUser");

    void *P2 = (uint8_t *)Base + PAGE_SIZE;
    size_t Sz2 = PAGE_SIZE;
    uint32_t OldProt = 0;
    S = MmProtectVirtualMemory(NULL, &P2, &Sz2, PAGE_READONLY, &OldProt);
    Check(NT_SUCCESS(S) && OldProt == PAGE_READWRITE &&
          MmCopyToUser((uint8_t *)Base + PAGE_SIZE, &Value, 4) == STATUS_ACCESS_VIOLATION &&
          MmCopyFromUser(&Back, (uint8_t *)Base + PAGE_SIZE + 4, 4) == STATUS_SUCCESS && Back == Value,
          "vm: read-only protection blocks writes, keeps reads");

    MEMORY_BASIC_INFORMATION Mbi;
    MmQueryVirtualMemory(NULL, (uint8_t *)Base + PAGE_SIZE, &Mbi);
    Check(Mbi.State == MEM_COMMIT && Mbi.Protect == PAGE_READONLY && Mbi.RegionSize == PAGE_SIZE &&
          Mbi.AllocationBase == Base, "vm: query reports state, protection and region size");

    Check(MmCopyFromUser(&Back, (void *)0x1000, 4) == STATUS_ACCESS_VIOLATION &&
          MmCopyFromUser(&Back, (void *)0xFFFFF80000000000ULL, 4) == STATUS_ACCESS_VIOLATION &&
          MmCopyFromUser(&Back, (void *)0x0000900000000000ULL, 4) == STATUS_ACCESS_VIOLATION,
          "vm: unmapped, kernel and non-canonical user pointers fail cleanly");

    void *Fixed = (void *)0x40000000;
    size_t FixedSize = 0x20000;
    S = MmAllocateVirtualMemory(NULL, &Fixed, &FixedSize, MEM_RESERVE, PAGE_READWRITE);
    void *Again = (void *)0x40010000;
    size_t AgainSize = PAGE_SIZE;
    NTSTATUS Conflict = MmAllocateVirtualMemory(NULL, &Again, &AgainSize, MEM_RESERVE, PAGE_READWRITE);
    NTSTATUS NotCommitted = MmCopyToUser(Fixed, &Value, 4);
    AgainSize = PAGE_SIZE;
    NTSTATUS Commit = MmAllocateVirtualMemory(NULL, &Again, &AgainSize, MEM_COMMIT, PAGE_READWRITE);
    Check(NT_SUCCESS(S) && Fixed == (void *)0x40000000 && Conflict == STATUS_CONFLICTING_ADDRESSES &&
          NotCommitted == STATUS_ACCESS_VIOLATION && NT_SUCCESS(Commit) &&
          MmCopyToUser(Again, &Value, 4) == STATUS_SUCCESS,
          "vm: fixed reservation, conflicts, commit inside a reservation");

    size_t Zero0 = 0;
    S = MmFreeVirtualMemory(NULL, &Fixed, &Zero0, MEM_RELEASE);
    Check(NT_SUCCESS(S) && MmCopyToUser(Again, &Value, 4) == STATUS_ACCESS_VIOLATION,
          "vm: release frees the region");

    // User mode: code page (execute-read) and stack (read-write).
    void *Code = NULL, *Stack = NULL;
    size_t CodeSize = PAGE_SIZE, StackSize = 4 * PAGE_SIZE;
    MmAllocateVirtualMemory(NULL, &Code, &CodeSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    MmAllocateVirtualMemory(NULL, &Stack, &StackSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    static const uint8_t Program[] = {
        0x48, 0xC7, 0x44, 0x24, 0xF8, 0x2A, 0x00, 0x00, 0x00,   // mov qword [rsp-8], 42
        0x0F, 0x0B,                                             // ud2
    };
    MmCopyToUser(Code, Program, sizeof(Program));
    MmProtectVirtualMemory(NULL, &Code, &CodeSize, PAGE_EXECUTE_READ, &OldProt);
    UserCode = (uint64_t)Code;
    UserStackTop = (uint64_t)Stack + StackSize;
    KeUnstackDetachProcess(&Apc);

    KTHREAD *T = ExAllocatePoolZero(sizeof(KTHREAD), POOL_TAG('T', 'e', 's', 't'));
    KeInitializeThread(T, P, UserModeThread, NULL, KE_DEFAULT_PRIORITY, "User");
    KeReadyThread(T);
    LARGE_INTEGER Timeout = { .QuadPart = -10000000LL };
    S = KeWaitForSingleObject(T, Executive, KernelMode, false, &Timeout);
    KeStackAttachProcess(P, &Apc);
    uint64_t Written = 0;
    MmCopyFromUser(&Written, (void *)(UserStackTop - 8), 8);
    KeUnstackDetachProcess(&Apc);
    Check(S == STATUS_WAIT_0 && T->ExitStatus == STATUS_ILLEGAL_INSTRUCTION && Written == 42,
          "user mode: ring 3 code runs, touches its stack, faults back into the kernel");
    Check(KeReadStateEvent((KEVENT *)&P->Header) == 1, "process: signalled when its last thread ends");
    ExFreePoolWithTag(T, 0);

    MmDeleteProcessAddressSpace(P);
    ExFreePoolWithTag(P, 0);
    Check(MmGetFreePageCount() == FreeBefore, "vm: deleting the address space frees every page");
}

void KiRunSchedulerSelfTests(void)
{
    TestVirtualMemory();
    TestPreemption();
    TestRoundRobin();
    TestEvents();
    TestMutants();
    TestTimers();
}
