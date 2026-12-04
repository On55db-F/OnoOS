// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Threads and the preemptive priority scheduler.
//
// 32 priority levels with one ready queue each and a summary bitmap. The
// highest-priority ready thread runs; threads of equal priority share the
// processor in KE_QUANTUM_TICKS slices (round robin). A thread readied with a
// higher priority than the running one preempts it at once.
//
// All scheduler and dispatcher-object state is protected by the dispatcher
// lock, taken at DISPATCH_LEVEL. A context switch happens with the lock held;
// the thread that resumes releases it (KiAfterSwitch). Thread switches are
// only made at DISPATCH_LEVEL: from a wait, a yield, a termination, or the
// DISPATCH_LEVEL software interrupt (quantum end, preemption), never directly
// from a device or clock interrupt.

#include <onoos/ke.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>

static KSPIN_LOCK KiDispatcherLock;
static LIST_ENTRY KiReadyQueue[MAXIMUM_PRIORITY];
static uint32_t KiReadySummary;

KPROCESS KiSystemProcess;
static KTHREAD KiInitialThread;     // the boot thread
static bool KiSchedulerReady;

void KiSwapContext(KTHREAD *Old, KTHREAD *New);
void KiThreadStartup(void);
NORETURN void KiEnterUserModeAsm(uint64_t Rip, uint64_t Rsp, uint64_t Arg1);
void KiRetireDpcList(void);
void KiUnwaitThread(KTHREAD *Thread, NTSTATUS Status);

uint64_t KiAcquireDispatcherLock(void)
{
    KIRQL Old;
    KeAcquireSpinLock(&KiDispatcherLock, &Old);
    return Old;
}

void KiReleaseDispatcherLock(uint64_t OldIrql)
{
    KeReleaseSpinLock(&KiDispatcherLock, (KIRQL)OldIrql);
}

// ---------------------------------------------------------------------------
// Ready queues
// ---------------------------------------------------------------------------

static void InsertReady(KTHREAD *Thread, bool AtHead)
{
    Thread->State = Ready;
    if (AtHead)
        InsertHeadList(&KiReadyQueue[Thread->Priority], &Thread->QueueEntry);
    else
        InsertTailList(&KiReadyQueue[Thread->Priority], &Thread->QueueEntry);
    KiReadySummary |= 1u << Thread->Priority;
}

static void RemoveReady(KTHREAD *Thread)
{
    if (RemoveEntryList(&Thread->QueueEntry))
        KiReadySummary &= ~(1u << Thread->Priority);
}

// Highest-priority ready thread with priority >= MinPriority, removed from its
// queue; NULL if none.
static KTHREAD *SelectReadyThread(int MinPriority)
{
    if (!KiReadySummary)
        return NULL;
    int Highest = 31 - __builtin_clz(KiReadySummary);
    if (Highest < MinPriority)
        return NULL;
    KTHREAD *Thread = CONTAINING_RECORD(KiReadyQueue[Highest].Flink, KTHREAD, QueueEntry);
    RemoveReady(Thread);
    return Thread;
}

void KiReadyThreadLocked(KTHREAD *Thread)
{
    KPCR *Pcr = KeGetPcr();
    InsertReady(Thread, false);
    KTHREAD *Current = Pcr->CurrentThread;
    if (Current == Pcr->IdleThread || Thread->Priority > Current->Priority) {
        Pcr->ReschedulePending = true;
        KiRequestDispatchInterrupt();
    }
}

void KeReadyThread(KTHREAD *Thread)
{
    uint64_t Old = KiAcquireDispatcherLock();
    KiReadyThreadLocked(Thread);
    KiReleaseDispatcherLock(Old);
}

// ---------------------------------------------------------------------------
// Context switch
// ---------------------------------------------------------------------------

void KiFxInitialize(KFX_SAVE_AREA *Area)
{
    memset(Area, 0, sizeof(*Area));
    *(uint16_t *)&Area->Data[0] = 0x037F;      // FCW: all x87 exceptions masked
    *(uint32_t *)&Area->Data[24] = 0x1F80;     // MXCSR: all SSE exceptions masked
}

static void DeleteDeadThread(KTHREAD *Thread)
{
    if (Thread->StackLimit) {
        MmDeleteKernelStack(Thread->InitialStack, KE_KERNEL_STACK_SIZE);
        Thread->StackLimit = 0;
    }
    if (Thread->AutoDelete)
        ExFreePoolWithTag(Thread, POOL_TAG('T', 'h', 'r', 'd'));
}

// Runs in the resumed (or new) thread right after a switch: releases the
// dispatcher lock taken by the thread that switched away, and frees the
// stack of a thread that just terminated. Stays at DISPATCH_LEVEL.
static void KiAfterSwitch(void)
{
    KPCR *Pcr = KeGetPcr();
    KTHREAD *Dead = Pcr->DeadThread;
    Pcr->DeadThread = NULL;
    KeReleaseSpinLockFromDpcLevel(&KiDispatcherLock);
    if (Dead)
        DeleteDeadThread(Dead);
}

// Switches from Old (current) to New. Called with the dispatcher lock held
// at DISPATCH_LEVEL; returns (much later) when Old runs again, with the lock
// released by whoever switched back to Old.
static void KiSwitchTo(KTHREAD *Old, KTHREAD *New)
{
    KPCR *Pcr = KeGetPcr();
    New->State = Running;
    if (New->Quantum <= 0)
        New->Quantum = KE_QUANTUM_TICKS;
    New->ContextSwitches++;
    if (Old->State == Terminated)
        Pcr->DeadThread = Old;

    __asm__ volatile("fxsave64 %0" : "=m"(Old->FxState));
    __asm__ volatile("fxrstor64 %0" : : "m"(New->FxState));

    Pcr->CurrentThread = New;
    KiSetKernelStack(New->InitialStack);
    KeWriteMsr(MSR_KERNEL_GS_BASE, New->UserGsBase);
    if (New->ActiveProcess->DirectoryTableBase != Old->ActiveProcess->DirectoryTableBase)
        KeWriteCr3(New->ActiveProcess->DirectoryTableBase);

    KiSwapContext(Old, New);
    KiAfterSwitch();
}

// Blocks the current thread (its state is already Waiting or Terminated)
// and runs the next one. Called with the dispatcher lock held; returns at
// DISPATCH_LEVEL without the lock.
void KiSwapThread(void)
{
    KPCR *Pcr = KeGetPcr();
    KTHREAD *Old = Pcr->CurrentThread;
    KTHREAD *New = SelectReadyThread(0);
    if (!New)
        New = Pcr->IdleThread;
    if (!New || New == Old)
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Old, (uint64_t)New, Old->State, 1);
    Pcr->ReschedulePending = false;
    KiSwitchTo(Old, New);
}

// DISPATCH_LEVEL software interrupt: DPCs, expired timers, then
// rescheduling (quantum end or a higher-priority thread became ready).
void KiDispatchInterrupt(void)
{
    KPCR *Pcr = KeGetPcr();
    KiRetireDpcList();
    if (Pcr->TimerExpiryPending) {
        Pcr->TimerExpiryPending = false;
        KiTimerExpiration();
        KiRetireDpcList();
    }

    if (!KiSchedulerReady || (!Pcr->QuantumEnd && !Pcr->ReschedulePending))
        return;

    KeAcquireSpinLockAtDpcLevel(&KiDispatcherLock);
    bool QuantumEnd = Pcr->QuantumEnd;
    Pcr->QuantumEnd = false;
    Pcr->ReschedulePending = false;
    KTHREAD *Current = Pcr->CurrentThread;
    KTHREAD *New;
    if (Current == Pcr->IdleThread) {
        New = SelectReadyThread(0);
    } else if (QuantumEnd) {
        Current->Quantum = KE_QUANTUM_TICKS;
        New = SelectReadyThread(Current->Priority);       // round robin among equals
        if (New)
            InsertReady(Current, false);
    } else {
        New = SelectReadyThread(Current->Priority + 1);   // preemption
        if (New)
            InsertReady(Current, true);                   // keeps the rest of its quantum
    }
    if (New)
        KiSwitchTo(Current, New);
    else
        KeReleaseSpinLockFromDpcLevel(&KiDispatcherLock);
}

NTSTATUS KeYieldExecution(void)
{
    uint64_t Old = KiAcquireDispatcherLock();
    KTHREAD *Current = KeGetCurrentThread();
    KTHREAD *New = SelectReadyThread(Current->Priority);
    if (!New) {
        KiReleaseDispatcherLock(Old);
        return STATUS_NO_YIELD_PERFORMED;
    }
    InsertReady(Current, false);
    KiSwitchTo(Current, New);
    KeLowerIrql((KIRQL)Old);
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Threads
// ---------------------------------------------------------------------------

NORETURN void KiThreadMain(KTHREAD *Thread)
{
    KiAfterSwitch();
    KeLowerIrql(PASSIVE_LEVEL);
    KeEnableInterrupts();
    Thread->StartRoutine(Thread->StartContext);
    KeTerminateThread(STATUS_SUCCESS);
}

static void InitializeThreadCommon(KTHREAD *Thread, KPROCESS *Process, KPRIORITY Priority, const char *Name)
{
    Thread->Header.Type = KObjectThread;
    Thread->Header.SignalState = 0;
    InitializeListHead(&Thread->Header.WaitListHead);
    Thread->Process = Thread->ActiveProcess = Process ? Process : &KiSystemProcess;
    Thread->Priority = Thread->BasePriority = (int8_t)Priority;
    Thread->Quantum = KE_QUANTUM_TICKS;
    Thread->State = Initialized;
    Thread->SystemThread = Thread->Process == &KiSystemProcess;
    InitializeListHead(&Thread->QueueEntry);
    InitializeListHead(&Thread->MutantListHead);
    KeInitializeTimer(&Thread->Timer);
    for (unsigned i = 0; i < ARRAY_SIZE(Thread->WaitBlock); i++)
        InitializeListHead(&Thread->WaitBlock[i].WaitListEntry);
    KiFxInitialize(&Thread->FxState);
    if (Name) {
        size_t n = strlen(Name);
        if (n >= sizeof(Thread->Name))
            n = sizeof(Thread->Name) - 1;
        memcpy(Thread->Name, Name, n);
        Thread->Name[n] = 0;
    }

    KPROCESS *P = Thread->Process;
    KIRQL Old;
    KeAcquireSpinLock(&P->ProcessLock, &Old);
    InsertTailList(&P->ThreadListHead, &Thread->ThreadListEntry);
    P->ThreadCount++;
    KeReleaseSpinLock(&P->ProcessLock, Old);
}

NTSTATUS KeInitializeThread(KTHREAD *Thread, KPROCESS *Process, KSTART_ROUTINE Routine,
                            void *Context, KPRIORITY Priority, const char *Name)
{
    if (Priority < 0 || Priority >= MAXIMUM_PRIORITY || !Routine)
        return STATUS_INVALID_PARAMETER;
    memset(Thread, 0, sizeof(*Thread));

    uint64_t Limit;
    uint64_t Top = MmCreateKernelStack(KE_KERNEL_STACK_SIZE, &Limit);
    if (!Top)
        return STATUS_INSUFFICIENT_RESOURCES;
    Thread->InitialStack = Top;
    Thread->StackLimit = Limit;
    Thread->StartRoutine = Routine;
    Thread->StartContext = Context;

    // Initial frame popped by KiSwapContext: R15 R14 R13 R12 RDI RSI RBX RBP
    // RFLAGS, then the return address. R12 carries the thread.
    uint64_t *Sp = (uint64_t *)(Top - 64);
    *--Sp = (uint64_t)KiThreadStartup;
    *--Sp = 0x2;                       // RFLAGS: interrupts off until KiThreadMain
    for (int i = 0; i < 8; i++)
        *--Sp = 0;
    Sp[3] = (uint64_t)Thread;          // R12
    Thread->KernelRsp = (uint64_t)Sp;

    InitializeThreadCommon(Thread, Process, Priority, Name);
    return STATUS_SUCCESS;
}

NTSTATUS KeCreateSystemThread(KSTART_ROUTINE Routine, void *Context, KPRIORITY Priority,
                              const char *Name, KTHREAD **OutThread)
{
    KTHREAD *Thread = ExAllocatePoolWithTag(sizeof(KTHREAD), POOL_TAG('T', 'h', 'r', 'd'));
    if (!Thread)
        return STATUS_INSUFFICIENT_RESOURCES;
    NTSTATUS Status = KeInitializeThread(Thread, NULL, Routine, Context, Priority, Name);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(Thread, 0);
        return Status;
    }
    Thread->AutoDelete = OutThread == NULL;
    if (OutThread)
        *OutThread = Thread;
    KeReadyThread(Thread);
    return STATUS_SUCCESS;
}

void KeDeleteThread(KTHREAD *Thread)
{
    if (Thread->State != Terminated && Thread->State != Initialized)
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Thread, Thread->State, 0, 2);
    if (Thread->State == Initialized) {
        KPROCESS *P = Thread->Process;
        KIRQL Old;
        KeAcquireSpinLock(&P->ProcessLock, &Old);
        RemoveEntryList(&Thread->ThreadListEntry);
        P->ThreadCount--;
        KeReleaseSpinLock(&P->ProcessLock, Old);
        if (Thread->StackLimit)
            MmDeleteKernelStack(Thread->InitialStack, KE_KERNEL_STACK_SIZE);
    }
    if (!Thread->AutoDelete)
        ExFreePoolWithTag(Thread, 0);
}

NORETURN void KeTerminateThread(NTSTATUS ExitStatus)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (Thread == KeGetPcr()->IdleThread)
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Thread, 0, 0, 3);
    KiAcquireDispatcherLock();

    // Abandon the mutants the thread still owns.
    while (!IsListEmpty(&Thread->MutantListHead)) {
        KMUTANT *M = CONTAINING_RECORD(RemoveHeadList(&Thread->MutantListHead), KMUTANT, MutantListEntry);
        M->OwnerThread = NULL;
        M->Abandoned = true;
        M->Header.SignalState = 1;
        KiWaitTest(&M->Header, 0);
    }

    Thread->ExitStatus = ExitStatus;
    Thread->State = Terminated;
    Thread->Header.SignalState = 1;
    KiWaitTest(&Thread->Header, 0);

    KPROCESS *P = Thread->Process;
    KeAcquireSpinLockAtDpcLevel(&P->ProcessLock);
    RemoveEntryList(&Thread->ThreadListEntry);
    bool LastThread = --P->ThreadCount == 0;
    KeReleaseSpinLockFromDpcLevel(&P->ProcessLock);
    if (LastThread && P != &KiSystemProcess) {
        P->Header.SignalState = 1;
        KiWaitTest(&P->Header, 0);
    }

    KiSwapThread();
    KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Thread, 0, 0, 4);
}

KPRIORITY KeSetPriorityThread(KTHREAD *Thread, KPRIORITY Priority)
{
    if (Priority < 0 || Priority >= MAXIMUM_PRIORITY)
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Thread, (uint64_t)Priority, 0, 5);
    uint64_t Old = KiAcquireDispatcherLock();
    KPRIORITY Previous = Thread->Priority;
    if (Thread->State == Ready) {
        RemoveReady(Thread);
        Thread->Priority = Thread->BasePriority = (int8_t)Priority;
        KiReadyThreadLocked(Thread);
    } else {
        Thread->Priority = Thread->BasePriority = (int8_t)Priority;
        if (Thread->State == Running && KiReadySummary &&
            31 - __builtin_clz(KiReadySummary) > Priority) {
            KeGetPcr()->ReschedulePending = true;
            KiRequestDispatchInterrupt();
        }
    }
    KiReleaseDispatcherLock(Old);
    return Previous;
}

KPRIORITY KeQueryPriorityThread(KTHREAD *Thread)
{
    return Thread->Priority;
}

bool KeAlertThread(KTHREAD *Thread, KPROCESSOR_MODE Mode)
{
    uint64_t Old = KiAcquireDispatcherLock();
    bool Was = Thread->Alerted;
    if (Thread->State == Waiting && Thread->Alertable && (Mode == KernelMode || Thread->WaitMode == UserMode))
        KiUnwaitThread(Thread, STATUS_ALERTED);
    else
        Thread->Alerted = true;
    KiReleaseDispatcherLock(Old);
    return Was;
}

// ---------------------------------------------------------------------------
// Processes, attach, user mode
// ---------------------------------------------------------------------------

NTSTATUS KeInitializeProcess(KPROCESS *Process, KPRIORITY BasePriority, const char *Name)
{
    memset(Process, 0, sizeof(*Process));
    Process->Header.Type = KObjectProcess;
    InitializeListHead(&Process->Header.WaitListHead);
    Process->DirectoryTableBase = MmGetKernelDirectoryTableBase();
    InitializeListHead(&Process->ThreadListHead);
    Process->BasePriority = BasePriority;
    if (Name) {
        size_t n = strlen(Name);
        if (n >= sizeof(Process->ImageName))
            n = sizeof(Process->ImageName) - 1;
        memcpy(Process->ImageName, Name, n);
    }
    return STATUS_SUCCESS;
}

void KeStackAttachProcess(KPROCESS *Process, KAPC_STATE *State)
{
    KTHREAD *Thread = KeGetCurrentThread();
    KIRQL Old;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    State->SavedProcess = Thread->ActiveProcess;
    Thread->ActiveProcess = Process;
    if (State->SavedProcess->DirectoryTableBase != Process->DirectoryTableBase)
        KeWriteCr3(Process->DirectoryTableBase);
    KeLowerIrql(Old);
}

void KeUnstackDetachProcess(KAPC_STATE *State)
{
    KTHREAD *Thread = KeGetCurrentThread();
    KIRQL Old;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    KPROCESS *Current = Thread->ActiveProcess;
    Thread->ActiveProcess = State->SavedProcess;
    if (Current->DirectoryTableBase != State->SavedProcess->DirectoryTableBase)
        KeWriteCr3(State->SavedProcess->DirectoryTableBase);
    KeLowerIrql(Old);
}

NORETURN void KeEnterUserMode(uint64_t Rip, uint64_t Rsp, uint64_t Arg1)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (Thread->Process == &KiSystemProcess || Rip >= MM_USER_PROBE_ADDRESS || Rsp >= MM_USER_PROBE_ADDRESS)
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, Rip, Rsp, (uint64_t)Thread, 6);
    KeDisableInterrupts();
    KiSetKernelStack(Thread->InitialStack);
    KeWriteMsr(MSR_KERNEL_GS_BASE, Thread->UserGsBase);
    KiSetIrql(PASSIVE_LEVEL);
    KiEnterUserModeAsm(Rip, Rsp, Arg1);
}

// ---------------------------------------------------------------------------
// Initialisation and idle
// ---------------------------------------------------------------------------

static void KiIdleLoop(void *Context)
{
    for (;;)
        __asm__ volatile("sti; hlt" ::: "memory");
}

extern uint8_t KiBootStack[0x10000];

// Turns the boot code into the first thread of the system process and
// creates the idle thread. Called with interrupts disabled.
void KiInitializeScheduler(void)
{
    for (int i = 0; i < MAXIMUM_PRIORITY; i++)
        InitializeListHead(&KiReadyQueue[i]);
    KeInitializeProcess(&KiSystemProcess, KE_SYSTEM_THREAD_PRIORITY, "System");

    KTHREAD *Boot = &KiInitialThread;
    Boot->InitialStack = (uint64_t)(KiBootStack + sizeof(KiBootStack));
    Boot->StackLimit = 0;                  // static stack: never freed
    InitializeThreadCommon(Boot, &KiSystemProcess, KE_SYSTEM_THREAD_PRIORITY, "Phase0");
    Boot->State = Running;
    KPCR *Pcr = KeGetPcr();
    Pcr->CurrentThread = Boot;

    KTHREAD *Idle = ExAllocatePoolWithTag(sizeof(KTHREAD), POOL_TAG('T', 'h', 'r', 'd'));
    if (!Idle || !NT_SUCCESS(KeInitializeThread(Idle, NULL, KiIdleLoop, NULL, 0, "Idle")))
        KeBugCheck(KE_STOP_NO_MEMORY, 4, 0, 0, 0);
    Idle->State = Ready;                   // never in a ready queue
    Pcr->IdleThread = Idle;
    KiSchedulerReady = true;
}
