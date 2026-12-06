// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Threads and the preemptive priority scheduler, for one or more processors.
//
// 32 priority levels with one global ready queue each and a summary bitmap.
// Each processor runs the highest-priority ready thread whose affinity
// allows it; threads of equal priority share a processor in
// KE_QUANTUM_TICKS slices (round robin). When a thread becomes ready, the
// scheduler picks a processor for it: an idle one (preferably the one it
// last ran on), otherwise the one running the lowest priority below its own,
// and interrupts that processor (DISPATCH_LEVEL self-interrupt, or a
// reschedule IPI for another processor).
//
// Dynamic priorities: a wait satisfied with a priority increment lifts a
// thread of the dynamic range (1-15) above its base priority; the boost
// decays by one level at each quantum end. Real-time priorities (16-31) are
// never changed by the scheduler.
//
// All scheduler and dispatcher-object state is protected by the dispatcher
// lock, taken at DISPATCH_LEVEL. A context switch happens with the lock held;
// the thread that resumes releases it (KiAfterSwitch), so a thread that was
// put back in a ready queue cannot be picked by another processor before its
// registers are saved. Thread switches are only made at DISPATCH_LEVEL: from
// a wait, a yield, a termination, or the DISPATCH_LEVEL software interrupt
// (quantum end, preemption, reschedule IPI), never directly from a device or
// clock interrupt.

#include <onoos/ke.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>
#include <onoos/hal.h>

static KSPIN_LOCK KiDispatcherLock;
// One set of ready queues per processor: a thread that becomes ready goes to
// the queue of the processor chosen to run it (or the one it last ran on),
// so it tends to stay where its cache lines are. A processor that finds
// nothing better in its own queues takes a thread from another processor's
// queue at the same or higher priority, so the system-wide rule "the highest
// priority ready threads run" still holds. All queues are protected by the
// dispatcher lock for now.
typedef struct {
    LIST_ENTRY Queue[MAXIMUM_PRIORITY];
    uint32_t Summary;               // bit p set = Queue[p] not empty
} KI_READY_SET;
static KI_READY_SET KiReadySet[MAXIMUM_PROCESSORS];
static uint16_t KiReadyCount[MAXIMUM_PRIORITY];
static volatile uint32_t KiReadySummary;      // union of every processor's Summary
static volatile KAFFINITY KiIdleSummary;     // processors running their idle thread

KPROCESS KiSystemProcess;
static KTHREAD KiInitialThread;     // the boot thread
static bool KiSchedulerReady;

void KiSwapContext(KTHREAD *Old, KTHREAD *New);
void KiThreadStartup(void);
NORETURN void KiEnterUserModeAsm(uint64_t Rip, uint64_t Rsp, uint64_t Arg1);
void KiRetireDpcList(void);
void KiRundownApcs(KTHREAD *Thread);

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

static inline bool CanRunOn(const KTHREAD *Thread, uint32_t Processor)
{
    return (Thread->Affinity & AFFINITY_MASK(Processor)) != 0;
}

static void InsertReady(KTHREAD *Thread, bool AtHead, uint32_t Processor)
{
    KI_READY_SET *Set = &KiReadySet[Processor];
    Thread->State = Ready;
    Thread->ReadyProcessor = Processor;
    if (AtHead)
        InsertHeadList(&Set->Queue[Thread->Priority], &Thread->QueueEntry);
    else
        InsertTailList(&Set->Queue[Thread->Priority], &Thread->QueueEntry);
    Set->Summary |= 1u << Thread->Priority;
    KiReadyCount[Thread->Priority]++;
    KiReadySummary |= 1u << Thread->Priority;
}

static void RemoveReady(KTHREAD *Thread)
{
    KI_READY_SET *Set = &KiReadySet[Thread->ReadyProcessor];
    if (RemoveEntryList(&Thread->QueueEntry))
        Set->Summary &= ~(1u << Thread->Priority);
    if (--KiReadyCount[Thread->Priority] == 0)
        KiReadySummary &= ~(1u << Thread->Priority);
}

// First thread of Set's queue at Priority that may run on Processor.
static KTHREAD *FirstRunnable(KI_READY_SET *Set, int Priority, uint32_t Processor)
{
    if (!(Set->Summary & (1u << Priority)))
        return NULL;
    LIST_ENTRY *Head = &Set->Queue[Priority];
    for (LIST_ENTRY *E = Head->Flink; E != Head; E = E->Flink) {
        KTHREAD *Thread = CONTAINING_RECORD(E, KTHREAD, QueueEntry);
        if (CanRunOn(Thread, Processor))
            return Thread;
    }
    return NULL;
}

// Highest-priority ready thread that may run on Processor, with priority >=
// MinPriority, removed from its queue; NULL if none. At each priority the
// processor's own queue comes first, then the other processors' queues.
static KTHREAD *SelectReadyThread(uint32_t Processor, int MinPriority)
{
    uint32_t Summary = KiReadySummary;
    while (Summary) {
        int Priority = 31 - __builtin_clz(Summary);
        if (Priority < MinPriority)
            return NULL;
        KTHREAD *Thread = FirstRunnable(&KiReadySet[Processor], Priority, Processor);
        for (KAFFINITY Set = KeActiveProcessors & ~AFFINITY_MASK(Processor); !Thread && Set; Set &= Set - 1)
            Thread = FirstRunnable(&KiReadySet[__builtin_ctzll(Set)], Priority, Processor);
        if (Thread) {
            RemoveReady(Thread);
            return Thread;
        }
        Summary &= ~(1u << Priority);
    }
    return NULL;
}

// Read without the lock by the clock interrupt of an idle processor.
bool KiHasReadyThreadFor(uint32_t Processor)
{
    uint32_t Summary = __atomic_load_n(&KiReadySummary, __ATOMIC_RELAXED);
    if (!Summary)
        return false;
    if (KeNumberProcessors == 1)
        return true;
    // Called at CLOCK_LEVEL: only try the lock (this processor may hold it).
    bool Found = false;
    if (KeTryToAcquireSpinLockAtDpcLevel(&KiDispatcherLock)) {
        for (int P = 31; P >= 0 && !Found; P--) {
            if (!(KiReadySummary & (1u << P)))
                continue;
            for (KAFFINITY Set = KeActiveProcessors; Set && !Found; Set &= Set - 1)
                Found = FirstRunnable(&KiReadySet[__builtin_ctzll(Set)], P, Processor) != NULL;
        }
        KeReleaseSpinLockFromDpcLevel(&KiDispatcherLock);
    }
    return Found;
}

// Asks Processor to run its dispatcher (with the lock held).
static void RequestReschedule(uint32_t Processor)
{
    KPCR *Self = KeGetPcr();
    if (Processor == Self->Number) {
        Self->ReschedulePending = true;
        KiRequestDispatchInterrupt();
    } else {
        KiIpiSend(AFFINITY_MASK(Processor), KI_IPI_RESCHEDULE);
    }
}

// Picks the processor that should run Thread, which just became ready: an
// idle processor (the one it last ran on, then this one, then any), else the
// processor running the lowest priority below Thread's. -1 if none.
static int FindProcessorFor(KTHREAD *Thread)
{
    KAFFINITY Allowed = Thread->Affinity & KeActiveProcessors;
    KAFFINITY Idle = Allowed & KiIdleSummary;
    uint32_t Self = KeGetCurrentProcessorNumber();
    if (Idle) {
        if (Idle & AFFINITY_MASK(Thread->NextProcessor))
            return (int)Thread->NextProcessor;
        if (Idle & AFFINITY_MASK(Self))
            return (int)Self;
        return __builtin_ctzll(Idle);
    }
    int Best = -1;
    int BestPriority = Thread->Priority;
    // The current processor first: on a tie it saves an IPI.
    if ((Allowed & AFFINITY_MASK(Self)) && KeGetPcr()->CurrentThread->Priority < BestPriority) {
        Best = (int)Self;
        BestPriority = KeGetPcr()->CurrentThread->Priority;
    }
    for (KAFFINITY Set = Allowed & ~AFFINITY_MASK(Self); Set; Set &= Set - 1) {
        uint32_t Cpu = (uint32_t)__builtin_ctzll(Set);
        KTHREAD *Running = KiProcessorBlock[Cpu]->CurrentThread;
        if (Running && Running->Priority < BestPriority) {
            Best = (int)Cpu;
            BestPriority = Running->Priority;
        }
    }
    return Best;
}

static void ReadyThread(KTHREAD *Thread, bool AtHead)
{
    int Cpu = FindProcessorFor(Thread);
    uint32_t Queue;
    if (Cpu >= 0)
        Queue = (uint32_t)Cpu;
    else if (CanRunOn(Thread, Thread->NextProcessor) &&
             (KeActiveProcessors & AFFINITY_MASK(Thread->NextProcessor)))
        Queue = Thread->NextProcessor;             // warm cache
    else if (Thread->Affinity & KeActiveProcessors)
        Queue = (uint32_t)__builtin_ctzll(Thread->Affinity & KeActiveProcessors);
    else
        Queue = KeGetCurrentProcessorNumber();     // any queue: others look at every queue
    InsertReady(Thread, AtHead, Queue);
    if (Cpu < 0)
        return;
    // Not idle any more as far as the next ready thread is concerned: it will
    // pick another processor. The processor sets the bit again if it finds
    // nothing to run.
    __atomic_and_fetch(&KiIdleSummary, ~AFFINITY_MASK(Cpu), __ATOMIC_RELAXED);
    RequestReschedule((uint32_t)Cpu);
}

void KiReadyThreadLocked(KTHREAD *Thread)
{
    ReadyThread(Thread, false);
}

void KeReadyThread(KTHREAD *Thread)
{
    uint64_t Old = KiAcquireDispatcherLock();
    KiReadyThreadLocked(Thread);
    KiReleaseDispatcherLock(Old);
}

// Applies a priority increment to a thread whose wait was just satisfied.
void KiBoostPriority(KTHREAD *Thread, KPRIORITY Increment)
{
    if (Increment <= 0 || Thread->BasePriority >= LOW_REALTIME_PRIORITY)
        return;
    int Priority = Thread->BasePriority + Increment;
    if (Priority >= LOW_REALTIME_PRIORITY)
        Priority = LOW_REALTIME_PRIORITY - 1;
    if (Priority > Thread->Priority) {
        Thread->Priority = (int8_t)Priority;
        Thread->Quantum = KE_QUANTUM_TICKS;
    }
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

// Stacks (and auto-delete KTHREADs) of terminated threads. Unmapping a stack
// shoots down the TLBs of the other processors, which needs interrupts
// enabled (KeIpiGenericCall); a switch can resume a thread with interrupts
// disabled (from the DISPATCH_LEVEL interrupt, or a new thread before
// KiThreadMain enables them), so those are queued and freed later by
// KiReapDeadThreads. The node lives at the top of the dead stack itself.
typedef struct KI_DEAD_STACK {
    struct KI_DEAD_STACK *Next;
    uint64_t StackTop;
    KTHREAD *Thread;           // freed too when not NULL (AutoDelete)
} KI_DEAD_STACK;

static KI_DEAD_STACK *volatile KiDeadStacks;

static void KiFreeDeadThread(uint64_t StackTop, KTHREAD *Thread)
{
    if (StackTop)
        MmDeleteKernelStack(StackTop, KE_KERNEL_STACK_SIZE);
    if (Thread)
        ExFreePoolWithTag(Thread, POOL_TAG('T', 'h', 'r', 'd'));
}

// Frees what KiAfterSwitch queued. Interrupts must be enabled.
static void KiReapDeadThreads(void)
{
    if (!__atomic_load_n(&KiDeadStacks, __ATOMIC_RELAXED))
        return;
    KI_DEAD_STACK *List = __atomic_exchange_n(&KiDeadStacks, NULL, __ATOMIC_ACQUIRE);
    while (List) {
        KI_DEAD_STACK *Next = List->Next;
        KiFreeDeadThread(List->StackTop, List->Thread);   // frees the node too
        List = Next;
    }
}

// Runs in the resumed (or new) thread right after a switch: releases the
// dispatcher lock taken by the thread that switched away, and frees (or
// queues) the stack of a thread that just terminated. Stays at
// DISPATCH_LEVEL. Once the lock is released, a waiter on another processor
// may free the dead KTHREAD: everything needed is read before.
static void KiAfterSwitch(void)
{
    KPCR *Pcr = KeGetPcr();
    KTHREAD *Dead = Pcr->DeadThread;
    uint64_t StackTop = 0;
    KTHREAD *FreeThread = NULL;
    if (Dead) {
        Pcr->DeadThread = NULL;
        KiXStateReleaseThread(Dead);   // its AMX area, if any (pool: no IPI)
        if (Dead->StackLimit)
            StackTop = Dead->InitialStack;
        Dead->StackLimit = 0;
        if (Dead->AutoDelete)
            FreeThread = Dead;
    }
    KeReleaseSpinLockFromDpcLevel(&KiDispatcherLock);
    if (!StackTop && !FreeThread)
        return;
    if (KeAreInterruptsEnabled()) {
        KiFreeDeadThread(StackTop, FreeThread);
        KiReapDeadThreads();
        return;
    }
    if (!StackTop) {
        ExFreePoolWithTag(FreeThread, POOL_TAG('T', 'h', 'r', 'd'));   // pool frees need no IPI
        return;
    }
    KI_DEAD_STACK *Node = (KI_DEAD_STACK *)(StackTop - 64);
    Node->StackTop = StackTop;
    Node->Thread = FreeThread;
    Node->Next = __atomic_load_n(&KiDeadStacks, __ATOMIC_RELAXED);
    while (!__atomic_compare_exchange_n(&KiDeadStacks, &Node->Next, Node, true, __ATOMIC_RELEASE,
                                        __ATOMIC_RELAXED))
        ;
}

// Switches from Old (current) to New. Called with the dispatcher lock held
// at DISPATCH_LEVEL; returns (much later) when Old runs again, with the lock
// released by whoever switched back to Old.
// Switches the processor to Process's address space (with the lock held, or
// at DISPATCH_LEVEL for attach). The processor joins the new process's set
// before loading CR3 and leaves the old one's after, so a TLB shootdown
// never misses it.
void KiSwapAddressSpace(KPROCESS *From, KPROCESS *To)
{
    if (From->DirectoryTableBase == To->DirectoryTableBase)
        return;
    KAFFINITY Me = KeGetPcr()->SetMember;
    __atomic_or_fetch(&To->ActiveProcessors, Me, __ATOMIC_SEQ_CST);
    KeWriteCr3(To->DirectoryTableBase);
    __atomic_and_fetch(&From->ActiveProcessors, ~Me, __ATOMIC_SEQ_CST);
}

static void KiSwitchTo(KTHREAD *Old, KTHREAD *New)
{
    KPCR *Pcr = KeGetPcr();
    New->State = Running;
    New->NextProcessor = Pcr->Number;
    if (New->Quantum <= 0)
        New->Quantum = KE_QUANTUM_TICKS;
    New->ContextSwitches++;
    if (Old->State == Terminated)
        Pcr->DeadThread = Old;
    if (New == Pcr->IdleThread)
        __atomic_or_fetch(&KiIdleSummary, Pcr->SetMember, __ATOMIC_RELAXED);
    else
        __atomic_and_fetch(&KiIdleSummary, ~Pcr->SetMember, __ATOMIC_RELAXED);

    KiXStateSwitch(Old, New);      // x87, SSE, AVX, AVX-512, AMX (ke/xstate.c)
    // CET user shadow stacks: the user SSP lives in IA32_PL3_SSP while a
    // thread runs (the processor saves it there on every entry to the
    // kernel and reloads it on the return). Two MSR accesses per switch
    // only when a thread with a shadow stack is involved.
    if (Old->UserShadowStack | New->UserShadowStack) {
        if (Old->UserShadowStack)
            Old->UserSsp = KeReadMsr(MSR_PL3_SSP);
        if (New->UserShadowStack)
            KeWriteMsr(MSR_PL3_SSP, New->UserSsp);
        if (Old->UserShadowStack != New->UserShadowStack)
            KeWriteMsr(MSR_U_CET, New->UserShadowStack ? CET_SH_STK_EN : 0);
    }

    Pcr->CurrentThread = New;
    KiSetKernelStack(New->InitialStack);
    KeWriteMsr(MSR_KERNEL_GS_BASE, New->UserGsBase);
    KiSwapAddressSpace(Old->ActiveProcess, New->ActiveProcess);
    // A kernel APC queued while the thread was not running: the APC_LEVEL
    // interrupt fires once it lowers its IRQL.
    if (New->KernelApcPending)
        HalApicSelfIpi(KI_APC_VECTOR);

    // CR0.WP and the CR4 protections must still be on: a write that bypassed
    // KeWriteCr0/KeWriteCr4 (an exploit's gadget) is caught here, at the next
    // switch on this processor. Two register reads per switch.
    uint64_t Cr4 = KeReadCr4(), Cr0 = KeReadCr0();
    if ((Cr4 & KiCr4Pinned) != KiCr4Pinned || (Cr0 & KiCr0Pinned) != KiCr0Pinned)
        KeBugCheck(KE_STOP_SECURITY_CHECK_FAILURE, KE_SECURITY_CHECK_CR4, Cr4, Cr0, KiCr4Pinned);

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
    KTHREAD *New = SelectReadyThread(Pcr->Number, 0);
    if (!New)
        New = Pcr->IdleThread;
    if (!New || New == Old)
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Old, (uint64_t)New, Old->State, 1);
    Pcr->ReschedulePending = false;
    KiSwitchTo(Old, New);
}

// Software interrupts that are due once the IRQL drops to NewIrql, run here
// instead of waiting for the local APIC to deliver the self-IPI.
//
// The DISPATCH_LEVEL and APC_LEVEL self-IPIs are held pending in the APIC
// while CR8 masks them, and real processors deliver them on the instruction
// that lowers CR8. Hypervisors do not all do so: VirtualBox running on
// Hyper-V (its "NEM" mode, the default on Windows 11 hosts with Hyper-V or
// VBS enabled) only notices the lower task priority at its next VM exit,
// typically the next clock tick, so a DPC or a preemption could be late by a
// millisecond and the boot self-test "dpc: ... run on lowering" failed.
// Checking the per-processor state in software makes the delivery
// independent of how the hypervisor virtualises CR8, as on Windows, whose
// HAL keeps software interrupt requests in the processor block. A self-IPI
// that the APIC delivers afterwards finds nothing left to do.
//
// Only with interrupts enabled: the DPC loop enables them, and a caller that
// disabled them gets the hardware delivery once it enables them again.
void KiDeliverPendingSoftwareInterrupts(KIRQL NewIrql)
{
    if (!KiSchedulerReady || NewIrql >= DISPATCH_LEVEL || !KeAreInterruptsEnabled())
        return;
    // Bounded: each round retires work that a DPC or a newly readied thread
    // may only have re-queued; leftovers are delivered by the APIC.
    for (int Round = 0; Round < 16; Round++) {
        KPCR *Pcr = KeGetPcr();     // re-read: a switch may resume this thread elsewhere
        if (!Pcr->QuantumEnd && !Pcr->ReschedulePending && !Pcr->TimerExpiryPending &&
            IsListEmpty(&Pcr->DpcListHead))
            break;
        KiSetIrql(DISPATCH_LEVEL);
        KiDispatchInterrupt();
        KiSetIrql(NewIrql);
    }
    if (NewIrql >= APC_LEVEL)
        return;
    KTHREAD *Thread = KeGetCurrentThread();
    if (Thread && Thread->KernelApcPending && !Thread->SpecialApcDisable &&
        Thread->ActiveProcess == Thread->Process && Thread != KeGetPcr()->IdleThread) {
        KiSetIrql(APC_LEVEL);
        KiDeliverApc(KernelMode, NULL);
        KiSetIrql(NewIrql);
    }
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
    uint32_t Cpu = Pcr->Number;
    KTHREAD *Current = Pcr->CurrentThread;
    KTHREAD *New;
    if (Current == Pcr->IdleThread) {
        New = SelectReadyThread(Cpu, 0);
        if (!New)
            __atomic_or_fetch(&KiIdleSummary, Pcr->SetMember, __ATOMIC_RELAXED);
    } else if (!CanRunOn(Current, Cpu)) {
        // Its affinity changed: leave this processor even for a lower
        // priority, and let the thread be placed elsewhere.
        New = SelectReadyThread(Cpu, 0);
        if (!New)
            New = Pcr->IdleThread;
        ReadyThread(Current, false);
    } else if (QuantumEnd) {
        Current->Quantum = KE_QUANTUM_TICKS;
        if (Current->Priority > Current->BasePriority && Current->Priority < LOW_REALTIME_PRIORITY)
            Current->Priority--;                               // a boost decays
        New = SelectReadyThread(Cpu, Current->Priority);       // round robin among equals
        if (New)
            ReadyThread(Current, false);
    } else {
        New = SelectReadyThread(Cpu, Current->Priority + 1);   // preemption
        if (New)
            ReadyThread(Current, true);                        // keeps the rest of its quantum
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
    KTHREAD *New = SelectReadyThread(KeGetCurrentProcessorNumber(), Current->Priority);
    if (!New) {
        KiReleaseDispatcherLock(Old);
        return STATUS_NO_YIELD_PERFORMED;
    }
    ReadyThread(Current, false);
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
    KiReapDeadThreads();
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
    Thread->Affinity = Thread->UserAffinity = Thread->Process->Affinity;
    Thread->NextProcessor = KeGetCurrentProcessorNumber();
    InitializeListHead(&Thread->ApcListHead[KernelMode]);
    InitializeListHead(&Thread->ApcListHead[UserMode]);
    Thread->ApcQueueable = true;
    Thread->Quantum = KE_QUANTUM_TICKS;
    Thread->State = Initialized;
    Thread->SystemThread = Thread->Process == &KiSystemProcess;
    InitializeListHead(&Thread->QueueEntry);
    InitializeListHead(&Thread->MutantListHead);
    KeInitializeTimer(&Thread->Timer);
    for (unsigned i = 0; i < ARRAY_SIZE(Thread->WaitBlock); i++)
        InitializeListHead(&Thread->WaitBlock[i].WaitListEntry);
    KiXStateInitializeThread(Thread);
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
    KiXStateReleaseThread(Thread);
    if (!Thread->AutoDelete)
        ExFreePoolWithTag(Thread, 0);
}

NORETURN void KeTerminateThread(NTSTATUS ExitStatus)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (Thread == KeGetPcr()->IdleThread)
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Thread, 0, 0, 3);
    KiRundownApcs(Thread);      // no APC can be queued any more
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
            31 - __builtin_clz(KiReadySummary) > Priority)
            RequestReschedule(Thread->NextProcessor);
    }
    KiReleaseDispatcherLock(Old);
    return Previous;
}

KPRIORITY KeQueryPriorityThread(KTHREAD *Thread)
{
    return Thread->Priority;
}

// Changes the processors Thread may run on. A running thread outside its new
// set moves at its processor's next dispatch (at once for the current thread
// when called below DISPATCH_LEVEL).
KAFFINITY KeSetAffinityThread(KTHREAD *Thread, KAFFINITY Affinity)
{
    if (!(Affinity & KeActiveProcessors))
        KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Thread, Affinity, KeActiveProcessors, 7);
    uint64_t Old = KiAcquireDispatcherLock();
    KAFFINITY Previous = Thread->Affinity;
    Thread->Affinity = Affinity;
    if (Thread->State == Ready) {
        RemoveReady(Thread);
        KiReadyThreadLocked(Thread);
    } else if (Thread->State == Running && !CanRunOn(Thread, Thread->NextProcessor)) {
        RequestReschedule(Thread->NextProcessor);
    }
    KiReleaseDispatcherLock(Old);
    return Previous;
}

void KeSetSystemAffinityThread(KAFFINITY Affinity)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (!Thread->SystemAffinityActive) {
        Thread->UserAffinity = Thread->Affinity;
        Thread->SystemAffinityActive = true;
    }
    KeSetAffinityThread(Thread, Affinity);
}

void KeRevertToUserAffinityThread(void)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (!Thread->SystemAffinityActive)
        return;
    Thread->SystemAffinityActive = false;
    KeSetAffinityThread(Thread, Thread->UserAffinity);
}

bool KeAlertThread(KTHREAD *Thread, KPROCESSOR_MODE Mode)
{
    uint64_t Old = KiAcquireDispatcherLock();
    bool Was = Thread->Alerted;
    if (Thread->State == Waiting && Thread->Alertable && (Mode == KernelMode || Thread->WaitMode == UserMode))
        KiUnwaitThread(Thread, STATUS_ALERTED, 0);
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
    Process->Affinity = ~(KAFFINITY)0;      // any processor, including later ones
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
    KiSwapAddressSpace(State->SavedProcess, Process);
    KeLowerIrql(Old);
}

void KeUnstackDetachProcess(KAPC_STATE *State)
{
    KTHREAD *Thread = KeGetCurrentThread();
    KIRQL Old;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    KPROCESS *Current = Thread->ActiveProcess;
    Thread->ActiveProcess = State->SavedProcess;
    KiSwapAddressSpace(Current, State->SavedProcess);
    // APCs held back while attached can run now.
    if (Thread->ActiveProcess == Thread->Process && Thread->KernelApcPending)
        HalApicSelfIpi(KI_APC_VECTOR);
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

void KiIdleLoop(void *Context)
{
    for (;;) {
        KeEnableInterrupts();
        KiReapDeadThreads();
        __asm__ volatile("sti; hlt" ::: "memory");
    }
}

// Idle thread of a processor: never in a ready queue, runs when nothing else
// may run there.
KTHREAD *KiCreateIdleThread(KPCR *Pcr)
{
    KTHREAD *Idle = ExAllocatePoolWithTag(sizeof(KTHREAD), POOL_TAG('T', 'h', 'r', 'd'));
    if (!Idle)
        return NULL;
    if (!NT_SUCCESS(KeInitializeThread(Idle, NULL, KiIdleLoop, NULL, 0, "Idle"))) {
        ExFreePoolWithTag(Idle, 0);
        return NULL;
    }
    Idle->Affinity = Idle->UserAffinity = Pcr->SetMember;
    Idle->NextProcessor = Pcr->Number;
    Idle->State = Running;
    Pcr->IdleThread = Idle;
    return Idle;
}

// An application processor is ready to run threads (called on it, at
// HIGH_LEVEL with interrupts disabled).
void KiProcessorStarted(void)
{
    KPCR *Pcr = KeGetPcr();
    KeAcquireSpinLockAtDpcLevel(&KiDispatcherLock);
    __atomic_or_fetch(&KiSystemProcess.ActiveProcessors, Pcr->SetMember, __ATOMIC_SEQ_CST);
    __atomic_or_fetch(&KiIdleSummary, Pcr->SetMember, __ATOMIC_SEQ_CST);
    __atomic_or_fetch(&KeActiveProcessors, Pcr->SetMember, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&KeNumberProcessors, 1, __ATOMIC_SEQ_CST);
    KeReleaseSpinLockFromDpcLevel(&KiDispatcherLock);
}

extern uint8_t KiBootStack[0x10000];

// Turns the boot code into the first thread of the system process and
// creates the idle thread. Called with interrupts disabled.
void KiInitializeScheduler(void)
{
    for (uint32_t c = 0; c < MAXIMUM_PROCESSORS; c++)
        for (int i = 0; i < MAXIMUM_PRIORITY; i++)
            InitializeListHead(&KiReadySet[c].Queue[i]);
    KeInitializeProcess(&KiSystemProcess, KE_SYSTEM_THREAD_PRIORITY, "System");

    KTHREAD *Boot = &KiInitialThread;
    Boot->InitialStack = (uint64_t)(KiBootStack + sizeof(KiBootStack));
    Boot->StackLimit = 0;                  // static stack: never freed
    InitializeThreadCommon(Boot, &KiSystemProcess, KE_SYSTEM_THREAD_PRIORITY, "Phase0");
    Boot->State = Running;
    KPCR *Pcr = KeGetPcr();
    Pcr->CurrentThread = Boot;

    KiSystemProcess.ActiveProcessors = Pcr->SetMember;
    if (!KiCreateIdleThread(Pcr))
        KeBugCheck(KE_STOP_NO_MEMORY, 4, 0, 0, 0);
    Pcr->IdleThread->State = Ready;        // not running yet: the boot thread is
    KiSchedulerReady = true;
}
