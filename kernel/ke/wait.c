// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Dispatcher objects (events, mutants, semaphores, timers), waits and the
// timer list.
//
// Every dispatcher object starts with a DISPATCHER_HEADER: a signal state
// and a list of wait blocks, one per thread waiting on it. Signalling an
// object runs KiWaitTest, which satisfies waits in order (WaitAny: this
// object; WaitAll: only when all the thread's objects are signalled) and
// readies the threads. A wait with a timeout also links a wait block on the
// thread's own timer, so a timeout is just another object becoming
// signalled. Everything here runs under the dispatcher lock.

#include <onoos/ke.h>
#include <onoos/hal.h>

void KiSwapThread(void);
void KiBoostPriority(KTHREAD *Thread, KPRIORITY Increment);
bool KiKernelApcDeliverable(KTHREAD *Thread);

extern volatile uint64_t KiNextTimerDue;
static LIST_ENTRY KiTimerList = { &KiTimerList, &KiTimerList };   // sorted by DueTime

#define TIMER_WAIT_KEY  0x102       // STATUS_TIMEOUT, in the timer's wait block

// ---------------------------------------------------------------------------
// Signal state helpers
// ---------------------------------------------------------------------------

static bool IsSignaledFor(DISPATCHER_HEADER *Object, KTHREAD *Thread)
{
    if (Object->Type == KObjectMutant) {
        KMUTANT *M = (KMUTANT *)Object;
        return Object->SignalState > 0 || M->OwnerThread == Thread;
    }
    return Object->SignalState > 0;
}

// Consumes the signal for Thread. Returns true if a mutant was abandoned.
static bool SatisfyObject(DISPATCHER_HEADER *Object, KTHREAD *Thread)
{
    switch (Object->Type) {
    case KObjectEventSynchronization:
    case KObjectTimerSynchronization:
        Object->SignalState = 0;
        return false;
    case KObjectSemaphore:
        Object->SignalState--;
        return false;
    case KObjectMutant: {
        KMUTANT *M = (KMUTANT *)Object;
        Object->SignalState--;
        if (Object->SignalState == 0) {
            M->OwnerThread = Thread;
            InsertTailList(&Thread->MutantListHead, &M->MutantListEntry);
        }
        bool Abandoned = M->Abandoned;
        M->Abandoned = false;
        return Abandoned;
    }
    default:
        return false;   // notification objects, threads, processes stay signalled
    }
}

void KiRemoveTimer(KTIMER *Timer)
{
    if (!Timer->Inserted)
        return;
    RemoveEntryList(&Timer->TimerListEntry);
    Timer->Inserted = false;
    KiNextTimerDue = IsListEmpty(&KiTimerList) ? ~0ULL
        : CONTAINING_RECORD(KiTimerList.Flink, KTIMER, TimerListEntry)->DueTime;
}

void KiInsertTimer(KTIMER *Timer)
{
    LIST_ENTRY *E = KiTimerList.Flink;
    while (E != &KiTimerList && CONTAINING_RECORD(E, KTIMER, TimerListEntry)->DueTime <= Timer->DueTime)
        E = E->Flink;
    InsertBeforeList(E, &Timer->TimerListEntry);
    Timer->Inserted = true;
    KiNextTimerDue = CONTAINING_RECORD(KiTimerList.Flink, KTIMER, TimerListEntry)->DueTime;
}

// Ends Thread's wait with Status: unlinks all its wait blocks, cancels its
// timeout, applies the priority increment and makes it ready.
void KiUnwaitThread(KTHREAD *Thread, NTSTATUS Status, KPRIORITY Increment)
{
    for (uint32_t i = 0; i < Thread->WaitCount; i++)
        RemoveEntryList(&Thread->WaitBlockList[i].WaitListEntry);
    RemoveEntryList(&Thread->WaitBlock[THREAD_WAIT_OBJECTS].WaitListEntry);
    KiRemoveTimer(&Thread->Timer);
    Thread->WaitCount = 0;
    Thread->WaitStatus = Status;
    KiBoostPriority(Thread, Increment);
    KiReadyThreadLocked(Thread);
}

void KiWaitTest(DISPATCHER_HEADER *Object, KPRIORITY Increment)
{
    LIST_ENTRY *Head = &Object->WaitListHead;
    LIST_ENTRY *E = Head->Flink;
    while (E != Head && Object->SignalState > 0) {
        KWAIT_BLOCK *W = CONTAINING_RECORD(E, KWAIT_BLOCK, WaitListEntry);
        KTHREAD *Thread = W->Thread;
        if (W->WaitType == WaitAny) {
            bool Abandoned = SatisfyObject(Object, Thread);
            NTSTATUS Status = W->WaitKey == TIMER_WAIT_KEY ? STATUS_TIMEOUT
                            : (Abandoned ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0) + W->WaitKey;
            KiUnwaitThread(Thread, Status, Increment);
            E = Head->Flink;
            continue;
        }
        // WaitAll: only when every object of the wait is signalled.
        bool All = true;
        for (uint32_t i = 0; i < Thread->WaitCount && All; i++)
            All = IsSignaledFor(Thread->WaitBlockList[i].Object, Thread);
        if (!All) {
            E = E->Flink;
            continue;
        }
        bool Abandoned = false;
        for (uint32_t i = 0; i < Thread->WaitCount; i++)
            Abandoned |= SatisfyObject(Thread->WaitBlockList[i].Object, Thread);
        KiUnwaitThread(Thread, Abandoned ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0, Increment);
        E = Head->Flink;
    }
}

void KiSignalObject(DISPATCHER_HEADER *Object, KPRIORITY Increment)
{
    Object->SignalState = 1;
    KiWaitTest(Object, Increment);
}

// ---------------------------------------------------------------------------
// Waits
// ---------------------------------------------------------------------------

static uint64_t DueTimeFrom(LARGE_INTEGER Timeout)
{
    uint64_t Now = KeQueryInterruptTime();
    if (Timeout.QuadPart < 0)
        return Now + (uint64_t)(-Timeout.QuadPart);
    LARGE_INTEGER SystemNow;
    KeQuerySystemTime(&SystemNow);
    if (Timeout.QuadPart <= SystemNow.QuadPart)
        return Now;
    return Now + (uint64_t)(Timeout.QuadPart - SystemNow.QuadPart);
}

// Waits, with APCs: a kernel APC queued to the waiting thread (if it waits
// at PASSIVE_LEVEL and may receive it) ends the wait with STATUS_KERNEL_APC
// internally; the APC runs when the IRQL drops and the wait starts again with
// the same absolute deadline, invisible to the caller. A user APC ends an
// alertable user-mode wait with STATUS_USER_APC.
NTSTATUS KeWaitForMultipleObjects(uint32_t Count, void *Objects[], WAIT_TYPE WaitType,
                                  KWAIT_REASON Reason, KPROCESSOR_MODE Mode, bool Alertable,
                                  const LARGE_INTEGER *Timeout, KWAIT_BLOCK *WaitBlockArray)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (Count > MAXIMUM_WAIT_OBJECTS || (Count > THREAD_WAIT_OBJECTS && !WaitBlockArray))
        KeBugCheck(KE_STOP_INVALID_WAIT, Count, (uint64_t)WaitBlockArray, 0, 1);
    KWAIT_BLOCK *Blocks = Count > THREAD_WAIT_OBJECTS ? WaitBlockArray : Thread->WaitBlock;
    bool Poll = Timeout && Timeout->QuadPart == 0;
    uint64_t DueTime = (Timeout && !Poll) ? DueTimeFrom(*Timeout) : 0;

    for (;;) {
        uint64_t OldIrql = KiAcquireDispatcherLock();
        NTSTATUS Status;

        // A kernel APC that may run now goes first: blocking with it
        // pending would delay it until the wait ends.
        if (OldIrql == PASSIVE_LEVEL && Thread->KernelApcPending && KiKernelApcDeliverable(Thread)) {
            HalApicSelfIpi(KI_APC_VECTOR);
            KiReleaseDispatcherLock(OldIrql);
            continue;
        }

        if (Alertable) {
            if (Thread->Alerted) {
                Thread->Alerted = false;
                KiReleaseDispatcherLock(OldIrql);
                return STATUS_ALERTED;
            }
            if (Mode == UserMode && !IsListEmpty(&Thread->ApcListHead[UserMode])) {
                Thread->UserApcPending = true;
                KiReleaseDispatcherLock(OldIrql);
                return STATUS_USER_APC;
            }
        }

        // Already satisfied?
        if (WaitType == WaitAny) {
            for (uint32_t i = 0; i < Count; i++) {
                DISPATCHER_HEADER *O = Objects[i];
                if (IsSignaledFor(O, Thread)) {
                    if (O->Type == KObjectMutant && O->SignalState <= INT32_MIN + 1)
                        KeBugCheck(KE_STOP_MUTEX_NOT_OWNED, (uint64_t)O, 0, 0, 1);
                    Status = (SatisfyObject(O, Thread) ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0) + (NTSTATUS)i;
                    KiReleaseDispatcherLock(OldIrql);
                    return Status;
                }
            }
        } else if (Count) {
            bool All = true;
            for (uint32_t i = 0; i < Count && All; i++)
                All = IsSignaledFor(Objects[i], Thread);
            if (All) {
                bool Abandoned = false;
                for (uint32_t i = 0; i < Count; i++)
                    Abandoned |= SatisfyObject(Objects[i], Thread);
                KiReleaseDispatcherLock(OldIrql);
                return Abandoned ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0;
            }
        }

        if (Poll) {
            KiReleaseDispatcherLock(OldIrql);
            return STATUS_TIMEOUT;
        }
        if (OldIrql >= DISPATCH_LEVEL || Thread == KeGetPcr()->IdleThread)
            KeBugCheck(KE_STOP_INVALID_WAIT, OldIrql, (uint64_t)Thread, 0, 2);

        // Block.
        for (uint32_t i = 0; i < Count; i++) {
            KWAIT_BLOCK *W = &Blocks[i];
            W->Thread = Thread;
            W->Object = Objects[i];
            W->WaitKey = (uint16_t)i;
            W->WaitType = (uint8_t)WaitType;
            InsertTailList(&W->Object->WaitListHead, &W->WaitListEntry);
        }
        Thread->WaitBlockList = Blocks;
        Thread->WaitCount = Count;

        if (Timeout) {
            KTIMER *T = &Thread->Timer;
            T->Header.SignalState = 0;
            T->Period = 0;
            T->Dpc = NULL;
            T->DueTime = DueTime;
            KWAIT_BLOCK *W = &Thread->WaitBlock[THREAD_WAIT_OBJECTS];
            W->Thread = Thread;
            W->Object = &T->Header;
            W->WaitKey = TIMER_WAIT_KEY;
            W->WaitType = WaitAny;
            InsertTailList(&T->Header.WaitListHead, &W->WaitListEntry);
            KiInsertTimer(T);
        }

        Thread->WaitMode = (uint8_t)Mode;
        Thread->WaitReason = (uint8_t)Reason;
        Thread->WaitIrql = (uint8_t)OldIrql;
        Thread->Alertable = Alertable;
        Thread->WaitStatus = STATUS_PENDING;
        Thread->State = Waiting;
        KiSwapThread();

        Status = Thread->WaitStatus;
        KeLowerIrql((KIRQL)OldIrql);    // an APC that interrupted the wait runs here
        if (Status != STATUS_KERNEL_APC)
            return Status;
    }
}

NTSTATUS KeWaitForSingleObject(void *Object, KWAIT_REASON Reason, KPROCESSOR_MODE Mode,
                               bool Alertable, const LARGE_INTEGER *Timeout)
{
    return KeWaitForMultipleObjects(1, &Object, WaitAny, Reason, Mode, Alertable, Timeout, NULL);
}

NTSTATUS KeDelayExecutionThread(KPROCESSOR_MODE Mode, bool Alertable, const LARGE_INTEGER *Interval)
{
    if (Interval->QuadPart == 0) {
        KeYieldExecution();
        return STATUS_SUCCESS;
    }
    NTSTATUS Status = KeWaitForMultipleObjects(0, NULL, WaitAny, DelayExecution, Mode, Alertable,
                                               Interval, NULL);
    return Status == STATUS_TIMEOUT ? STATUS_SUCCESS : Status;
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

static void InitHeader(DISPATCHER_HEADER *H, uint8_t Type, int32_t State)
{
    H->Type = Type;
    H->SignalState = State;
    InitializeListHead(&H->WaitListHead);
}

void KeInitializeEvent(KEVENT *Event, EVENT_TYPE Type, bool State)
{
    InitHeader(&Event->Header, Type == NotificationEvent ? KObjectEventNotification
                                                         : KObjectEventSynchronization, State ? 1 : 0);
}

int32_t KeSetEvent(KEVENT *Event, KPRIORITY Increment, bool Wait)
{
    uint64_t Old = KiAcquireDispatcherLock();
    int32_t Previous = Event->Header.SignalState;
    Event->Header.SignalState = 1;
    KiWaitTest(&Event->Header, Increment);
    KiReleaseDispatcherLock(Old);
    return Previous;
}

int32_t KePulseEvent(KEVENT *Event, KPRIORITY Increment, bool Wait)
{
    uint64_t Old = KiAcquireDispatcherLock();
    int32_t Previous = Event->Header.SignalState;
    Event->Header.SignalState = 1;
    KiWaitTest(&Event->Header, Increment);
    Event->Header.SignalState = 0;
    KiReleaseDispatcherLock(Old);
    return Previous;
}

int32_t KeResetEvent(KEVENT *Event)
{
    return __atomic_exchange_n(&Event->Header.SignalState, 0, __ATOMIC_SEQ_CST);
}

void KeClearEvent(KEVENT *Event)
{
    Event->Header.SignalState = 0;
}

int32_t KeReadStateEvent(KEVENT *Event)
{
    return Event->Header.SignalState;
}

// ---------------------------------------------------------------------------
// Mutants
// ---------------------------------------------------------------------------

void KeInitializeMutant(KMUTANT *Mutant, bool InitialOwner)
{
    InitHeader(&Mutant->Header, KObjectMutant, 1);
    InitializeListHead(&Mutant->MutantListEntry);
    Mutant->OwnerThread = NULL;
    Mutant->Abandoned = false;
    if (InitialOwner) {
        KTHREAD *Thread = KeGetCurrentThread();
        uint64_t Old = KiAcquireDispatcherLock();
        Mutant->Header.SignalState = 0;
        Mutant->OwnerThread = Thread;
        InsertTailList(&Thread->MutantListHead, &Mutant->MutantListEntry);
        KiReleaseDispatcherLock(Old);
    }
}

void KeInitializeMutex(KMUTEX *Mutex, uint32_t Level)
{
    KeInitializeMutant(Mutex, false);
}

// Abandon: release regardless of the owner (used when its owner goes away).
int32_t KeReleaseMutant(KMUTANT *Mutant, KPRIORITY Increment, bool Abandon, bool Wait)
{
    uint64_t Old = KiAcquireDispatcherLock();
    int32_t Previous = Mutant->Header.SignalState;
    if (Abandon) {
        Mutant->Header.SignalState = 1;
        Mutant->Abandoned = true;
    } else {
        if (Mutant->OwnerThread != KeGetCurrentThread()) {
            KiReleaseDispatcherLock(Old);
            KeBugCheck(KE_STOP_MUTEX_NOT_OWNED, (uint64_t)Mutant, (uint64_t)Mutant->OwnerThread, 0, 2);
        }
        Mutant->Header.SignalState++;
    }
    if (Mutant->Header.SignalState == 1) {
        if (Mutant->OwnerThread)
            RemoveEntryList(&Mutant->MutantListEntry);
        Mutant->OwnerThread = NULL;
        KiWaitTest(&Mutant->Header, Increment);
    }
    KiReleaseDispatcherLock(Old);
    return Previous;
}

int32_t KeReleaseMutex(KMUTEX *Mutex, bool Wait)
{
    return KeReleaseMutant(Mutex, 1, false, Wait);
}

int32_t KeReadStateMutant(KMUTANT *Mutant)
{
    return Mutant->Header.SignalState;
}

// ---------------------------------------------------------------------------
// Semaphores
// ---------------------------------------------------------------------------

void KeInitializeSemaphore(KSEMAPHORE *Semaphore, int32_t Count, int32_t Limit)
{
    InitHeader(&Semaphore->Header, KObjectSemaphore, Count);
    Semaphore->Limit = Limit;
}

static NTSTATUS ReleaseSemaphore(KSEMAPHORE *Semaphore, KPRIORITY Increment, int32_t Adjustment,
                                 int32_t *PreviousCount)
{
    uint64_t Old = KiAcquireDispatcherLock();
    int32_t Previous = Semaphore->Header.SignalState;
    if (Adjustment <= 0 || Previous > Semaphore->Limit - Adjustment) {
        KiReleaseDispatcherLock(Old);
        return STATUS_SEMAPHORE_LIMIT_EXCEEDED;
    }
    Semaphore->Header.SignalState = Previous + Adjustment;
    KiWaitTest(&Semaphore->Header, Increment);
    KiReleaseDispatcherLock(Old);
    if (PreviousCount)
        *PreviousCount = Previous;
    return STATUS_SUCCESS;
}

NTSTATUS KeReleaseSemaphoreEx(KSEMAPHORE *Semaphore, int32_t Adjustment, int32_t *PreviousCount)
{
    return ReleaseSemaphore(Semaphore, SEMAPHORE_INCREMENT, Adjustment, PreviousCount);
}

int32_t KeReleaseSemaphore(KSEMAPHORE *Semaphore, KPRIORITY Increment, int32_t Adjustment, bool Wait)
{
    int32_t Previous;
    if (!NT_SUCCESS(ReleaseSemaphore(Semaphore, Increment, Adjustment, &Previous)))
        KeBugCheck(KE_STOP_SEMAPHORE_LIMIT, (uint64_t)Semaphore, (uint64_t)Adjustment, 0, 0);
    return Previous;
}

int32_t KeReadStateSemaphore(KSEMAPHORE *Semaphore)
{
    return Semaphore->Header.SignalState;
}

// ---------------------------------------------------------------------------
// Timers
// ---------------------------------------------------------------------------

void KeInitializeTimerEx(KTIMER *Timer, TIMER_TYPE Type)
{
    InitHeader(&Timer->Header, Type == NotificationTimer ? KObjectTimerNotification
                                                         : KObjectTimerSynchronization, 0);
    InitializeListHead(&Timer->TimerListEntry);
    Timer->DueTime = 0;
    Timer->Dpc = NULL;
    Timer->Period = 0;
    Timer->Inserted = false;
}

void KeInitializeTimer(KTIMER *Timer)
{
    KeInitializeTimerEx(Timer, NotificationTimer);
}

bool KeSetTimerEx(KTIMER *Timer, LARGE_INTEGER DueTime, int32_t PeriodMs, KDPC *Dpc)
{
    uint64_t Old = KiAcquireDispatcherLock();
    bool Was = Timer->Inserted;
    KiRemoveTimer(Timer);
    Timer->Header.SignalState = 0;
    Timer->Dpc = Dpc;
    Timer->Period = PeriodMs > 0 ? (uint32_t)PeriodMs : 0;
    Timer->DueTime = DueTimeFrom(DueTime);
    KiInsertTimer(Timer);
    KiReleaseDispatcherLock(Old);
    return Was;
}

bool KeSetTimer(KTIMER *Timer, LARGE_INTEGER DueTime, KDPC *Dpc)
{
    return KeSetTimerEx(Timer, DueTime, 0, Dpc);
}

bool KeCancelTimer(KTIMER *Timer)
{
    uint64_t Old = KiAcquireDispatcherLock();
    bool Was = Timer->Inserted;
    KiRemoveTimer(Timer);
    KiReleaseDispatcherLock(Old);
    return Was;
}

bool KeReadStateTimer(KTIMER *Timer)
{
    return Timer->Header.SignalState > 0;
}

// Called from the DISPATCH_LEVEL interrupt when the first timer is due.
void KiTimerExpiration(void)
{
    uint64_t Now = KeQueryInterruptTime();
    uint64_t Old = KiAcquireDispatcherLock();
    while (!IsListEmpty(&KiTimerList)) {
        KTIMER *T = CONTAINING_RECORD(KiTimerList.Flink, KTIMER, TimerListEntry);
        if (T->DueTime > Now)
            break;
        KiRemoveTimer(T);
        T->Header.SignalState = 1;
        KiWaitTest(&T->Header, 0);
        if (T->Period) {
            T->DueTime += (uint64_t)T->Period * 10000;
            if (T->DueTime <= Now)
                T->DueTime = Now + (uint64_t)T->Period * 10000;
            KiInsertTimer(T);
        }
        if (T->Dpc)
            KeInsertQueueDpc(T->Dpc, (void *)Now, NULL);
    }
    KiReleaseDispatcherLock(Old);
}
