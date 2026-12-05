// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Asynchronous procedure calls (APCs) and user-mode context delivery.
//
// The behaviour follows the documented NT model (Microsoft Learn: "Types of
// APCs", "Disabling APCs", "Do waiting threads receive alerts and APCs?";
// "Windows Internals"): see the summary in <onoos/ke.h>.
//
// Delivery of kernel APCs uses the APC_LEVEL software interrupt, a local
// APIC self-IPI on vector 0x1F. The APIC holds it pending while the IRQL
// (CR8) is APC_LEVEL or more, exactly like the DISPATCH_LEVEL interrupt, so
// lowering the IRQL to PASSIVE_LEVEL is enough to run pending APCs. The
// interrupt is requested when an APC is queued to the running thread, by an
// IPI when that thread runs on another processor, when a thread with pending
// APCs is switched in, and when a critical or guarded region ends. A request
// that reaches a processor after its thread changed is harmless: the
// interrupt looks at the current thread's queue only.
//
// User APCs run in user mode: on the way back from a system service, the
// trap frame is saved on the user stack as a CONTEXT record and the thread
// resumes in ntdll!KiUserApcDispatcher, which calls the APC routine and then
// NtContinue(context) to resume where the thread was.

#include <onoos/ke.h>
#include <onoos/hal.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>
#include <onoos/context.h>

// ---------------------------------------------------------------------------
// Queueing
// ---------------------------------------------------------------------------

void KeInitializeApc(KAPC *Apc, KTHREAD *Thread, KKERNEL_ROUTINE KernelRoutine,
                     KRUNDOWN_ROUTINE RundownRoutine, KNORMAL_ROUTINE NormalRoutine,
                     KPROCESSOR_MODE ApcMode, void *NormalContext)
{
    memset(Apc, 0, sizeof(*Apc));
    InitializeListHead(&Apc->ApcListEntry);
    Apc->Thread = Thread;
    Apc->KernelRoutine = KernelRoutine;
    Apc->RundownRoutine = RundownRoutine;
    Apc->NormalRoutine = NormalRoutine;
    Apc->NormalContext = NormalContext;
    // A user APC needs a user routine; without one it is a kernel APC.
    Apc->ApcMode = (uint8_t)(NormalRoutine ? ApcMode : KernelMode);
}

static inline bool IsSpecial(const KAPC *Apc)
{
    return Apc->ApcMode == KernelMode && !Apc->NormalRoutine;
}

// Whether the APC_LEVEL interrupt would deliver at least one kernel APC to
// Thread now (dispatcher lock held). Special APCs are queued ahead of normal
// ones, so the head decides.
bool KiKernelApcDeliverable(KTHREAD *Thread)
{
    if (Thread->ActiveProcess != Thread->Process || Thread->SpecialApcDisable)
        return false;
    LIST_ENTRY *Head = &Thread->ApcListHead[KernelMode];
    if (IsListEmpty(Head))
        return false;
    KAPC *First = CONTAINING_RECORD(Head->Flink, KAPC, ApcListEntry);
    return IsSpecial(First) || (!Thread->KernelApcDisable && !Thread->KernelApcInProgress);
}

// Requests the APC_LEVEL interrupt wherever Thread runs (lock held).
void KiRequestApcInterrupt(KTHREAD *Thread)
{
    if (Thread->State != Running)
        return;                              // checked when it is switched in
    if (Thread->NextProcessor == KeGetCurrentProcessorNumber())
        HalApicSelfIpi(KI_APC_VECTOR);
    else
        KiIpiSend(AFFINITY_MASK(Thread->NextProcessor), KI_IPI_APC);
}

bool KeInsertQueueApc(KAPC *Apc, void *SystemArgument1, void *SystemArgument2, KPRIORITY Increment)
{
    KTHREAD *Thread = Apc->Thread;
    uint64_t OldIrql = KiAcquireDispatcherLock();
    if (Apc->Inserted || !Thread->ApcQueueable) {
        KiReleaseDispatcherLock(OldIrql);
        return false;
    }
    Apc->SystemArgument1 = SystemArgument1;
    Apc->SystemArgument2 = SystemArgument2;
    Apc->Inserted = true;

    KPROCESSOR_MODE Mode = Apc->ApcMode;
    LIST_ENTRY *Head = &Thread->ApcListHead[Mode];
    if (IsSpecial(Apc)) {
        // After the special APCs already queued, before the normal ones.
        LIST_ENTRY *E = Head->Flink;
        while (E != Head && IsSpecial(CONTAINING_RECORD(E, KAPC, ApcListEntry)))
            E = E->Flink;
        InsertBeforeList(E, &Apc->ApcListEntry);
    } else {
        InsertTailList(Head, &Apc->ApcListEntry);
    }

    if (Mode == KernelMode) {
        Thread->KernelApcPending = true;
        if (Thread->State == Running) {
            KiRequestApcInterrupt(Thread);
        } else if (Thread->State == Waiting && Thread->WaitIrql == PASSIVE_LEVEL &&
                   KiKernelApcDeliverable(Thread)) {
            KiUnwaitThread(Thread, STATUS_KERNEL_APC, Increment);
        }
    } else if (Thread->State == Waiting && Thread->WaitMode == UserMode && Thread->Alertable) {
        Thread->UserApcPending = true;
        KiUnwaitThread(Thread, STATUS_USER_APC, Increment);
    }
    KiReleaseDispatcherLock(OldIrql);
    return true;
}

bool KeRemoveQueueApc(KAPC *Apc)
{
    uint64_t OldIrql = KiAcquireDispatcherLock();
    bool Was = Apc->Inserted;
    if (Was) {
        RemoveEntryList(&Apc->ApcListEntry);
        Apc->Inserted = false;
        KTHREAD *Thread = Apc->Thread;
        if (Apc->ApcMode == KernelMode && IsListEmpty(&Thread->ApcListHead[KernelMode]))
            Thread->KernelApcPending = false;
    }
    KiReleaseDispatcherLock(OldIrql);
    return Was;
}

// The current thread is terminating: no more APCs; queued ones get their
// rundown routine (or are simply dropped). PASSIVE_LEVEL.
void KiRundownApcs(KTHREAD *Thread)
{
    LIST_ENTRY Pending;
    InitializeListHead(&Pending);
    uint64_t OldIrql = KiAcquireDispatcherLock();
    Thread->ApcQueueable = false;
    for (int Mode = 0; Mode < 2; Mode++) {
        while (!IsListEmpty(&Thread->ApcListHead[Mode])) {
            LIST_ENTRY *E = RemoveHeadList(&Thread->ApcListHead[Mode]);
            CONTAINING_RECORD(E, KAPC, ApcListEntry)->Inserted = false;
            InsertTailList(&Pending, E);
        }
    }
    Thread->KernelApcPending = Thread->UserApcPending = false;
    KiReleaseDispatcherLock(OldIrql);

    while (!IsListEmpty(&Pending)) {
        KAPC *Apc = CONTAINING_RECORD(RemoveHeadList(&Pending), KAPC, ApcListEntry);
        if (Apc->RundownRoutine)
            Apc->RundownRoutine(Apc);
    }
}

// ---------------------------------------------------------------------------
// Critical and guarded regions
// ---------------------------------------------------------------------------

static void RecheckApcs(KTHREAD *Thread)
{
    uint64_t OldIrql = KiAcquireDispatcherLock();
    if (KiKernelApcDeliverable(Thread)) {
        Thread->KernelApcPending = true;
        HalApicSelfIpi(KI_APC_VECTOR);
    }
    KiReleaseDispatcherLock(OldIrql);
}

void KeEnterCriticalRegion(void)
{
    KeGetCurrentThread()->KernelApcDisable--;
    __asm__ volatile("" ::: "memory");
}

void KeLeaveCriticalRegion(void)
{
    KTHREAD *Thread = KeGetCurrentThread();
    __asm__ volatile("" ::: "memory");
    if (++Thread->KernelApcDisable == 0 && !IsListEmpty(&Thread->ApcListHead[KernelMode]))
        RecheckApcs(Thread);
}

void KeEnterGuardedRegion(void)
{
    KeGetCurrentThread()->SpecialApcDisable--;
    __asm__ volatile("" ::: "memory");
}

void KeLeaveGuardedRegion(void)
{
    KTHREAD *Thread = KeGetCurrentThread();
    __asm__ volatile("" ::: "memory");
    if (++Thread->SpecialApcDisable == 0 && !IsListEmpty(&Thread->ApcListHead[KernelMode]))
        RecheckApcs(Thread);
}

bool KeAreApcsDisabled(void)
{
    KTHREAD *Thread = KeGetCurrentThread();
    return Thread->KernelApcDisable || Thread->SpecialApcDisable || KeGetCurrentIrql() >= APC_LEVEL;
}

bool KeTestAlertThread(KPROCESSOR_MODE Mode)
{
    KTHREAD *Thread = KeGetCurrentThread();
    uint64_t OldIrql = KiAcquireDispatcherLock();
    bool Alerted = Thread->Alerted;
    Thread->Alerted = false;
    if (Mode == UserMode && !IsListEmpty(&Thread->ApcListHead[UserMode]))
        Thread->UserApcPending = true;
    KiReleaseDispatcherLock(OldIrql);
    return Alerted;
}

// ---------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------

static void KiInitializeUserApc(KTRAP_FRAME *Frame, KNORMAL_ROUTINE Routine, void *Context,
                                void *Argument1, void *Argument2);

// Runs at APC_LEVEL. Delivers the kernel APCs, then, if Mode is UserMode and
// a user APC delivery is armed, one user APC (by redirecting Frame).
void KiDeliverApc(KPROCESSOR_MODE Mode, KTRAP_FRAME *Frame)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (!Thread || Thread == KeGetPcr()->IdleThread)
        return;

    for (;;) {
        uint64_t OldIrql = KiAcquireDispatcherLock();
        if (Thread->ActiveProcess != Thread->Process || Thread->SpecialApcDisable) {
            KiReleaseDispatcherLock(OldIrql);   // retried at detach / end of the region
            return;
        }
        LIST_ENTRY *Head = &Thread->ApcListHead[KernelMode];
        if (IsListEmpty(Head)) {
            Thread->KernelApcPending = false;
            KiReleaseDispatcherLock(OldIrql);
            break;
        }
        KAPC *Apc = CONTAINING_RECORD(Head->Flink, KAPC, ApcListEntry);
        bool Special = IsSpecial(Apc);
        if (!Special && (Thread->KernelApcDisable || Thread->KernelApcInProgress)) {
            Thread->KernelApcPending = false;   // re-armed by KeLeaveCriticalRegion
            KiReleaseDispatcherLock(OldIrql);
            break;
        }
        RemoveEntryList(&Apc->ApcListEntry);
        Apc->Inserted = false;
        KKERNEL_ROUTINE KernelRoutine = Apc->KernelRoutine;
        KNORMAL_ROUTINE Normal = Apc->NormalRoutine;
        void *Context = Apc->NormalContext;
        void *A1 = Apc->SystemArgument1, *A2 = Apc->SystemArgument2;
        KiReleaseDispatcherLock(OldIrql);

        // The kernel routine may free the APC: only the copies are used.
        KernelRoutine(Apc, &Normal, &Context, &A1, &A2);
        if (!Special && Normal) {
            Thread->KernelApcInProgress = true;
            KeLowerIrql(PASSIVE_LEVEL);
            Normal(Context, A1, A2);
            KIRQL Ignored;
            KeRaiseIrql(APC_LEVEL, &Ignored);
            Thread->KernelApcInProgress = false;
        }
    }

    if (Mode != UserMode || !Frame || !Thread->UserApcPending)
        return;
    uint64_t OldIrql = KiAcquireDispatcherLock();
    Thread->UserApcPending = false;
    LIST_ENTRY *Head = &Thread->ApcListHead[UserMode];
    if (IsListEmpty(Head)) {
        KiReleaseDispatcherLock(OldIrql);
        return;
    }
    KAPC *Apc = CONTAINING_RECORD(RemoveHeadList(Head), KAPC, ApcListEntry);
    Apc->Inserted = false;
    KKERNEL_ROUTINE KernelRoutine = Apc->KernelRoutine;
    KNORMAL_ROUTINE Normal = Apc->NormalRoutine;
    void *Context = Apc->NormalContext;
    void *A1 = Apc->SystemArgument1, *A2 = Apc->SystemArgument2;
    KiReleaseDispatcherLock(OldIrql);

    KernelRoutine(Apc, &Normal, &Context, &A1, &A2);
    if (Normal)
        KiInitializeUserApc(Frame, Normal, Context, A1, A2);
}

// The APC_LEVEL software interrupt (vector 0x1F). The hardware only
// delivers it at PASSIVE_LEVEL.
void KiApcInterrupt(KTRAP_FRAME *Frame)
{
    KPCR *Pcr = KeGetPcr();
    Pcr->ApcInterruptCount++;
    KIRQL OldIrql = KeGetCurrentIrql();
    KiSetIrql(APC_LEVEL);
    HalApicEoi();
    KeEnableInterrupts();
    KiDeliverApc(KiFrameMode(Frame), Frame);
    KeDisableInterrupts();
    KiSetIrql(OldIrql);
}

// ---------------------------------------------------------------------------
// User-mode context: user APC frames and NtContinue
// ---------------------------------------------------------------------------

#define USER_RFLAGS_MASK  0x00000CD5ULL    // CF PF AF ZF SF DF OF: what user mode may set
#define RFLAGS_FIXED      0x00000202ULL    // reserved bit 1, IF

static uint32_t KiMxcsrMask(void)
{
    static uint32_t Mask;
    if (!Mask) {
        KFX_SAVE_AREA Area;
        __asm__ volatile("fxsave64 %0" : "=m"(Area));
        Mask = *(uint32_t *)&Area.Data[28];
        if (!Mask)
            Mask = 0xFFBF;      // default when the processor reports none (SDM 10.5.1.2)
    }
    return Mask;
}

// Fills Context from the trap frame and the current x87/SSE state (the
// kernel itself does not use SSE, so the registers hold user values).
static void KiFrameToContext(const KTRAP_FRAME *Frame, CONTEXT *Context)
{
    memset(Context, 0, sizeof(*Context));
    Context->ContextFlags = CONTEXT_FULL;
    Context->Rax = Frame->Rax; Context->Rcx = Frame->Rcx; Context->Rdx = Frame->Rdx;
    Context->Rbx = Frame->Rbx; Context->Rsp = Frame->Rsp; Context->Rbp = Frame->Rbp;
    Context->Rsi = Frame->Rsi; Context->Rdi = Frame->Rdi;
    Context->R8 = Frame->R8; Context->R9 = Frame->R9; Context->R10 = Frame->R10;
    Context->R11 = Frame->R11; Context->R12 = Frame->R12; Context->R13 = Frame->R13;
    Context->R14 = Frame->R14; Context->R15 = Frame->R15;
    Context->Rip = Frame->Rip;
    Context->EFlags = (uint32_t)Frame->RFlags;
    Context->SegCs = (uint16_t)Frame->SegCs;
    Context->SegSs = (uint16_t)Frame->SegSs;
    Context->SegDs = Context->SegEs = KGDT_R3_DATA | RPL_USER;
    Context->SegFs = Context->SegGs = KGDT_R3_DATA | RPL_USER;
    KFX_SAVE_AREA Fx;
    __asm__ volatile("fxsave64 %0" : "=m"(Fx));
    memcpy(&Context->FltSave, &Fx, sizeof(Fx));
    Context->MxCsr = *(uint32_t *)&Fx.Data[24];
}

// Redirects a user-mode return to ntdll!KiUserApcDispatcher with a CONTEXT
// of the interrupted state on the user stack. The record's home area holds
// the call: P1Home = context, P2Home/P3Home = arguments, P4Home = routine.
static void KiInitializeUserApc(KTRAP_FRAME *Frame, KNORMAL_ROUTINE Routine, void *Context,
                                void *Argument1, void *Argument2)
{
    KTHREAD *Thread = KeGetCurrentThread();
    uint64_t Dispatcher = Thread->Process->UserApcDispatcher;
    if (!Dispatcher || KiFrameMode(Frame) != UserMode)
        return;

    CONTEXT Record;             // 1.2 KiB of the 32 KiB kernel stack
    KiFrameToContext(Frame, &Record);
    Record.P1Home = (uint64_t)Context;
    Record.P2Home = (uint64_t)Argument1;
    Record.P3Home = (uint64_t)Argument2;
    Record.P4Home = (uint64_t)Routine;
    uint64_t Sp = ALIGN_DOWN(Frame->Rsp - sizeof(CONTEXT), 16);
    NTSTATUS Status = Sp < Frame->Rsp ? MmCopyToUser((void *)Sp, &Record, sizeof(Record))
                                      : STATUS_ACCESS_VIOLATION;
    if (!NT_SUCCESS(Status)) {
        // No room on the user stack: as on Windows, the thread cannot go on.
        if (KeUserExceptionHandler)
            KeUserExceptionHandler(Frame, STATUS_STACK_OVERFLOW, Sp);
        return;
    }
    Frame->Rsp = Sp;
    Frame->Rip = Dispatcher;
    Frame->RFlags = (Frame->RFlags & USER_RFLAGS_MASK & ~0x400ULL) | RFLAGS_FIXED;   // DF clear
}

void KiCetDiscardServiceReturn(const KTRAP_FRAME *Frame);

// NtContinue's kernel part: replaces the user-mode state of the current
// system call with Context (already copied to kernel memory) and makes the
// return path restore every register (IRETQ). Returns
// STATUS_INVALID_PARAMETER for an unusable context.
NTSTATUS KeContinue(KTRAP_FRAME *Frame, const CONTEXT *Context)
{
    if (!Frame || KiFrameMode(Frame) != UserMode)
        return STATUS_INVALID_PARAMETER;
    if (Context->Rip >= MM_USER_PROBE_ADDRESS || Context->Rsp >= MM_USER_PROBE_ADDRESS)
        return STATUS_INVALID_PARAMETER;

    if (Context->ContextFlags & CONTEXT_FLOATING_POINT) {
        KFX_SAVE_AREA Fx;
        memcpy(&Fx, &Context->FltSave, sizeof(Fx));
        *(uint32_t *)&Fx.Data[24] &= KiMxcsrMask();     // FXRSTOR faults on reserved bits
        __asm__ volatile("fxrstor64 %0" : : "m"(Fx));
    }
    if (Context->ContextFlags & CONTEXT_INTEGER) {
        Frame->Rax = Context->Rax; Frame->Rcx = Context->Rcx; Frame->Rdx = Context->Rdx;
        Frame->Rbx = Context->Rbx; Frame->Rbp = Context->Rbp; Frame->Rsi = Context->Rsi;
        Frame->Rdi = Context->Rdi; Frame->R8 = Context->R8; Frame->R9 = Context->R9;
        Frame->R10 = Context->R10; Frame->R11 = Context->R11; Frame->R12 = Context->R12;
        Frame->R13 = Context->R13; Frame->R14 = Context->R14; Frame->R15 = Context->R15;
    }
    if (Context->ContextFlags & CONTEXT_CONTROL) {
        KiCetDiscardServiceReturn(Frame);     // NtContinue never returns to its caller
        Frame->Rip = Context->Rip;
        Frame->Rsp = Context->Rsp;
        Frame->RFlags = (Context->EFlags & USER_RFLAGS_MASK) | RFLAGS_FIXED;
        Frame->SegCs = KGDT_R3_CODE | RPL_USER;
        Frame->SegSs = KGDT_R3_DATA | RPL_USER;
    }
    Frame->ErrorCode = KI_FRAME_FULL_RESTORE;
    return STATUS_SUCCESS;
}
