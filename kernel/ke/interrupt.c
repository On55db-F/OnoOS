// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Interrupt dispatch (vectors 32-255) and the per-processor DPC queues.
//
// On entry the hardware has already masked lower and equal priority vectors
// through the APIC in-service register. The handler sets CR8 to the vector's
// IRQL (vector >> 4) so that KeGetCurrentIrql() is right inside service
// routines, re-enables interrupts so that higher IRQLs can nest, runs the
// connected routines, sends EOI and restores the interrupted IRQL.

#include <onoos/ke.h>
#include <onoos/hal.h>
#include <onoos/amd64.h>

static LIST_ENTRY KiInterruptLists[256];
static KSPIN_LOCK KiInterruptLock;
static bool KiInterruptsReady;

void KiInitializeInterrupts(void)
{
    for (unsigned v = 0; v < 256; v++)
        InitializeListHead(&KiInterruptLists[v]);
    KiInterruptsReady = true;
}

// ---------------------------------------------------------------------------
// DPCs
// ---------------------------------------------------------------------------

void KeInitializeDpc(KDPC *Dpc, KDEFERRED_ROUTINE Routine, void *Context)
{
    InitializeListHead(&Dpc->DpcListEntry);
    Dpc->DeferredRoutine = Routine;
    Dpc->DeferredContext = Context;
    Dpc->SystemArgument1 = Dpc->SystemArgument2 = NULL;
    Dpc->DpcData = NULL;
    Dpc->TargetProcessor = KE_DPC_CURRENT_PROCESSOR;
}

void KeSetTargetProcessorDpc(KDPC *Dpc, uint32_t Number)
{
    Dpc->TargetProcessor = Number;
}

void KiRequestDispatchInterrupt(void)
{
    if (KiInterruptsReady)
        HalApicSelfIpi(KI_DISPATCH_VECTOR);
}

// A DPC is on at most one processor's queue: DpcData names that processor
// and is only changed under its DpcLock (taken with interrupts disabled).
bool KeInsertQueueDpc(KDPC *Dpc, void *Arg1, void *Arg2)
{
    bool Enabled = KeDisableInterruptsSave();
    KPCR *Self = KeGetPcr();
    KPCR *Pcr = Self;
    uint32_t Target = Dpc->TargetProcessor;
    if (Target != KE_DPC_CURRENT_PROCESSOR && Target < MAXIMUM_PROCESSORS &&
        (KeActiveProcessors & AFFINITY_MASK(Target)))
        Pcr = KiProcessorBlock[Target];

    KeAcquireSpinLockAtDpcLevel(&Pcr->DpcLock);
    KPCR *Expected = NULL;
    bool Queued = __atomic_compare_exchange_n(&Dpc->DpcData, &Expected, Pcr, false, __ATOMIC_ACQUIRE,
                                              __ATOMIC_RELAXED);
    if (Queued) {
        Dpc->SystemArgument1 = Arg1;
        Dpc->SystemArgument2 = Arg2;
        InsertTailList(&Pcr->DpcListHead, &Dpc->DpcListEntry);
    }
    KeReleaseSpinLockFromDpcLevel(&Pcr->DpcLock);
    if (Queued) {
        if (Pcr == Self)
            KiRequestDispatchInterrupt();
        else
            KiIpiSend(Pcr->SetMember, KI_IPI_DPC);
    }
    KeRestoreInterrupts(Enabled);
    return Queued;
}

bool KeRemoveQueueDpc(KDPC *Dpc)
{
    bool Enabled = KeDisableInterruptsSave();
    bool Was = false;
    KPCR *Pcr = __atomic_load_n(&Dpc->DpcData, __ATOMIC_ACQUIRE);
    if (Pcr) {
        KeAcquireSpinLockAtDpcLevel(&Pcr->DpcLock);
        if (Dpc->DpcData == Pcr) {
            RemoveEntryList(&Dpc->DpcListEntry);
            __atomic_store_n(&Dpc->DpcData, NULL, __ATOMIC_RELEASE);
            Was = true;
        }
        KeReleaseSpinLockFromDpcLevel(&Pcr->DpcLock);
    }
    KeRestoreInterrupts(Enabled);
    return Was;
}

// Runs every queued DPC. Called at DISPATCH_LEVEL with interrupts enabled.
void KiRetireDpcList(void)
{
    KPCR *Pcr = KeGetPcr();
    for (;;) {
        KeDisableInterrupts();
        KeAcquireSpinLockAtDpcLevel(&Pcr->DpcLock);
        if (IsListEmpty(&Pcr->DpcListHead)) {
            KeReleaseSpinLockFromDpcLevel(&Pcr->DpcLock);
            KeEnableInterrupts();
            return;
        }
        KDPC *Dpc = CONTAINING_RECORD(RemoveHeadList(&Pcr->DpcListHead), KDPC, DpcListEntry);
        KDEFERRED_ROUTINE Routine = Dpc->DeferredRoutine;
        void *Context = Dpc->DeferredContext, *A1 = Dpc->SystemArgument1, *A2 = Dpc->SystemArgument2;
        __atomic_store_n(&Dpc->DpcData, NULL, __ATOMIC_RELEASE);
        KeReleaseSpinLockFromDpcLevel(&Pcr->DpcLock);
        KeEnableInterrupts();

        Pcr->InDpc = true;
        Routine(Dpc, Context, A1, A2);
        Pcr->InDpc = false;
        Pcr->DpcCount++;
        if (KeGetCurrentIrql() != DISPATCH_LEVEL)
            KeBugCheck(KE_STOP_IRQL_NOT_LESS_OR_EQUAL, KeGetCurrentIrql(), (uint64_t)Routine, 3, 0);
    }
}

// ---------------------------------------------------------------------------
// Service routines
// ---------------------------------------------------------------------------

NTSTATUS KeConnectInterrupt(KINTERRUPT *Interrupt)
{
    if (Interrupt->Vector < KI_DEVICE_VECTOR_MIN || Interrupt->Vector > 0xFE || !Interrupt->ServiceRoutine)
        return STATUS_INVALID_PARAMETER;
    Interrupt->Irql = (KIRQL)(Interrupt->Vector >> 4);
    KeInitializeSpinLock(&Interrupt->SpinLock);
    KIRQL Old = KeAcquireSpinLockRaiseToIrql(&KiInterruptLock, HIGH_LEVEL);
    InsertTailList(&KiInterruptLists[Interrupt->Vector], &Interrupt->InterruptListEntry);
    Interrupt->Connected = true;
    KeReleaseSpinLock(&KiInterruptLock, Old);
    return STATUS_SUCCESS;
}

void KeDisconnectInterrupt(KINTERRUPT *Interrupt)
{
    KIRQL Old = KeAcquireSpinLockRaiseToIrql(&KiInterruptLock, HIGH_LEVEL);
    if (Interrupt->Connected) {
        RemoveEntryList(&Interrupt->InterruptListEntry);
        Interrupt->Connected = false;
    }
    KeReleaseSpinLock(&KiInterruptLock, Old);
}

KIRQL KeAcquireInterruptSpinLock(KINTERRUPT *Interrupt)
{
    return KeAcquireSpinLockRaiseToIrql(&Interrupt->SpinLock, Interrupt->Irql);
}

void KeReleaseInterruptSpinLock(KINTERRUPT *Interrupt, KIRQL OldIrql)
{
    KeReleaseSpinLock(&Interrupt->SpinLock, OldIrql);
}

bool KeSynchronizeExecution(KINTERRUPT *Interrupt, bool (*Routine)(void *Context), void *Context)
{
    KIRQL Old = KeAcquireInterruptSpinLock(Interrupt);
    bool Result = Routine(Context);
    KeReleaseInterruptSpinLock(Interrupt, Old);
    return Result;
}

static uint64_t KiUnexpectedInterrupts;

void KiInterruptDispatch(KTRAP_FRAME *Frame)
{
    unsigned Vector = (unsigned)Frame->Vector;
    KPCR *Pcr = KeGetPcr();
    Pcr->InterruptCount++;

    if (Vector == KI_SPURIOUS_VECTOR)
        return;     // no EOI for the spurious vector

    KIRQL OldIrql = KeGetCurrentIrql();
    KIRQL Irql = (KIRQL)(Vector >> 4);
    if (Irql > OldIrql)
        KiSetIrql(Irql);

    if (Vector == KI_DISPATCH_VECTOR) {
        HalApicEoi();
        KeEnableInterrupts();
        KiDispatchInterrupt();        // may switch threads and come back later
        KeDisableInterrupts();
        KiSetIrql(OldIrql);
        return;
    }

#ifdef ONOOS_DEBUG_LAZY_SELF_IPI
    HalFlushLazySelfIpis();     // the "VM exit" at which held-back self-IPIs go out
#endif
    if (Vector == KI_CLOCK_VECTOR) {
        KiClockInterrupt(Frame);
    } else if (Vector == KI_IPI_VECTOR) {
        KiIpiInterrupt();
    } else if (Vector == KI_APIC_ERROR_VECTOR) {
        KdPrint("hal: local APIC error interrupt\n");
    } else {
        KeEnableInterrupts();
        bool Handled = false;
        LIST_ENTRY *Head = &KiInterruptLists[Vector];
        for (LIST_ENTRY *E = Head->Flink; E != Head; E = E->Flink) {
            KINTERRUPT *Int = CONTAINING_RECORD(E, KINTERRUPT, InterruptListEntry);
            KeAcquireSpinLockAtDpcLevel(&Int->SpinLock);
            bool Mine = Int->ServiceRoutine(Int, Int->ServiceContext);
            KeReleaseSpinLockFromDpcLevel(&Int->SpinLock);
            if (Mine) {
                Int->Count++;
                Handled = true;
                break;
            }
        }
        KeDisableInterrupts();
        if (!Handled && KiUnexpectedInterrupts++ < 8)
            KdPrint("ke: unexpected interrupt on vector 0x%02X\n", Vector);
    }

    HalApicEoi();
    KiSetIrql(OldIrql);
}
