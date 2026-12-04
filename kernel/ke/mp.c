// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Multiprocessor support: starting the application processors, inter-
// processor interrupts (IPIs), generic cross-processor calls and TLB
// shootdown.
//
// Start-up follows the Intel SDM vol. 3, chapter 9.4 (MP initialisation):
// the processors listed as enabled in the ACPI MADT are started one by one
// with INIT-SIPI-SIPI on a real-mode trampoline (ke/amd64/apstart.S). Each
// one switches to the kernel's page tables, loads its own GDT, TSS and KPCR,
// programs its local APIC and timer and becomes its idle thread.
//
// IPIs use one vector (KI_IPI_VECTOR, IPI_LEVEL). The reason travels in the
// target's KPCR.IpiRequests bits; a cross-processor call carries its routine
// in a single global packet, serialised by a lock that is acquired with
// interrupts enabled so that two processors calling each other cannot
// deadlock (the one spinning on the lock still answers IPIs).

#include <onoos/ke.h>
#include <onoos/hal.h>
#include <onoos/acpi.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>

volatile uint32_t KeNumberProcessors = 1;
volatile KAFFINITY KeActiveProcessors = 1;
KPCR *KiProcessorBlock[MAXIMUM_PROCESSORS];

KPCR *KiAllocateProcessorTables(uint32_t Number);
void KiInitializeApplicationProcessorState(void);
void KiInitializeSystemCalls(void);
void KiIdleLoop(void *Context);
KTHREAD *KiCreateIdleThread(KPCR *Pcr);

extern const uint8_t KiApTrampolineStart[], KiApTrampolineEnd[], KiApTrampolineData[];
extern const uint8_t KiApTrampolineProtected[], KiApTrampolineLong[];

typedef struct PACKED {
    uint64_t Cr3;
    uint64_t Entry;
    uint64_t Stack;
    uint64_t Argument;
    uint16_t GdtLimit;
    uint32_t GdtBase;
    uint16_t Pad0;
    uint32_t PmOffset;
    uint16_t PmSelector;
    uint16_t Pad1;
    uint32_t LmOffset;
    uint16_t LmSelector;
    uint16_t Pad2;
    uint64_t Gdt[4];
} KI_AP_DATA;

_Static_assert(sizeof(KI_AP_DATA) == 0x58, "must match ke/amd64/apstart.S");

static uint64_t KiPatValue;

// ---------------------------------------------------------------------------
// IPIs
// ---------------------------------------------------------------------------

void KiIpiSend(KAFFINITY Set, uint64_t Request)
{
    Set &= KeActiveProcessors;
    while (Set) {
        uint32_t Cpu = (uint32_t)__builtin_ctzll(Set);
        Set &= Set - 1;
        KPCR *Pcr = KiProcessorBlock[Cpu];
        __atomic_or_fetch(&Pcr->IpiRequests, Request, __ATOMIC_SEQ_CST);
        HalSendIpi(Pcr->ApicId, KI_IPI_VECTOR);
    }
}

static struct {
    volatile uint64_t Lock;          // 0 = free
    KIPI_ROUTINE Routine;
    void *Context;
    volatile KAFFINITY Pending;      // processors that have not run it yet
} KiIpiPacket;

static volatile bool KiFrozen;

// IPI_LEVEL, interrupts disabled.
void KiIpiInterrupt(void)
{
    KPCR *Pcr = KeGetPcr();
    Pcr->IpiCount++;
    uint64_t Requests = __atomic_exchange_n(&Pcr->IpiRequests, 0, __ATOMIC_SEQ_CST);

    if (Requests & KI_IPI_FREEZE) {
        for (;;)
            KeHalt();
    }
    if (Requests & KI_IPI_CALL) {
        KiIpiPacket.Routine(KiIpiPacket.Context);
        __atomic_and_fetch(&KiIpiPacket.Pending, ~Pcr->SetMember, __ATOMIC_SEQ_CST);
    }
    if (Requests & KI_IPI_RESCHEDULE) {
        Pcr->ReschedulePending = true;
        KiRequestDispatchInterrupt();
    }
    if (Requests & KI_IPI_DPC)
        KiRequestDispatchInterrupt();
    if (Requests & KI_IPI_APC) {
        KTHREAD *Thread = Pcr->CurrentThread;
        if (Thread && Thread->KernelApcPending)
            HalApicSelfIpi(KI_APC_VECTOR);
    }
}

void KeIpiGenericCall(KAFFINITY Set, KIPI_ROUTINE Routine, void *Context)
{
    KIRQL OldIrql = KeRaiseIrqlToDpcLevel();     // no migration from here on
    KPCR *Pcr = KeGetPcr();
    Set &= KeActiveProcessors;
    KAFFINITY Others = Set & ~Pcr->SetMember;

    if (Others) {
        if (!KeAreInterruptsEnabled())
            KeBugCheck(KE_STOP_IRQL_NOT_LESS_OR_EQUAL, KeGetCurrentIrql(), (uint64_t)Routine, 4, 0);
        uint64_t Expected = 0;
        while (!__atomic_compare_exchange_n(&KiIpiPacket.Lock, &Expected, 1, false, __ATOMIC_ACQUIRE,
                                            __ATOMIC_RELAXED)) {
            Expected = 0;
            KePause();   // interrupts stay enabled: other packets reach us meanwhile
        }
        KiIpiPacket.Routine = Routine;
        KiIpiPacket.Context = Context;
        __atomic_store_n(&KiIpiPacket.Pending, Others, __ATOMIC_SEQ_CST);
        KiIpiSend(Others, KI_IPI_CALL);
    }

    if (Set & Pcr->SetMember) {
        bool Enabled = KeDisableInterruptsSave();
        Routine(Context);
        KeRestoreInterrupts(Enabled);
    }

    if (Others) {
        while (__atomic_load_n(&KiIpiPacket.Pending, __ATOMIC_ACQUIRE))
            KePause();
        __atomic_store_n(&KiIpiPacket.Lock, 0, __ATOMIC_RELEASE);
    }
    KeLowerIrql(OldIrql);
}

// Called by KeBugCheck: stops every other processor with an NMI, which gets
// through even with interrupts disabled.
void KiFreezeOtherProcessors(void)
{
    KiFrozen = true;
    if (KeNumberProcessors > 1)
        HalSendNmiAllButSelf();
}

bool KiIsFrozen(void)
{
    return KiFrozen;
}

// ---------------------------------------------------------------------------
// TLB shootdown
// ---------------------------------------------------------------------------

typedef struct {
    uint64_t Va;
    uint64_t Pages;     // 0 = whole TLB
} KI_FLUSH;

static void KiFlushTlbLocal(const KI_FLUSH *F)
{
    if (!F->Pages || F->Pages > KE_FLUSH_SINGLE_LIMIT) {
        uint64_t Cr4 = KeReadCr4();
        if (Cr4 & CR4_PGE) {                    // also drops global entries
            KeWriteCr4(Cr4 & ~CR4_PGE);
            KeWriteCr4(Cr4);
        } else {
            KeWriteCr3(KeReadCr3());
        }
        return;
    }
    for (uint64_t i = 0; i < F->Pages; i++)
        KeInvalidatePage(F->Va + i * PAGE_SIZE);
}

static void KiFlushTlbRoutine(void *Context)
{
    KiFlushTlbLocal(Context);
}

static void KiFlush(KPROCESS *Process, uint64_t Va, uint64_t Pages, bool Kernel)
{
    KI_FLUSH F = { Va, Pages };
    if (KeNumberProcessors == 1) {
        KiFlushTlbLocal(&F);
        return;
    }
    // The caller's PTE store must be visible before the set is read; a
    // processor that joins the set later loads CR3 after joining.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    KAFFINITY Set = (Kernel || !Process) ? KeActiveProcessors : Process->ActiveProcessors;
    KIRQL OldIrql = KeRaiseIrqlToDpcLevel();
    // The current processor flushes too when it uses the address space (an
    // attached thread may have Process loaded without being in its set yet).
    KTHREAD *Thread = KeGetCurrentThread();
    if (Kernel || !Process || (Thread && Thread->ActiveProcess == Process))
        Set |= KeGetPcr()->SetMember;
    if (Set)
        KeIpiGenericCall(Set, KiFlushTlbRoutine, &F);
    KeLowerIrql(OldIrql);
}

void KeFlushTlbRange(KPROCESS *Process, uint64_t Va, uint64_t Pages)
{
    if (!Pages)
        return;
    bool Kernel = Va >= 0xFFFF800000000000ULL;
    KiFlush(Process, ALIGN_DOWN(Va, PAGE_SIZE), Pages, Kernel);
}

void KeFlushProcessTlb(KPROCESS *Process)
{
    KiFlush(Process, 0, 0, Process == NULL);
}

// ---------------------------------------------------------------------------
// Application processor start-up
// ---------------------------------------------------------------------------

// First C code of an application processor: on its idle thread's stack,
// with the trampoline's page tables, interrupts disabled.
static NORETURN void KiStartApplicationProcessor(KPCR *Pcr)
{
    KeWriteCr3(MmGetKernelDirectoryTableBase());
    KiInitializeApplicationProcessorState();
    __asm__ volatile("wbinvd" ::: "memory");
    KeWriteMsr(MSR_PAT, KiPatValue);
    KeWriteCr3(KeReadCr3());
    KiInitializeProcessorTables(Pcr);
    KiInitializeSystemCalls();

    KTHREAD *Idle = Pcr->IdleThread;
    Pcr->CurrentThread = Idle;
    KiSetKernelStack(Idle->InitialStack);

    HalInitializeLocalApicProcessor();      // IRQL is HIGH_LEVEL from here
    HalStartClock(KE_CLOCK_HZ);
    KiProcessorStarted();                   // joins the scheduler

    __atomic_store_n(&Pcr->Started, true, __ATOMIC_RELEASE);
    KiSetIrql(PASSIVE_LEVEL);
    KeEnableInterrupts();
    KiIdleLoop(NULL);
    for (;;)
        KeHalt();
}

static bool KiProcessorIsStarted(void *Context)
{
    return __atomic_load_n(&((KPCR *)Context)->Started, __ATOMIC_ACQUIRE);
}

// Temporary PML4 for the switch to long mode: the kernel half of the
// kernel's PML4, plus the first 2 MiB mapped at their physical address so
// that the trampoline keeps running when paging comes on.
static uint64_t KiBuildTrampolinePageTables(uint64_t Pages[3])
{
    for (int i = 0; i < 3; i++) {
        Pages[i] = MmAllocatePhysicalPages(1);
        if (!Pages[i] || Pages[i] >= (4ULL << 30)) {
            for (int j = 0; j <= i; j++)
                if (Pages[j])
                    MmFreePhysicalPages(Pages[j], 1);
            return 0;
        }
        memset(MmPhysToVirt(Pages[i]), 0, PAGE_SIZE);
    }
    uint64_t *Pml4 = MmPhysToVirt(Pages[0]);
    uint64_t *Pdpt = MmPhysToVirt(Pages[1]);
    uint64_t *Pd = MmPhysToVirt(Pages[2]);
    const uint64_t *Kernel = MmPhysToVirt(MmGetKernelDirectoryTableBase());
    for (int i = 256; i < 512; i++)
        Pml4[i] = Kernel[i];
    Pml4[0] = Pages[1] | PTE_PRESENT | PTE_WRITE;
    Pdpt[0] = Pages[2] | PTE_PRESENT | PTE_WRITE;
    Pd[0] = 0 | PTE_PRESENT | PTE_WRITE | PTE_LARGE;      // 0-2 MiB, executable
    return Pages[0];
}

void KeStartAllProcessors(void)
{
    const ACPI_MADT_INFO *Madt = HalAcpiGetMadtInfo();
    if (!Madt || Madt->ProcessorCount <= 1) {
        KdPrint("ke: 1 processor (%s)\n", Madt ? "MADT lists no other" : "no ACPI MADT");
        return;
    }

    uint64_t Trampoline = MiAllocateLowPage();
    uint64_t TablePages[3];
    uint64_t Cr3 = KiBuildTrampolinePageTables(TablePages);
    if (!Trampoline || !Cr3) {
        KdPrint("ke: cannot start other processors (no memory for the trampoline)\n");
        if (Cr3)
            for (int i = 0; i < 3; i++)
                MmFreePhysicalPages(TablePages[i], 1);
        return;
    }
    KiPatValue = KeReadMsr(MSR_PAT);

    size_t CodeSize = (size_t)(KiApTrampolineEnd - KiApTrampolineStart);
    uint8_t *Page = MmPhysToVirt(Trampoline);
    memcpy(Page, KiApTrampolineStart, CodeSize);
    KI_AP_DATA *Data = (KI_AP_DATA *)(Page + (KiApTrampolineData - KiApTrampolineStart));
    Data->Cr3 = Cr3;
    Data->Entry = (uint64_t)KiStartApplicationProcessor;
    Data->GdtBase = (uint32_t)(Trampoline + (KiApTrampolineData - KiApTrampolineStart) +
                               offsetof(KI_AP_DATA, Gdt));
    Data->PmOffset = (uint32_t)(Trampoline + (KiApTrampolineProtected - KiApTrampolineStart));
    Data->LmOffset = (uint32_t)(Trampoline + (KiApTrampolineLong - KiApTrampolineStart));

    uint32_t BootApicId = KeGetPcr()->ApicId;
    uint32_t Next = 1;
    for (uint32_t i = 0; i < Madt->ProcessorCount; i++) {
        const ACPI_PROCESSOR *P = &Madt->Processors[i];
        if (!P->Enabled || P->ApicId == BootApicId)
            continue;
        if (Next >= MAXIMUM_PROCESSORS) {
            KdPrint("ke: more than %u processors, the others stay off\n", MAXIMUM_PROCESSORS);
            break;
        }
        if (!HalIsX2Apic() && P->ApicId > 0xFE) {
            KdPrint("ke: processor with APIC id %u needs x2APIC mode, skipped\n", P->ApicId);
            continue;
        }

        KPCR *Pcr = KiAllocateProcessorTables(Next);
        KTHREAD *Idle = Pcr ? KiCreateIdleThread(Pcr) : NULL;
        if (!Idle) {
            KdPrint("ke: out of memory starting processor %u\n", Next);
            break;
        }
        Pcr->ApicId = P->ApicId;
        KiProcessorBlock[Next] = Pcr;
        Data->Stack = Idle->InitialStack;
        Data->Argument = (uint64_t)Pcr;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);

        HalStartProcessor(P->ApicId, Trampoline, KiProcessorIsStarted, Pcr);
        uint64_t Deadline = KeQueryInterruptTime() + 1000 * 10000ULL;     // 1 s
        while (!KiProcessorIsStarted(Pcr) && KeQueryInterruptTime() < Deadline)
            KePause();
        if (!KiProcessorIsStarted(Pcr)) {
            // Its tables stay allocated: a late start would still use them.
            KdPrint("ke: processor %u (APIC id %u) did not start\n", Next, P->ApicId);
            KiProcessorBlock[Next] = NULL;
            continue;
        }
        Next++;
    }

    for (int i = 0; i < 3; i++)
        MmFreePhysicalPages(TablePages[i], 1);
    KdPrint("ke: %u processor(s) running (MADT lists %u)\n", KeNumberProcessors, Madt->ProcessorCount);
}
