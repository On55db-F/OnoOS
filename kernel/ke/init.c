// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel initialisation for the boot processor, called from KiSystemStartup.

#include <onoos/ke.h>
#include <onoos/hal.h>
#include <onoos/acpi.h>
#include <onoos/mm.h>
#include <onoos/ex.h>
#include <onoos/amd64.h>
#include <onoos/version.h>
#include <onoos/io.h>
#include <onoos/ps.h>
#include <onoos/ci.h>


static void PrintBanner(void)
{
    VidSetColor(VID_COLOR_TITLE, VID_COLOR_BG);
    KdPrint("OnoOS %s (%s)\n", ONOOS_VERSION_STRING, ONOOS_ARCH_STRING);
    VidSetColor(VID_COLOR_WARNING, VID_COLOR_BG);
    KdPrint("Development build for virtual machines and testing only. NO WARRANTY.\n\n");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
}

void KiRunSchedulerSelfTests(void);
void KiRunMultiprocessorSelfTests(void);
void ObRunSelfTests(void);
void SeInitSystem(void);
void SeRunSelfTests(void);
static void KiPhase1Initialize(LOADER_BLOCK *Lb);

void KiSelfTestCheck(bool Ok, const char *What)
{
    VidSetColor(Ok ? VID_COLOR_OK : VID_COLOR_WARNING, VID_COLOR_BG);
    KdPrint("  [%s] ", Ok ? " OK " : "FAIL");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    KdPrint("%s\n", What);
    if (!Ok)
        KeBugCheck(KE_STOP_SELF_TEST_FAILED, 0, 0, 0, 0);
}
#define Check KiSelfTestCheck

static volatile int DpcRuns;
static volatile KIRQL DpcIrql;

static void TestDpcRoutine(KDPC *Dpc, void *Context, void *A1, void *A2)
{
    DpcIrql = KeGetCurrentIrql();
    DpcRuns += (int)(uintptr_t)Context;
}

static void TestInterrupts(void)
{
    KIRQL Old;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    Check(KeGetCurrentIrql() == DISPATCH_LEVEL && Old == PASSIVE_LEVEL, "irql: raise to DISPATCH_LEVEL");

    // A DPC queued at DISPATCH_LEVEL must wait until the IRQL drops.
    KDPC Dpc;
    KeInitializeDpc(&Dpc, TestDpcRoutine, (void *)1);
    DpcRuns = 0;
    KeInsertQueueDpc(&Dpc, NULL, NULL);
    bool Deferred = DpcRuns == 0;
    KeLowerIrql(Old);
    Check(Deferred && DpcRuns == 1 && DpcIrql == DISPATCH_LEVEL,
          "dpc: deferred while at DISPATCH_LEVEL, run at DISPATCH_LEVEL on lowering");

    uint64_t T0 = KeTickCount;
    uint64_t C0 = KeQueryPerformanceCounter(NULL);
    KeStallExecutionProcessor(20000);
    uint64_t Ticks = KeTickCount - T0;
    uint64_t Us = (KeQueryPerformanceCounter(NULL) - C0) * 1000000 / HalTscFrequency();
    KdPrint("  (20 ms stall: %llu clock ticks, %llu us by TSC)\n", Ticks, Us);
    Check(Ticks >= 5 && Us >= 19000, "clock: APIC timer interrupts tick while interrupts are enabled");
}

static void TestSystemVa(void)
{
    uint64_t Limit;
    uint64_t Top = MmCreateKernelStack(KE_KERNEL_STACK_SIZE, &Limit);
    Check(Top && Top - Limit == KE_KERNEL_STACK_SIZE, "mm: kernel stack allocation");
    memset((void *)Limit, 0x5A, KE_KERNEL_STACK_SIZE);
    KiFaultProbe.Faulted = false;
    KiFaultProbe.Armed = true;
    ((void (*)(void))(Limit - 8))();     // the guard page must not be mapped
    KiFaultProbe.Armed = false;
    Check(KiFaultProbe.Faulted && !(KiFaultProbe.ErrorCode & 1), "mm: kernel stack guard page");
    MmDeleteKernelStack(Top, KE_KERNEL_STACK_SIZE);

    uint64_t Pa = MmAllocatePhysicalPages(1);
    uint32_t *Direct = MmPhysToVirt(Pa);
    Direct[3] = 0x0D15EA5E;
    uint32_t *Io = MmMapIoSpace(Pa + 12, 4, MmNonCached);
    Check(Io && *Io == 0x0D15EA5E && MmGetPhysicalAddress(Io) == Pa + 12,
          "mm: MmMapIoSpace maps the right physical page, uncached");
    MmUnmapIoSpace(Io, 4);
    MmFreePhysicalPages(Pa, 1);
}

static void RunSelfTests(void)
{
    KdPrint("Boot self-tests:\n");
    uint64_t InUse0, Reserved0, Count0;
    ExGetPoolStatistics(&InUse0, &Reserved0, &Count0);

    // Exceptions: a breakpoint must come back through the IDT.
    __asm__ volatile("int3");
    Check(true, "IDT: breakpoint exception handled and resumed");

    // NX: calling into pool memory (data) must raise an instruction-fetch
    // page fault (error code bit 4) instead of executing it.
    uint8_t *Data = ExAllocatePoolWithTag(64, POOL_TAG('T', 'e', 's', 't'));
    Check(Data != NULL, "pool: allocation");
    Data[0] = 0xC3;   // RET
    KiFaultProbe.Faulted = false;
    KiFaultProbe.Armed = true;
    ((void (*)(void))Data)();
    KiFaultProbe.Armed = false;
    Check(KiFaultProbe.Faulted && (KiFaultProbe.ErrorCode & 0x10) &&
          KiFaultProbe.Address == (uint64_t)Data,
          "NX: executing from data memory is blocked");

    // Identity map gone: the lower half must be unmapped.
    KiFaultProbe.Faulted = false;
    KiFaultProbe.Armed = true;
    ((void (*)(void))0x100000)();
    KiFaultProbe.Armed = false;
    Check(KiFaultProbe.Faulted && !(KiFaultProbe.ErrorCode & 1),
          "paging: lower half (identity map) is not mapped");

    // Pool: split, free, merge and reuse.
    void *A = ExAllocatePoolWithTag(100, POOL_TAG('T', 'e', 's', 't'));
    void *B = ExAllocatePoolWithTag(5000, POOL_TAG('T', 'e', 's', 't'));
    void *C = ExAllocatePoolWithTag(200000, POOL_TAG('T', 'e', 's', 't'));
    Check(A && B && C && ((uint64_t)A & 15) == 0 && ((uint64_t)B & 15) == 0,
          "pool: small, medium and large allocations, 16-byte aligned");
    memset(C, 0xAB, 200000);
    ExFreePoolWithTag(B, POOL_TAG('T', 'e', 's', 't'));
    ExFreePoolWithTag(A, POOL_TAG('T', 'e', 's', 't'));
    void *D = ExAllocatePoolWithTag(4000, POOL_TAG('T', 'e', 's', 't'));
    Check(D == A, "pool: freed blocks are merged and reused");
    ExFreePoolWithTag(D, 0);
    ExFreePoolWithTag(C, 0);
    ExFreePoolWithTag(Data, 0);

    uint64_t InUse, Reserved, Count;
    ExGetPoolStatistics(&InUse, &Reserved, &Count);
    Check(InUse == InUse0 && Count == Count0, "pool: no leaks after the tests");

    // Physical allocator round trip.
    uint64_t Before = MmGetFreePageCount();
    uint64_t Pa = MmAllocatePhysicalPages(16);
    Check(Pa && (Pa & (PAGE_SIZE - 1)) == 0 && MmGetFreePageCount() == Before - 16,
          "pfn: contiguous page allocation");
    MmFreePhysicalPages(Pa, 16);
    Check(MmGetFreePageCount() == Before, "pfn: pages returned");

    Check((KeReadMsr(MSR_EFER) & EFER_NXE) && (KeReadCr0() & CR0_WP),
          "cpu: EFER.NXE and CR0.WP enabled");

    Check(KeGetPcr()->Self == KeGetPcr() && KeReadMsr(MSR_GS_BASE) == (uint64_t)KeGetPcr(),
          "cpu: KPCR reachable through GS");

    TestInterrupts();
    TestSystemVa();
    KiRunSchedulerSelfTests();
    KiRunMultiprocessorSelfTests();
    ObRunSelfTests();
    SeRunSelfTests();
}

void KiInitializeKernel(uint64_t LoaderBlockPa)
{
    // The loader's tables map all RAM at ONOOS_DIRECT_MAP_BASE too.
    LOADER_BLOCK *Lb = MmPhysToVirt(LoaderBlockPa);

    HalSerialInitialize();
    if (Lb->Signature == ONOOS_LOADER_BLOCK_SIGNATURE)
        VidInitialize(&Lb->Framebuffer);
    PrintBanner();

    if (Lb->Signature != ONOOS_LOADER_BLOCK_SIGNATURE ||
        Lb->Version != ONOOS_LOADER_BLOCK_VERSION ||
        Lb->Size != sizeof(LOADER_BLOCK))
        KeBugCheck(KE_STOP_BAD_LOADER_BLOCK, LoaderBlockPa, Lb->Signature, Lb->Version, Lb->Size);

    KdPrint("ke: kernel at %p (physical %p, %llu KiB)\n", (void *)Lb->KernelVirtualBase,
            (void *)Lb->KernelPhysicalBase, Lb->KernelImageSize >> 10);
    if (Lb->Framebuffer.Base)
        KdPrint("vid: %ux%u framebuffer at %p\n", Lb->Framebuffer.Width, Lb->Framebuffer.Height,
                (void *)Lb->Framebuffer.Base);
    else
        KdPrint("vid: no usable framebuffer, serial console only\n");
    KdPrint("acpi: RSDP %s at %p (revision %u)\n", Lb->AcpiRsdp ? "found" : "not found",
            (void *)Lb->AcpiRsdp, Lb->AcpiRevision);
    if (Lb->CommandLine[0])
        KdPrint("ke: command line: %s\n", Lb->CommandLine);

    KeInitializeProcessor();
    KiInitializeSystemCalls();      // per-processor MSRs: each processor sets its own
    KdPrint("ke: GDT, TSS and IDT loaded; NX enabled\n");

    HalMaskLegacyPic();
    KdPrint("hal: legacy 8259 PIC masked\n");

    MmInitialize(Lb);
    ExInitializePool();
    KdPrint("ex: pool ready\n");

    // Threads: the boot code becomes the first thread of the system process.
    KiInitializeScheduler();
    KdPrint("ke: scheduler ready (%u priorities, %u ms quantum, %u KiB kernel stacks)\n",
            MAXIMUM_PRIORITY, KE_QUANTUM_TICKS * 1000 / KE_CLOCK_HZ, (unsigned)(KE_KERNEL_STACK_SIZE >> 10));

    // Interrupts: local APIC, IOAPIC, clock. IRQL stays HIGH until all is set.
    KiInitializeInterrupts();
    HalAcpiInitialize(Lb);
    HalInitializeLocalApic();
    HalInitializeIoApics();
    HalCalibrateTimers();
    KiInitializeClock();
    KeLowerIrql(PASSIVE_LEVEL);
    KeEnableInterrupts();
    KdPrint("ke: interrupts enabled, IRQL %u\n\n", KeGetCurrentIrql());

    KiPhase1Initialize(Lb);
}

// Phase 1 runs in the initialisation thread at PASSIVE_LEVEL, with
// interrupts, the scheduler, waits and timers available. Executive
// components start here; the thread ends after the boot is complete and the
// processor idles until other threads have work.
static void KiPhase1Initialize(LOADER_BLOCK *Lb)
{
    KeStartAllProcessors();
    ExInitializeWorkerThreads();
    ObInitSystem();
    SeInitSystem();
    ExInitializeExecutiveObjects();
    MmInitSystemPhase1();   // section objects, working-set manager

    RunSelfTests();

    // ACPI, PCI, storage, file systems, keyboard.
    IoInitSystem(Lb);
    MmInitializePagingFile();

    // Loadable drivers: only correctly signed images (docs/CODE-INTEGRITY.md).
    KdPrint("\n");
    CiInitialize();
    IoLoadBootDrivers();
    CiRunSelfTests();

    // User mode: system calls, then the first process (onoinit). Like the
    // session manager on Windows, it must succeed for the boot to complete.
    KdPrint("\n");
    PsInitialize(Lb);
    MmRunSectionSelfTests();
    NTSTATUS InitStatus = PsRunInitialProcess();
    if (!NT_SUCCESS(InitStatus))
        KeBugCheck(KE_STOP_SESSION_INIT_FAILED, (uint64_t)(uint32_t)InitStatus, 0, 0, 0);

    uint64_t InUse, Reserved, Count;
    ExGetPoolStatistics(&InUse, &Reserved, &Count);
    KdPrint("\nMemory: %llu MiB free of %llu MiB usable, pool %llu KiB reserved\n",
            (MmGetFreePageCount() * PAGE_SIZE) >> 20, (MmGetTotalPageCount() * PAGE_SIZE) >> 20,
            Reserved >> 10);
    MM_SYSTEM_STATISTICS Mm;
    MmQuerySystemStatistics(&Mm);
    KdPrint("        %llu KiB in sections (image and file cache), %llu page faults "
            "(%llu demand-zero, %llu copy-on-write, %llu read from files)\n",
            (Mm.SectionPages * PAGE_SIZE) >> 10, Mm.PageFaults, Mm.DemandZeroFaults, Mm.CopyOnWriteFaults,
            Mm.PageReads);

    VidSetColor(VID_COLOR_OK, VID_COLOR_BG);
    KdPrint("\nOnoOS: boot complete\n");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    IoStartConsoleEcho();   // keyboard echo test in its own thread, if a keyboard exists
    KdPrint("Nothing more to run yet: the system is idle. You can turn off the VM.\n");
    KeTerminateThread(STATUS_SUCCESS);
}
