// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel initialisation for the boot processor, called from KiSystemStartup.

#include <onoos/ke.h>
#include <onoos/amd64.h>
#include <onoos/version.h>

#define POOL_TAG(a, b, c, d) ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))

static void PrintBanner(void)
{
    VidSetColor(VID_COLOR_TITLE, VID_COLOR_BG);
    KdPrint("OnoOS %s (%s)\n", ONOOS_VERSION_STRING, ONOOS_ARCH_STRING);
    VidSetColor(VID_COLOR_WARNING, VID_COLOR_BG);
    KdPrint("Development build for virtual machines and testing only. NO WARRANTY.\n\n");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
}

static void Check(bool Ok, const char *What)
{
    VidSetColor(Ok ? VID_COLOR_OK : VID_COLOR_WARNING, VID_COLOR_BG);
    KdPrint("  [%s] ", Ok ? " OK " : "FAIL");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    KdPrint("%s\n", What);
    if (!Ok)
        KeBugCheck(KE_STOP_SELF_TEST_FAILED, 0, 0, 0, 0);
}

static void RunSelfTests(void)
{
    KdPrint("Boot self-tests:\n");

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
    Check(InUse == 0 && Count == 0, "pool: no leaks after the tests");

    // Physical allocator round trip.
    uint64_t Before = MmGetFreePageCount();
    uint64_t Pa = MmAllocatePhysicalPages(16);
    Check(Pa && (Pa & (PAGE_SIZE - 1)) == 0 && MmGetFreePageCount() == Before - 16,
          "pfn: contiguous page allocation");
    MmFreePhysicalPages(Pa, 16);
    Check(MmGetFreePageCount() == Before, "pfn: pages returned");

    Check((KeReadMsr(MSR_EFER) & EFER_NXE) && (KeReadCr0() & CR0_WP),
          "cpu: EFER.NXE and CR0.WP enabled");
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
    KdPrint("ke: GDT, TSS and IDT loaded; NX enabled\n");

    HalMaskLegacyPic();
    KdPrint("hal: legacy 8259 PIC masked\n");

    MmInitialize(Lb);
    ExInitializePool();
    KdPrint("ex: pool ready\n\n");

    RunSelfTests();

    uint64_t InUse, Reserved, Count;
    ExGetPoolStatistics(&InUse, &Reserved, &Count);
    KdPrint("\nMemory: %llu MiB free of %llu MiB usable, pool %llu KiB reserved\n",
            (MmGetFreePageCount() * PAGE_SIZE) >> 20, (MmGetTotalPageCount() * PAGE_SIZE) >> 20,
            Reserved >> 10);

    VidSetColor(VID_COLOR_OK, VID_COLOR_BG);
    KdPrint("\nOnoOS: boot complete\n");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    KdPrint("Nothing more to run yet: the system is halted. You can turn off the VM.\n");
    KeHaltSystem();
}
