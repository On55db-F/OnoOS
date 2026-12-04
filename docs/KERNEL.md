# Kernel core design

This note describes the core of the OnoOS kernel: interrupts and IRQL, threads and scheduling, dispatcher objects, virtual memory and the object manager. It is for contributors and for the other parts of the kernel (drivers, `ps/`, system services) that build on these interfaces. The headers in `kernel/include/onoos/` are the reference; this page explains the model behind them.

## Provenance (clean room)

Everything here was written for OnoOS from public documentation:

- Intel 64 and IA-32 Architectures Software Developer's Manual, vol. 3 (paging, PAT, SMEP/SMAP, APIC, interrupts, TSS, multiprocessor initialisation and the INIT-SIPI-SIPI sequence, TLB management) and the AMD64 Architecture Programmer's Manual;
- Intel 82093AA IOAPIC datasheet, Intel 8254 PIT datasheet, the PC/AT CMOS RTC and port 0x61 conventions;
- ACPI specification 6.5 (MADT);
- Microsoft Learn: the Windows driver documentation (IRQLs, spin locks, DPCs, APC types and disabling APCs, critical and guarded regions, "Do waiting threads receive alerts and APCs?", priority boosts and the `*_INCREMENT` constants, processor affinity, dispatcher objects, `KeWaitFor*`, timers, work items, object manager, handles, object names and directories, `OBJECT_ATTRIBUTES`) and the documented native API semantics (`NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`, `ZwCreateSection`, `ZwOpenSection`, `ZwMapViewOfSection`, `ZwUnmapViewOfSection`, `NtQueryInformationProcess`, `CreateFileMapping`/`MapViewOfFile` protection rules, `PROCESS_MEMORY_COUNTERS_EX`, `NTSTATUS` values);
- the Microsoft *PE Format* specification (image layout, section characteristics, base relocations);
- the book *Windows Internals* for the general NT design.

No code from Windows, ReactOS, Wine or any other NT reimplementation was used or read. The structures are OnoOS's own; they follow NT names and semantics but are not binary compatible with Windows kernel structures, which matters to no one but kernel code.

## Interrupts and IRQL

- **IRQL is CR8.** The local APIC task priority masks every vector whose priority class (`vector >> 4`) is at or below the IRQL. Each IRQL therefore owns 16 vectors: `APC_LEVEL` (1) uses vector 0x1F, `DISPATCH_LEVEL` (2) uses vector 0x2F, device interrupts use 0x30-0xCF (IRQL 3-12), the clock 0xD1 (`CLOCK_LEVEL`, 13), IPIs 0xE1 (14), the APIC error and spurious vectors 0xFE/0xFF.
- **`APC_LEVEL` and `DISPATCH_LEVEL` are software interrupts**: local APIC self-IPIs on vectors 0x1F and 0x2F. Queuing a DPC or asking for a reschedule sends 0x2F, a kernel APC for the running thread sends 0x1F; the hardware holds each pending while the IRQL is at or above its level and delivers it as soon as the IRQL drops. No software check is needed in `KeLowerIrql`. Vector 0x1F is in the range Intel reserves for exceptions but never raises, and the local APIC may deliver any vector from 16 up (SDM 11.5.2); the trap dispatcher treats it as the APC interrupt.
- The common interrupt path sets CR8 to the vector's IRQL, re-enables interrupts (so higher IRQLs nest), runs the connected `KINTERRUPT` routines, sends EOI and restores the previous IRQL.
- Drivers connect interrupts with `HalConnectIsaInterrupt`, `HalConnectGsiInterrupt` or `HalConnectMsiInterrupt` (`hal.h`). IOAPIC routing and ISA overrides come from the ACPI MADT, with PC defaults when there is no ACPI.
- The clock is the local APIC timer at 1 kHz, calibrated against the 8254 PIT together with the TSC. `KeQueryInterruptTime` counts ticks (100 ns units); `KeQueryPerformanceCounter` and `KeStallExecutionProcessor` use the TSC. The system time starts from the CMOS RTC.
- Spin locks raise to `DISPATCH_LEVEL` (or to an interrupt's IRQL with `KeAcquireInterruptSpinLock`); they record their owner and stop the system on recursive acquisition.

## Threads and scheduling

- `KTHREAD` holds the saved kernel stack pointer, its 32 KiB kernel stack (with an unmapped guard page below), the FXSAVE area for user-mode x87/SSE state, the user GS base (the TEB), the owning and the active (attached) process, and the wait state. `KPROCESS` holds the page table root, the VADs and the handle table. `ps/` embeds them first in `ETHREAD`/`EPROCESS`.
- The KPCR is reached through GS in kernel mode. Its first fields have fixed offsets for the `SYSCALL` entry: `Self` (0x00), `CurrentThread` (0x08), `KernelRsp` (0x10), `UserRspScratch` (0x18). Entries from user mode do `SWAPGS` and clear `RFLAGS.AC`.
- **Scheduler:** 32 priorities, one global ready queue each and a summary bitmap. Each processor runs the highest-priority ready thread its affinity allows. Equal priorities share a processor in 20 ms quanta. When a thread becomes ready, the scheduler picks a processor for it: an idle one (the one it last ran on first), otherwise the one running the lowest priority below the thread's, and interrupts it (DISPATCH_LEVEL self-interrupt, or a reschedule IPI). Every processor has its own idle thread, which halts it; an idle processor also checks the ready queues on each clock tick, as a safety net.
- **Priority boosts:** a wait satisfied with an increment (`KeSetEvent(Event, Increment, ...)`, `EVENT_INCREMENT`, `IO_KEYBOARD_INCREMENT`, ...) lifts a thread of the dynamic range (1-15) to its base priority plus the increment (at most 15); the boost decays by one level at each quantum end. Real-time priorities (16-31) are never changed.
- **Affinity:** `KeSetAffinityThread`, `KeSetSystemAffinityThread` / `KeRevertToUserAffinityThread`. A running thread outside its new set moves at its processor's next dispatch (at once for the current thread below `DISPATCH_LEVEL`).
- **Switching** happens only at `DISPATCH_LEVEL`: from a wait, a yield, a termination, or the `DISPATCH_LEVEL` interrupt (quantum end, preemption, reschedule IPI). Device and clock interrupts never switch threads themselves. One dispatcher lock protects all scheduler and dispatcher-object state; it is held across the switch and released by the thread that resumes, so a thread put back in a ready queue cannot be picked by another processor before its registers are saved. A terminated thread's stack is freed by the next thread on the same processor, which reads what it needs before releasing the lock (a waiter on another processor may free the `KTHREAD` right after).

## Multiprocessor support

- **Start-up** (`ke/mp.c`, `ke/amd64/apstart.S`): in phase 1 the boot processor starts every processor the ACPI MADT lists as enabled, one at a time, with INIT-SIPI-SIPI (SDM vol. 3, 9.4). The trampoline sits in a usable page below 1 MiB (`MiAllocateLowPage`) and goes real mode → protected mode → long mode with a temporary PML4 (kernel half of the kernel's PML4 plus the first 2 MiB at their physical address). Each processor then loads the kernel's page tables, the boot processor's CR0/CR4 features and PAT, its own GDT, TSS (with its own IST stacks) and KPCR, shares the IDT, sets up its `SYSCALL` MSRs, local APIC (xAPIC or x2APIC like the boot processor) and 1 kHz timer, and becomes its idle thread. Up to 64 processors (`KAFFINITY`).
- **Time:** every processor's timer charges its running thread and ends quanta; only processor 0 counts `KeTickCount` and expires timers (one global timer list).
- **Device interrupts** are all routed to processor 0 for now (IOAPIC and MSI destinations).
- **IPIs:** one vector (0xE1, `IPI_LEVEL`); the reasons are bits in the target's `KPCR.IpiRequests` (reschedule, DPC, APC, call, freeze). `KeIpiGenericCall(Set, Routine, Context)` runs a routine on a set of processors at `IPI_LEVEL` and waits for all of them; its packet lock is taken with interrupts enabled, so two processors calling each other cannot deadlock.
- **TLB shootdown:** `KeFlushTlbRange(Process, Va, Pages)` and `KeFlushProcessTlb(Process)`. Kernel addresses are flushed on every processor; user addresses only on the processors in `KPROCESS.ActiveProcessors`, the set of processors whose CR3 holds that address space. A processor joins the set before loading CR3 and leaves it after loading another, so a shootdown never misses it. Mm's `MiFlushTlbPage` and `MiFlushProcessTlb` go through them. Rule: change the PTE, flush, then free the page.
- **DPCs** are queued on the current processor, or on the one chosen with `KeSetTargetProcessorDpc` (with a DPC IPI). A DPC is on at most one processor's queue (`KDPC.DpcData`), so `KeRemoveQueueDpc` works from any processor.
- **Debug output and bug checks:** `KdPrint` takes a print lock (recursive on one processor) so lines do not interleave. A bug check stops the other processors with an NMI and prints the processor number.
- **Tests:** the boot self-tests check the processor set, IPIs on every processor, one thread per processor meeting at a spinning barrier, affinity moves to each processor, spin locks under contention, TLB shootdown of a remapped kernel page read from another processor, a DPC targeted at the last processor and event round trips between processors. CI boots with 1, 2 and 4 processors (`ONOOS_QEMU_SMP`).

## APCs

- **Kinds** (as documented for Windows): special kernel APCs (kernel routine only, at `APC_LEVEL`), normal kernel APCs (kernel routine at `APC_LEVEL`, then the normal routine at `PASSIVE_LEVEL`) and user APCs (normal routine in user mode). `KeInitializeApc`, `KeInsertQueueApc`, `KeRemoveQueueApc`; special APCs are queued ahead of normal ones. `KeEnterCriticalRegion` holds back normal kernel APCs, `KeEnterGuardedRegion` all kernel APCs. APCs of a thread attached to another process wait until it detaches.
- **Delivery** uses the `APC_LEVEL` software interrupt on the processor running the thread (self-IPI, or an APC IPI to another processor, or when the thread is switched in). A thread blocked at `PASSIVE_LEVEL` that may receive a kernel APC leaves its wait with `STATUS_KERNEL_APC` internally, runs the APC and waits again with the same deadline, invisibly to the caller.
- **User APCs** run only after an alertable user-mode wait (which returns `STATUS_USER_APC`) or `NtTestAlert`. On the way out of the system service, the trap frame is saved on the user stack as a documented x64 `CONTEXT` record (`include/onoos/context.h`) and the thread resumes in `ntdll!KiUserApcDispatcher`, which calls the routine and then `NtContinue(context, TRUE)`; `NtContinue` returns with `IRETQ` to restore every register and delivers the next queued APC. Services: `NtQueueApcThread`, `NtTestAlert`, `NtAlertThread`, `NtContinue`.
- **Thread termination from outside** uses a normal kernel APC: `NtTerminateThread` and `NtTerminateProcess` on another thread or process now work. A terminating thread stops accepting APCs and runs the rundown routine of those still queued.

## Dispatcher objects and waits

- Events (notification and synchronization), mutants (recursive, abandoned when their owner ends), semaphores, timers (one-shot and periodic, with an optional DPC), threads and processes all start with a `DISPATCHER_HEADER`.
- `KeWaitForSingleObject` / `KeWaitForMultipleObjects` support `WaitAny` and `WaitAll`, timeouts (relative or absolute), polling and alerts. A timeout is a wait block on the thread's own timer, so it is handled like any other object becoming signalled.
- Waiting with a nonzero timeout is allowed at `APC_LEVEL` or below; polling (`timeout = 0`) also works at `DISPATCH_LEVEL`.
- Not yet implemented: queue objects (I/O completion), thread suspension.

## Virtual memory

- Each process has a PML4. Its upper half is copied from the kernel's at creation; every upper-half slot has its page directory pointer table from boot on, so the kernel half never needs updating in existing processes.
- Kernel layout: direct map of all physical memory at `0xFFFF800000000000` (read/write, never executable), system VA at `0xFFFFF00000000000` (64 GiB, for `MmMapIoSpace`, kernel stacks and `MmAllocateNonPagedMemory`), kernel image at `0xFFFFF80000000000` (W^X per section).
- The PAT is programmed so that `MmNonCached` maps uncached, `MmWriteCombined` write-combining.
- User space is described by VADs: one per reservation (64 KiB aligned), with each page's commit state and protection. Committed pages get a zeroed physical page on first touch. Guard pages are one-shot; inside the thread's user stack reservation a guard-page fault grows the stack by one page, and the end of the reservation gives `STATUS_STACK_OVERFLOW`.
- The kernel touches user memory only through `MmCopyFromUser`, `MmCopyToUser` and `MmZeroUser`. They check the range, set `RFLAGS.AC` for SMAP, and turn an unresolvable fault (including a non-canonical pointer) into `STATUS_ACCESS_VIOLATION` instead of a crash.
- Physical pages have a reference count next to the allocation bitmap (`MiReferencePage`/`MiReleasePage`): 1 when allocated, one more for every extra user (a section that keeps the page, each process that maps it). A page is freed when the count reaches zero.
- Not yet implemented: paging to disk (there is no page file or swap partition yet), large pages for user memory, ASLR.

## Sections, mapped files and copy-on-write

Code: `kernel/mm/section.c`, `kernel/mm/sectsvc.c`, the fault path in `kernel/mm/virtual.c`.

- A **section** is an object of type `Section`. Its body points to a **segment**: one prototype physical page per page of the section, allocated on first touch and shared by every view. Three kinds:
  - **memory-backed** (`NtCreateSection` with no file): shared memory, zero-filled, kept until the last section object and view are gone;
  - **file** (data view of a file, kernel API `MmCreateSection` with a `FILE_OBJECT`): pages are read from the file on first touch. The file systems are read-only for now, so file sections can be mapped read-only, executable or write-copy, never written through (`STATUS_ACCESS_DENIED`);
  - **image** (`SEC_IMAGE`, kernel API `MmCreateImageSection`): a PE32+ file laid out as in memory. Each page knows which file bytes it holds and its protection (headers read-only, code execute-read, writable sections **write-copy**, W^X enforced). Image segments are **cached by path**, so every process that maps `NTDLL.DLL` uses the same physical pages for it.
- **Views** are VADs of type `MEM_MAPPED` or `MEM_IMAGE` that reference their section. View rules follow `CreateFileMapping`/`MapViewOfFile`: a read/write view needs a writable section, an executable view an executable section, read-only and write-copy views are always possible; the handle must grant the matching `SECTION_MAP_*` rights. The section offset is rounded down to 64 KiB and a view size of 0 maps to the end. An image goes to its preferred base when free; otherwise it is mapped elsewhere and `STATUS_IMAGE_NOT_AT_BASE` is returned.
- **Copy-on-write:** a write-copy page is mapped read-only while it is still the section's page. The first write (from user mode, or from the kernel's user-copy routines) faults; the fault handler copies the page, maps the copy writable and marks the page private, and the protection then reads as `PAGE_READWRITE`. `NtProtectVirtualMemory` on a view without shared write access turns read/write into write-copy, as on Windows.
- **Process creation uses image sections** (`ps/create.c`): the kernel opens the image section of each module (`PsOpenSystemImageSection`), reads its imports and exports through a read-only kernel view (`MmMapViewInSystemSpace`), and maps an image view in the new process. An image that cannot go to its preferred base is relocated in place (`MiRelocateImageView`): only the pages with fixups become private copies.
- Reading a page from a file happens at `PASSIVE_LEVEL`/`APC_LEVEL`: the fault handler drops the address-space lock, reads the page into the segment (one reader per segment, `Segment.FillLock`), then retries the fault. A read error raises `STATUS_IN_PAGE_ERROR`.
- User mode cannot open files yet, so `NtCreateSection` accepts memory-backed sections only (a file handle returns `STATUS_NOT_IMPLEMENTED`). `NtQuerySection` supports `SectionBasicInformation`.

## Working sets without a page file

Code: `kernel/mm/wsmgr.c`.

- The working set of a process is its resident user pages. Without a page file a page can only be taken from a process if it can come back without loss: a page of a section that the process has not copied (the section keeps it), or a private page that holds only zeroes (it becomes demand-zero again). Written private data stays resident.
- Pages are **aged** with the accessed bit of their PTE: one pass clears it, a later pass trims the pages that were not touched in between (a clock approximation of least recently used).
- The **working-set manager** thread checks free memory every second. Below 2x the low-water mark (1/32 of memory, at least 2 MiB) it ages every process; below the mark it trims unused pages, reclaims all-zero pages and frees the **section cache** (clean file and image pages that no process maps), which are read again from the file on the next touch. A fault that finds no free page does the same once before failing.
- All TLB invalidations of another process go through `MiFlushProcessTlb(Process, Va, Pages)`, which becomes a TLB shootdown on multiprocessor systems.
- **Statistics:** `MmQuerySystemStatistics` (free, committed and shared pages, section and cache pages, faults by kind, copies, page reads, trimmed and reclaimed pages; printed at the end of the boot) and, per process, `NtQueryInformationProcess(ProcessVmCounters)` (`VM_COUNTERS_EX`: virtual size, working set and peaks, page faults, private usage).
- **Later:** a page file or swap partition for modified private pages, writable file mappings once the file systems can write, commit charge limits.

## Object manager

- Every object has a header with a pointer count, a handle count, a type and an optional name. Object types declare their generic mapping, valid access mask, the offset of the dispatcher header to wait on, and optional delete, close and parse procedures.
- The namespace has hashed directories, symbolic links and parse procedures (for devices and file systems). `\??` and `\DosDevices` lead to `\GLOBAL??`. Lookups are case-insensitive with `OBJ_CASE_INSENSITIVE`. A temporary name disappears with the last handle; `OBJ_PERMANENT` keeps it.
- Handles are multiples of 4 in a per-process table. Handles in the system table are kernel handles (bit 31 set), which user mode can never use. `NtCurrentProcess()` and `NtCurrentThread()` are pseudo handles. Handles can be duplicated and inherited.
- Security: user-mode opens are access-checked against the object's security descriptor with the caller's token, and a handle can only be used for the rights it was opened with. Kernel-mode callers are trusted unless they pass `OBJ_FORCE_ACCESS_CHECK`. See [SECURITY.md](SECURITY.md).
- Executive types `Event`, `Mutant`, `Semaphore` and `Timer` wrap the Ke dispatcher objects. System worker threads run `ExQueueWorkItem` items at `PASSIVE_LEVEL`.

## Tests

Every boot runs self-tests for these components (about 85 checks, see `ke/init.c`, `ke/selftest.c`, `ob/obtest.c`, `mm/mmtest.c`). They include the multiprocessor and APC checks listed above, a ring 3 thread in a new process, preemption and round robin, waits with timeouts, mutex abandonment, timers, demand paging, protection changes, safe user copies, name lookup through symbolic links and handle inheritance, shared memory between two processes, two processes running `NTDLL.DLL` from the same physical pages, copy-on-write after a write (image data, write-copy views, relocated images), file views read on demand, working-set trimming and refaults, zero-page reclaim, the section cache and the memory counters, with a check that no page leaks. `onoinit` repeats the section checks from user mode. A failing check stops the system with `BOOT_SELF_TEST_FAILED`, so the CI boot test catches regressions.
