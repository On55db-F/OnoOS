# Kernel core design

This note describes the core of the OnoOS kernel: interrupts and IRQL, threads and scheduling, dispatcher objects, virtual memory and the object manager. It is for contributors and for the other parts of the kernel (drivers, `ps/`, system services) that build on these interfaces. The headers in `kernel/include/onoos/` are the reference; this page explains the model behind them.

## Provenance (clean room)

Everything here was written for OnoOS from public documentation:

- Intel 64 and IA-32 Architectures Software Developer's Manual, vol. 3 (paging, PAT, SMEP/SMAP, APIC, interrupts, TSS) and the AMD64 Architecture Programmer's Manual;
- Intel 82093AA IOAPIC datasheet, Intel 8254 PIT datasheet, the PC/AT CMOS RTC and port 0x61 conventions;
- ACPI specification 6.5 (MADT);
- Microsoft Learn: the Windows driver documentation (IRQLs, spin locks, DPCs, dispatcher objects, `KeWaitFor*`, timers, work items, object manager, handles, object names and directories, `OBJECT_ATTRIBUTES`) and the documented native API semantics (`NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`, `NTSTATUS` values);
- the book *Windows Internals* for the general NT design.

No code from Windows, ReactOS, Wine or any other NT reimplementation was used or read. The structures are OnoOS's own; they follow NT names and semantics but are not binary compatible with Windows kernel structures, which matters to no one but kernel code.

## Interrupts and IRQL

- **IRQL is CR8.** The local APIC task priority masks every vector whose priority class (`vector >> 4`) is at or below the IRQL. Each IRQL therefore owns 16 vectors: `DISPATCH_LEVEL` (2) uses vector 0x2F, device interrupts use 0x30-0xCF (IRQL 3-12), the clock 0xD1 (`CLOCK_LEVEL`, 13), IPIs 0xE1 (14), the APIC error and spurious vectors 0xFE/0xFF.
- **`DISPATCH_LEVEL` is a software interrupt**: a local APIC self-IPI on vector 0x2F. Queuing a DPC or asking for a reschedule sends it; the hardware holds it pending while the IRQL is 2 or more and delivers it as soon as the IRQL drops. No software check is needed in `KeLowerIrql`.
- The common interrupt path sets CR8 to the vector's IRQL, re-enables interrupts (so higher IRQLs nest), runs the connected `KINTERRUPT` routines, sends EOI and restores the previous IRQL.
- Drivers connect interrupts with `HalConnectIsaInterrupt`, `HalConnectGsiInterrupt` or `HalConnectMsiInterrupt` (`hal.h`). IOAPIC routing and ISA overrides come from the ACPI MADT, with PC defaults when there is no ACPI.
- The clock is the local APIC timer at 1 kHz, calibrated against the 8254 PIT together with the TSC. `KeQueryInterruptTime` counts ticks (100 ns units); `KeQueryPerformanceCounter` and `KeStallExecutionProcessor` use the TSC. The system time starts from the CMOS RTC.
- Spin locks raise to `DISPATCH_LEVEL` (or to an interrupt's IRQL with `KeAcquireInterruptSpinLock`); they record their owner and stop the system on recursive acquisition.

## Threads and scheduling

- `KTHREAD` holds the saved kernel stack pointer, its 32 KiB kernel stack (with an unmapped guard page below), the FXSAVE area for user-mode x87/SSE state, the user GS base (the TEB), the owning and the active (attached) process, and the wait state. `KPROCESS` holds the page table root, the VADs and the handle table. `ps/` embeds them first in `ETHREAD`/`EPROCESS`.
- The KPCR is reached through GS in kernel mode. Its first fields have fixed offsets for the `SYSCALL` entry: `Self` (0x00), `CurrentThread` (0x08), `KernelRsp` (0x10), `UserRspScratch` (0x18). Entries from user mode do `SWAPGS` and clear `RFLAGS.AC`.
- **Scheduler:** 32 priorities, one ready queue each and a summary bitmap. The highest-priority ready thread runs. Equal priorities share the processor in 20 ms quanta; a thread readied at a higher priority than the running one preempts it at once. A separate idle thread halts the processor when nothing is ready.
- **Switching** happens only at `DISPATCH_LEVEL`: from a wait, a yield, a termination, or the `DISPATCH_LEVEL` interrupt (quantum end, preemption). Device and clock interrupts never switch threads themselves. The dispatcher lock is held across the switch and released by the thread that resumes. A terminated thread's stack is freed by the next thread to run.
- The design is ready for several processors (spin locks everywhere, per-processor KPCR and DPC queue), but only the boot processor runs today.

## Dispatcher objects and waits

- Events (notification and synchronization), mutants (recursive, abandoned when their owner ends), semaphores, timers (one-shot and periodic, with an optional DPC), threads and processes all start with a `DISPATCHER_HEADER`.
- `KeWaitForSingleObject` / `KeWaitForMultipleObjects` support `WaitAny` and `WaitAll`, timeouts (relative or absolute), polling and alerts. A timeout is a wait block on the thread's own timer, so it is handled like any other object becoming signalled.
- Waiting with a nonzero timeout is allowed at `APC_LEVEL` or below; polling (`timeout = 0`) also works at `DISPATCH_LEVEL`.
- Not yet implemented: APCs (asynchronous procedure calls), priority boosts and queue objects.

## Virtual memory

- Each process has a PML4. Its upper half is copied from the kernel's at creation; every upper-half slot has its page directory pointer table from boot on, so the kernel half never needs updating in existing processes.
- Kernel layout: direct map of all physical memory at `0xFFFF800000000000` (read/write, never executable), system VA at `0xFFFFF00000000000` (64 GiB, for `MmMapIoSpace`, kernel stacks and `MmAllocateNonPagedMemory`), kernel image at `0xFFFFF80000000000` (W^X per section).
- The PAT is programmed so that `MmNonCached` maps uncached, `MmWriteCombined` write-combining.
- User space is described by VADs: one per reservation (64 KiB aligned), with each page's commit state and protection. Committed pages get a zeroed physical page on first touch. Guard pages are one-shot; inside the thread's user stack reservation a guard-page fault grows the stack by one page, and the end of the reservation gives `STATUS_STACK_OVERFLOW`.
- The kernel touches user memory only through `MmCopyFromUser`, `MmCopyToUser` and `MmZeroUser`. They check the range, set `RFLAGS.AC` for SMAP, and turn an unresolvable fault (including a non-canonical pointer) into `STATUS_ACCESS_VIOLATION` instead of a crash.
- Not yet implemented: paging to disk, sections and mapped files, copy-on-write, large pages for user memory.

## Object manager

- Every object has a header with a pointer count, a handle count, a type and an optional name. Object types declare their generic mapping, valid access mask, the offset of the dispatcher header to wait on, and optional delete, close and parse procedures.
- The namespace has hashed directories, symbolic links and parse procedures (for devices and file systems). `\??` and `\DosDevices` lead to `\GLOBAL??`. Lookups are case-insensitive with `OBJ_CASE_INSENSITIVE`. A temporary name disappears with the last handle; `OBJ_PERMANENT` keeps it.
- Handles are multiples of 4 in a per-process table. Handles in the system table are kernel handles (bit 31 set), which user mode can never use. `NtCurrentProcess()` and `NtCurrentThread()` are pseudo handles. Handles can be duplicated and inherited.
- There is no security reference monitor yet: every valid right asked for is granted, but a user-mode handle can only be used for the rights it was opened with.
- Executive types `Event`, `Mutant`, `Semaphore` and `Timer` wrap the Ke dispatcher objects. System worker threads run `ExQueueWorkItem` items at `PASSIVE_LEVEL`.

## Tests

Every boot runs self-tests for these components (about 60 checks, see `ke/init.c`, `ke/selftest.c`, `ob/obtest.c`). They include a ring 3 thread in a new process, preemption and round robin, waits with timeouts, mutex abandonment, timers, demand paging, protection changes, safe user copies, name lookup through symbolic links and handle inheritance. A failing check stops the system with `BOOT_SELF_TEST_FAILED`, so the CI boot test catches regressions.
