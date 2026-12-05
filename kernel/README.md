# kernel/

The OnoOS kernel (`ONOKRNL.EXE`), a PE32+ native image for x86-64, **GPL-2.0-or-later**.

Directories follow the NT executive layout. Function names use the matching prefix.

| Directory | Prefix | Role | Status |
| --- | --- | --- | --- |
| `ke/` | `Ke`, `Ki` | Kernel core: CPU setup (GDT, TSS, IDT, KPCR), traps and interrupts, IRQL, spin locks, DPCs, clock, threads and the scheduler, dispatcher objects and waits, stop screen | started |
| `ke/amd64/` | | x86-64 assembly and CPU-specific code | started |
| `mm/` | `Mm`, `Mi` | Memory manager: physical pages, page tables, system VA (I/O mappings, kernel stacks), process address spaces and VADs, demand-zero faults, safe user copies | started |
| `ex/` | `Ex` | Executive services: kernel pool, worker threads, Event/Mutant/Semaphore/Timer object types | started |
| `hal/` | `Hal` | Hardware abstraction: COM1, legacy PIC, APIC, timers, ACPI static tables (`acpi.c`), PCI/PCIe enumeration (`pci.c`) | started |
| `io/` | `Io`, `Iop` | I/O manager: driver/device objects, IRPs, VPBs and mounting, partitions (MBR, GPT, El Torito), kernel file API (`IoLoadFile`), console input | started |
| `rtl/` | `Rtl` | Runtime library: memory/string routines, formatted output | started |
| `vid/` | `Vid` | Boot video console on the UEFI framebuffer | started |
| `include/` | | Kernel-internal headers (also used by `boot/`) | |
| `ps/` | `Ps`, `Psp` | Process manager: user process creation (images, PEB/TEB, stack), termination, process/thread services | started |
| `ob/` | `Ob`, `Obp` | Object manager: object types, reference counts, namespace (directories, symbolic links, parse), handle tables | started |
| `se/` | | Security reference monitor | Phase 4 |

## Boot flow

1. `boot/uefi/osloader.c` loads `ONOKRNL.EXE` at its preferred base `0xFFFFF80000000000`, maps all RAM at `0xFFFF800000000000` (direct map) and identity, exits boot services and jumps to `KiSystemStartup` with the physical address of the `LOADER_BLOCK` in `RCX`.
2. `KiSystemStartup` (`ke/amd64/start.S`) switches to the kernel boot stack and calls `KiInitializeKernel` (`ke/init.c`).
3. Phase 0 (`KiInitializeKernel`, interrupts off): COM1 and the framebuffer console, GDT/TSS/IDT/KPCR, NX, SSE for user mode, SMEP/SMAP, the masked 8259 PIC, physical pages and the kernel page tables (W^X per PE section, NX direct map, no identity map), the pool, the scheduler (the boot code becomes the first system thread, plus an idle thread), ACPI tables, local APIC and IOAPICs, timer calibration and the 1 kHz clock. Then interrupts are enabled at `PASSIVE_LEVEL`.
4. Phase 1 (`KiPhase1Initialize`, same thread, waits allowed): worker threads, the object manager and executive object types, boot self-tests, the I/O manager and drivers, system calls and the first user process (`onoinit`). It prints `OnoOS: boot complete` and the thread ends; the idle thread takes over.

See [docs/KERNEL.md](../docs/KERNEL.md) for the design of the kernel core.

## Built-in drivers

Boot drivers live in [`drivers/`](../drivers) and are linked into `ONOKRNL.EXE`. Loadable drivers (`.sys`, for example `drivers/sample/onotest`) are loaded by `MmLoadSystemImage` (`mm/sysload.c`) only if they carry a valid signature, see [docs/CODE-INTEGRITY.md](../docs/CODE-INTEGRITY.md). The built-in drivers are started by `IoInitSystem` (`io/ioinit.c`):

| Driver | Device objects | Notes |
| --- | --- | --- |
| `drivers/fs/fat` | `\FileSystem\Fat`, one volume device per FAT volume | Read-only FAT12/16/32, long file names |
| `drivers/storage/ahci` | `\Device\HarddiskN\Partition0`, `\Device\CdRomN` | AHCI SATA disks and ATAPI drives, polled, 64 KiB bounce buffer |
| `drivers/storage/pciide` | same names | PCI IDE (PIIX) legacy/native channels, PIO |
| `drivers/storage/ata` | | Shared ATA/ATAPI layer (IDENTIFY, READ, SCSI READ(10)) |
| `drivers/input/i8042` | `\Device\KeyboardClass0` | PS/2 keyboard on IRQ 1, `KEYBOARD_INPUT_DATA` records |

The kernel finds its boot volume by comparing `\ONOOS\SYSTEM\ONOKRNL.EXE` on each mounted volume with the loaded image. `"\SystemRoot\..."` paths resolve to `\ONOOS\...` on that volume. The console keyboard layout is French AZERTY by default, US with `kbd=us` on the loader command line.
