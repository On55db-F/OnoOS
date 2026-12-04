# kernel/

The OnoOS kernel (`ONOKRNL.EXE`), a PE32+ native image for x86-64, **GPL-2.0-or-later**.

Directories follow the NT executive layout. Function names use the matching prefix.

| Directory | Prefix | Role | Status |
| --- | --- | --- | --- |
| `ke/` | `Ke`, `Ki` | Kernel core: entry point, CPU setup (GDT, TSS, IDT), traps, stop screen | started |
| `ke/amd64/` | | x86-64 assembly and CPU-specific code | started |
| `mm/` | `Mm`, `Mi` | Memory manager: physical page allocator, page tables | started |
| `ex/` | `Ex` | Executive services: kernel pool | started |
| `hal/` | `Hal` | Hardware abstraction: COM1, legacy PIC, APIC, timers, ACPI static tables (`acpi.c`), PCI/PCIe enumeration (`pci.c`) | started |
| `io/` | `Io`, `Iop` | I/O manager: driver/device objects, IRPs, VPBs and mounting, partitions (MBR, GPT, El Torito), kernel file API (`IoLoadFile`), console input | started |
| `rtl/` | `Rtl` | Runtime library: memory/string routines, formatted output | started |
| `vid/` | `Vid` | Boot video console on the UEFI framebuffer | started |
| `include/` | | Kernel-internal headers (also used by `boot/`) | |
| `ps/` | `Ps`, `Psp` | Process manager: user process creation (images, PEB/TEB, stack), termination, process/thread services | started |
| `ob/`, `se/` | | Object manager, security | Phase 2 |

## Boot flow

1. `boot/uefi/osloader.c` loads `ONOKRNL.EXE` at its preferred base `0xFFFFF80000000000`, maps all RAM at `0xFFFF800000000000` (direct map) and identity, exits boot services and jumps to `KiSystemStartup` with the physical address of the `LOADER_BLOCK` in `RCX`.
2. `KiSystemStartup` (`ke/amd64/start.S`) switches to the kernel boot stack and calls `KiInitializeKernel` (`ke/init.c`).
3. The kernel starts COM1 and the framebuffer console, loads its GDT/TSS/IDT, enables NX and write protection, masks the 8259 PIC, builds the physical page allocator and its own page tables (W^X per PE section, NX direct map, no identity map), starts the pool, runs boot self-tests, prints `OnoOS: boot complete` and halts.

## Built-in drivers

Drivers live in [`drivers/`](../drivers) and are linked into `ONOKRNL.EXE` until the kernel can load driver images. They are started by `IoInitSystem` (`io/ioinit.c`):

| Driver | Device objects | Notes |
| --- | --- | --- |
| `drivers/fs/fat` | `\FileSystem\Fat`, one volume device per FAT volume | Read-only FAT12/16/32, long file names |
| `drivers/storage/ahci` | `\Device\HarddiskN\Partition0`, `\Device\CdRomN` | AHCI SATA disks and ATAPI drives, polled, 64 KiB bounce buffer |
| `drivers/storage/pciide` | same names | PCI IDE (PIIX) legacy/native channels, PIO |
| `drivers/storage/ata` | | Shared ATA/ATAPI layer (IDENTIFY, READ, SCSI READ(10)) |
| `drivers/input/i8042` | `\Device\KeyboardClass0` | PS/2 keyboard on IRQ 1, `KEYBOARD_INPUT_DATA` records |

The kernel finds its boot volume by comparing `\ONOOS\SYSTEM\ONOKRNL.EXE` on each mounted volume with the loaded image. `"\SystemRoot\..."` paths resolve to `\ONOOS\...` on that volume. The console keyboard layout is French AZERTY by default, US with `kbd=us` on the loader command line.
