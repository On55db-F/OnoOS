# Architecture (draft)

This document is a starting point for design discussions. Nothing here is final.

## NT-compatible, not NT-based

Windows NT is proprietary, so OnoOS cannot be "based on" it. OnoOS reimplements the NT architecture and its public interfaces so that Windows software and drivers run natively.

Why NT-compatible rather than a Linux kernel with a compatibility layer (like Wine/Proton on Linux):

- **Drivers:** only an NT-compatible kernel can load Windows drivers (WDM/KMDF).
- **Low-level software:** tools that rely on NT system calls, kernel objects, or the Windows I/O model behave as on Windows.
- **Native experience:** no separate prefix or compatibility layer for users to manage.

The trade-off is a much larger amount of kernel work.

## Written from scratch

OnoOS does not import ReactOS or any other NT reimplementation. Every component is written for OnoOS. This was decided on 2026-12-04, replacing the earlier plan to start from the ReactOS codebase, for three reasons:

- **Full control** over design, code style, and priorities, with no legacy to carry.
- **A clean licence model we choose ourselves**, with no per-file licence triage (ReactOS mixes GPL-2.0-or-later, GPL-2.0-only, LGPL, MIT/BSD and other licences).
- **Simple provenance**: every line has a known author and origin.

The cost is a longer road to the first bootable image. It is accepted.

### How references are used (clean room)

ReactOS, Wine, and Windows itself are **references for behaviour, not sources of code**. Contributors work from:

- public specifications and documentation (Microsoft Learn, SDK/WDK documentation, UEFI, ACPI, PE/COFF);
- books such as *Windows Internals*;
- ReactOS and Wine documentation and wikis;
- black-box tests that record how Windows behaves.

Reading ReactOS source code and transcribing it, even with renamed variables or a different structure, would make the result a derivative work of ReactOS, under ReactOS's licence. That would defeat the purpose of rewriting. See [CONTRIBUTING.md](../CONTRIBUTING.md#clean-room-and-provenance-policy) for the rules and [LICENSING.md](LICENSING.md) for the licence scope.

### Priorities

- x86-64 only, UEFI only (see [Target platform](#target-platform))
- NT 10.0 (Windows 10/11 API level, 10.0.26100) as the target, not NT 5.x or NT 6.x: see [NT10.md](NT10.md)
- Performance and low resource usage
- Privacy (no telemetry component at all)
- Testability: every component comes with tests that can run in CI

### Decisions (2026-12-04)

- **Toolchain:** LLVM/Clang with `lld-link`, one pinned version. It produces PE32+ images directly (loader, kernel, drivers, DLLs) with the Microsoft x64 ABI, from Linux or Windows hosts. MSVC and MinGW-w64 GCC are not supported for building OnoOS.
- **Languages:** C17, plus assembly only where C cannot do the job. No C++ in `boot/`, `kernel/` or `drivers/`; C++ may be used later in user-mode components whose API is C++/COM by nature (for example DirectX).
- **Build system:** CMake (≥ 3.20) + Ninja. See [BUILDING.md](BUILDING.md).
- **Headers:** OnoOS-written, from public documentation, in `include/` (LGPL-2.1-or-later). Never Microsoft SDK/WDK headers; MinGW-w64 headers are not imported. UEFI definitions in `boot/` are also written from the UEFI specification (no EDK II or gnu-efi import).
- **Drivers and the GPL kernel (recommendation, waiting for sign-off):** add a narrow exception for third-party drivers that use only the documented Windows driver interfaces, before the first outside contribution to `kernel/` or `drivers/`. See [LICENSING.md](LICENSING.md#5-applications-and-drivers).

## Target platform

OnoOS targets **x86-64 only** (decided 2026-12-04).

- **No 32-bit code.** No 32-bit kernel, no 32-bit build, no native 32-bit user mode, no 32-bit drivers (64-bit Windows does not load them either).
- **No 32-bit or 16-bit applications, ever** (decision of 2026-12-05). A WoW64-like layer would add a second user-mode ABI, compatibility-mode code paths and thunks in the system-call path: attack surface that OnoOS does not want. The PE loader refuses 32-bit images with a clear error, and there is no 16-bit (NTVDM-like) support.
- **Compatibility is isolated, never trusted (principle, 2026-12-05).** The more Windows compatibility OnoOS gains (third-party drivers, legacy APIs, rich subsystems), the more those layers must run in user mode, with restricted tokens (`NtFilterToken`) or in sandboxes, so that a bug in a compatibility layer cannot reach the kernel. The kernel stays minimal, least privilege is the default, and every input crossing a boundary is checked.
- **Why:** much less work (one build, one set of tests), one clean ABI (Microsoft x64 calling convention, 64-bit pointers, no `int 2e` or 32-bit system-call paths), and guaranteed hardware security: every supported CPU has the NX/XD bit, so no-execute protection is always enabled.

### CPU baseline

x86-64 with NX/XD, `CMPXCHG16B` and `LAHF`/`SAHF` in long mode: the minimum of 64-bit Windows 10. OnoOS does not require SSE4.2 or POPCNT, so CPUs that Windows 11 rejects stay supported (modest-hardware goal). Newer instructions (AVX2, etc.) are used only after a runtime check.

### Memory and protection

- Long mode, 4-level paging (5-level paging later, if needed). Higher-half kernel.
- `EFER.NXE` set by the loader before the kernel starts; every mapping is **W^X** (never writable and executable at once), in the kernel and in user mode.
- SMEP and SMAP enabled when the CPU has them; no execution of user pages from kernel mode.
- The kernel itself is built without SSE/AVX (`-mgeneral-regs-only`) and without a red zone (`-mno-red-zone`), so interrupts and system calls do not need to save the floating-point state.

### Boot path

1. UEFI firmware loads `EFI/BOOT/BOOTX64.EFI`, the OnoOS boot shim, which verifies the hybrid (Ed25519 + ML-DSA-65) signature of `EFI/ONOOS/ONOLDR.EFI`, the OnoOS loader (PE32+ EFI application, `boot/`), and starts it (docs/SECURE-BOOT.md).
2. The loader reads the kernel (a PE32+ native image, `kernel/`) from the EFI system partition, preloads the first user-mode files (`NTDLL.DLL`, `ONOINIT.EXE`) until the kernel can read files itself, gets the memory map, the GOP framebuffer and the ACPI RSDP, builds the long-mode page tables, calls `ExitBootServices`, and jumps to the kernel with a boot information block.
3. The kernel sets up GDT, TSS and IDT, masks the legacy 8259 PIC, uses the local APIC and IOAPIC, and logs to the serial port (COM1) and the framebuffer.
4. The kernel starts the first user-mode process, `onoinit.exe` (native subsystem, on top of `ntdll.dll`), and waits for it. See [USERMODE.md](USERMODE.md).
5. When `onoinit` exits successfully, the kernel prints `OnoOS: boot complete` on the serial port; the CI boot test waits for this marker and for `onoinit`'s own output.

System calls use only `SYSCALL`/`SYSRET`. Legacy BIOS boot is not supported.

### Bootable image

A hybrid ISO (El Torito with an embedded FAT EFI system partition image), named `onoos-<version>-x86_64-vm-test-only.iso`, with a `WARNING.txt` (experimental, may lose data, no warranty). Built with `xorriso` and `mtools`; tested with QEMU + OVMF. It boots in QEMU, VirtualBox (EFI enabled), VMware (UEFI firmware) and Hyper-V Generation 2 with Secure Boot off.

## Licence boundary

The kernel side (boot loader, kernel, HAL, drivers, system programs) is GPL-2.0-or-later. The user-mode system DLLs that applications link against (`ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, …) are LGPL-2.1-or-later. The two sides share definitions (system-call numbers, structures, status codes) only through `include/`, which is LGPL-2.1-or-later. This boundary is part of the architecture: a DLL must never depend on kernel-internal headers or code. See [LICENSING.md](LICENSING.md).

## Target layers

- Boot loader (UEFI only, x86-64)
- Kernel / executive: object manager, process & thread manager, memory manager, I/O manager, security reference monitor
- HAL
- Driver model: WDM, then KMDF/UMDF (x64 drivers)
- Native API: `ntdll`
- Win32 subsystem: `kernel32`/`kernelbase`, `user32`, `gdi32`, `win32k`
- Graphics: GOP framebuffer and virtio-gpu in VMs first; then WDDM to load vendor x64 GPU drivers; DirectX via Vulkan translation (DXVK, VKD3D-Proton, subject to third-party approval)
- Never: WoW64-like layer for 32-bit applications, 16-bit support
- Shell & system apps

## Privacy principles

- No telemetry component exists in the system.
- No network connection without a visible, user-controlled reason.
- No mandatory online account.
