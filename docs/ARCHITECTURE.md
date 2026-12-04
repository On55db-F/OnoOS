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

- 64-bit first (x86-64), UEFI first
- NT 6+ / Windows 10-11 APIs as the target, not NT 5.x
- Performance and low resource usage
- Privacy (no telemetry component at all)
- Testability: every component comes with tests that can run in CI

### Open points

- **Drivers and the GPL kernel.** Whether the kernel licence gets an exception for third-party drivers that use only the documented driver interfaces. See [LICENSING.md](LICENSING.md#5-applications-and-drivers).
- **Toolchain.** Which compiler produces PE/COFF images for the kernel, drivers and DLLs (for example LLVM/Clang with `lld-link`, MinGW-w64 GCC, or MSVC as an optional extra).
- **Headers.** Which Windows API headers to use. Microsoft's SDK/WDK headers cannot be redistributed; options are OnoOS-written headers or third-party headers with a compatible licence (for example MinGW-w64's).

## Licence boundary

The kernel side (boot loader, kernel, HAL, drivers, system programs) is GPL-2.0-or-later. The user-mode system DLLs that applications link against (`ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, …) are LGPL-2.1-or-later. The two sides share definitions (system-call numbers, structures, status codes) only through `include/`, which is LGPL-2.1-or-later. This boundary is part of the architecture: a DLL must never depend on kernel-internal headers or code. See [LICENSING.md](LICENSING.md).

## Target layers

- Boot loader (UEFI first, legacy BIOS optional)
- Kernel / executive: object manager, process & thread manager, memory manager, I/O manager, security reference monitor
- HAL
- Driver model: WDM, then KMDF/UMDF
- Native API: `ntdll`
- Win32 subsystem: `kernel32`/`kernelbase`, `user32`, `gdi32`, `win32k`
- Graphics: modern GPU drivers, DirectX via Vulkan translation (DXVK, VKD3D-Proton)
- Shell & system apps

## Privacy principles

- No telemetry component exists in the system.
- No network connection without a visible, user-controlled reason.
- No mandatory online account.
