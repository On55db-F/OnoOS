# Architecture (draft)

This document is a starting point for design discussions. Nothing here is final.

## NT-compatible, not NT-based

Windows NT is proprietary, so OnoOS cannot be "based on" it. OnoOS reimplements the NT architecture and its public interfaces so that Windows software and drivers run natively.

Why NT-compatible rather than a Linux kernel with a compatibility layer (like Wine/Proton on Linux):

- **Drivers:** only an NT-compatible kernel can load Windows drivers (WDM/KMDF).
- **Low-level software:** tools that rely on NT system calls, kernel objects, or the Windows I/O model behave as on Windows.
- **Native experience:** no separate prefix or compatibility layer for users to manage.

The trade-off is a much larger amount of kernel work. Reusing existing open-source NT work is therefore the first option to evaluate.

## Starting point: ReactOS

OnoOS starts from the ReactOS codebase, which provides a working NT-compatible kernel, boot path, and Win32 subsystem. The plan is to use it as a foundation and progressively rewrite most components, with priorities on:

- 64-bit first (x86-64), with NT 6+ / Windows 10-11 APIs
- Performance and low resource usage
- Privacy (no telemetry component at all)

Open points:

- **Licence.** ReactOS is mostly GPL-2.0-or-later, which can be used under this repository's AGPL-3.0. Any GPL-2.0-only or otherwise incompatible files must be identified and replaced or kept out. Rewritten code derived from ReactOS code stays under its original licence terms.
- **Upstream.** How OnoOS tracks or contributes back to ReactOS.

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
