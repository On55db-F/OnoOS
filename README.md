# OnoOS

**OnoOS is an open-source operating system that aims to be compatible with Windows NT**: it is meant to run Windows applications and drivers natively, without telemetry, intrusive services, or tracking.

> **Project status: early development.** Work on the first bootable ISO (UEFI loader and kernel, for virtual machines only) has started. Everything else in this README describes *goals*, not current features.

## Goals

- **Windows compatibility.** Run 64-bit applications built for Windows 10/11 (Win32, and progressively newer APIs) natively, with no emulation layer for the user to manage. Long-term goal: support Windows drivers through an NT-compatible driver model.
- **64-bit only.** OnoOS targets x86-64 only. 32-bit and 16-bit Windows applications will never be supported (decision of 2026-12-05: a WoW64-like layer adds a second ABI and a large attack surface for little gain). See [Target platform](#target-platform).
- **Privacy by design.** No telemetry, no automated diagnostics sent anywhere, no advertising ID, no mandatory online account, no background tracking. Anything that talks to the network must be visible and opt-in.
- **Performance.** Aim to be faster and lighter than Windows 11 for applications, games, and office work, by shipping only what is needed and keeping background services to a minimum. Claims will be backed by published, reproducible benchmarks.
- **Modest hardware.** Usable on older or low-end machines (low RAM, no TPM requirement, HDDs and older CPUs).
- **Fully open source.** All code is public and developed in the open.

## Target platform

| | Target |
| --- | --- |
| CPU | **x86-64 only** (Intel 64 / AMD64). Minimum: NX/XD, `CMPXCHG16B`, `LAHF`/`SAHF` in long mode, the same baseline as 64-bit Windows 10, so older and modest CPUs are supported. |
| Firmware | **UEFI only** (no legacy BIOS boot). Secure Boot must be off for now. |
| First test target | Virtual machines: QEMU with OVMF, VirtualBox (EFI enabled), VMware (UEFI), Hyper-V Generation 2. |
| Applications | **64-bit (x64) Windows applications** only. 32-bit and 16-bit programs: never (cancelled for security, 2026-12-05). |

Why 64-bit only: it is much less work, it gives a single, clean ABI (the Microsoft x64 calling convention and 64-bit pointers everywhere), and every supported CPU has the NX/XD bit, so hardware no-execute protection is always on.

## Non-goals

- OnoOS does not contain, redistribute, or derive from Microsoft proprietary code, leaked source code, or trade secrets. Contributors who have seen Microsoft Windows source code must not contribute to the kernel or system components (clean-room policy, see [CONTRIBUTING.md](CONTRIBUTING.md)).
- OnoOS is not a fork of ReactOS and does not import ReactOS code. It is written from scratch (see below).
- OnoOS is not a Linux distribution with a Windows theme.

## Architecture direction

OnoOS is **NT-compatible**, not *based on* Windows NT: Microsoft's NT kernel is proprietary, so an open-source system can only reimplement the NT architecture and its interfaces.

The intended direction (to be refined in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):

| Layer | Direction |
| --- | --- |
| Kernel & executive | 64-bit NT-compatible kernel (object manager, I/O manager, memory manager, NT system calls), so that Windows drivers and low-level software can work. Written from scratch for OnoOS. |
| Driver model | WDM / KMDF compatible, to reuse existing x64 Windows drivers. |
| User mode (Win32) | `ntdll`, `kernel32`, `user32`, etc., written for OnoOS. Wine code is not imported (see [docs/LICENSING.md](docs/LICENSING.md)). |
| Graphics & games | Modern GPU stack with DirectX support through Vulkan translation (e.g. DXVK / VKD3D-Proton). |
| Shell | Lightweight desktop, familiar to Windows users, with no ads or suggested content. |

## Written from scratch

OnoOS does **not** import code from ReactOS or any other NT reimplementation. Every component is written for OnoOS, so that the project keeps full control over its design and a clean, simple licence model. This makes the road to a first bootable image longer, and that is an accepted trade-off.

ReactOS and others are used only as **references**, in a clean-room style: public specifications and documentation, books, published design notes, and the observed behaviour of software. Reading another project's source code and translating it line by line would still produce a derivative work of that code, under its licence, so it is not allowed. See [CONTRIBUTING.md](CONTRIBUTING.md#clean-room-and-provenance-policy) for the exact rules.

## Safety notice

OnoOS is experimental software at a very early stage. Any image built by CI is meant **for virtual machines and testing only**. Do not install it on a machine that holds data you care about. OnoOS is provided **without any warranty**, as stated in the [licences](LICENSES) (GPL-2.0 sections 11 and 12, LGPL-2.1 sections 15 and 16).

## Related projects

These projects are used as references for behaviour and documentation only. No code is imported from them.

- [ReactOS](https://reactos.org): the long-running open-source NT-compatible OS (Windows Server 2003 era, moving towards NT 6).
- [LiberNT](https://libernt.com): a ReactOS fork targeting Windows 11 compatibility.
- [Wine](https://www.winehq.org): Windows API implementation for Unix-like systems.

## Building

See [docs/BUILDING.md](docs/BUILDING.md) (LLVM/Clang, CMake and Ninja; produces a UEFI-bootable ISO for virtual machines).

## Roadmap

See [ROADMAP.md](ROADMAP.md) for phases, milestones and current status.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the branch workflow and rules.

## Name and trademarks

"OnoOS" is the only name used for this project, with its own visual identity. Windows is a trademark of Microsoft Corporation, and ReactOS is a trademark of the ReactOS Foundation. These and other third-party names are used here only to describe compatibility or to refer to other projects. OnoOS is not affiliated with, endorsed by, or sponsored by Microsoft, the ReactOS project, or any other project mentioned here.

## Licence

OnoOS uses a hybrid licence model, set per directory:

| Part | Licence |
| --- | --- |
| Kernel side: boot loader, kernel, drivers, system programs, build tools | [GPL-2.0-or-later](LICENSES/GPL-2.0-or-later.txt) |
| User-mode system DLLs (`ntdll`, `kernel32`, `user32`, …) and shared headers | [LGPL-2.1-or-later](LICENSES/LGPL-2.1-or-later.txt) |
| Documentation | [CC-BY-SA-4.0](LICENSES/CC-BY-SA-4.0.txt) |

Windows applications that run on OnoOS keep their own licence. Every file carries an SPDX header, and the exact rules, including what may move between the kernel side and the DLLs, are in [docs/LICENSING.md](docs/LICENSING.md).
