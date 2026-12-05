# OnoOS

> **The open-source operating system that aims to be the most performant, most compatible and most secure on the desktop.**
> x86-64 only · NT-compatible · mandatory Secure Boot · post-quantum cryptography · per-app sandboxing · no TPM · no telemetry.

**OnoOS is an open-source, NT-compatible operating system for x86-64 desktops.** It is meant to run Windows applications, games and drivers natively, faster than Windows 11, on modest hardware too, and with a security model closer to a hardened mobile OS than to a classic desktop: every installed application gets its own identity and its own sandbox, every piece of boot and kernel code is signed, and nothing tracks the user.

> **Project status: early development.** A first bootable ISO (UEFI loader and kernel, for virtual machines only) exists and is tested by CI. Everything else in this README describes *goals*, not current features. See [ROADMAP.md](ROADMAP.md) for what is done.

## Vision

OnoOS has three goals, and none of them is traded away for another:

| Goal | What it means |
| --- | --- |
| **Most performant** | Faster and lighter than Windows 11 for applications, games and office work: minimal background services, a small kernel, and security mechanisms designed to cost nothing measurable on games and large professional applications. Every claim is backed by published, reproducible benchmarks. |
| **Most compatible** | Native x64 Windows applications and drivers through an NT-compatible kernel and Win32 user mode, with no emulation layer for the user to manage. Compatibility layers are isolated, never trusted. |
| **Most secure** | Mandatory Secure Boot with a post-quantum signed boot chain, mandatory signatures for the kernel and every driver, exploit hardening, per-application sandboxing in the spirit of GrapheneOS, full-disk encryption, and crypto-agile, post-quantum cryptography by default. |

Two firm choices follow from it:

- **No TPM, by design.** OnoOS does not require, use or support a TPM. A TPM is an opaque chip whose firmware the user cannot inspect, it is the building block of remote attestation (letting third parties check what the user runs), and a TPM that releases the disk key to whatever boots weakens encryption rather than strengthening it. OnoOS gets the same protections without it: disk encryption unlocked by the user's passphrase plus an ML-KEM recovery key ([docs/DISK-ENCRYPTION.md](docs/DISK-ENCRYPTION.md)), and measured boot and anti-rollback kept in software ([docs/MEASURED-BOOT.md](docs/MEASURED-BOOT.md)). The user's privacy comes first.
- **Mandatory Secure Boot.** Release images refuse to start if the firmware's Secure Boot is off. The firmware checks a small OnoOS boot shim, and from there every link (loader, kernel, drivers) is checked with hybrid Ed25519 + ML-DSA-65 signatures. OnoOS uses its own keys, enrolled by the user, not a vendor's ([docs/SECURE-BOOT.md](docs/SECURE-BOOT.md)). Test ISOs built by CI for virtual machines are the only exception, and say so on screen.

## Goals

- **Windows compatibility.** Run 64-bit applications built for Windows 10/11 (Win32, and progressively newer APIs) natively, with no emulation layer for the user to manage. Long-term goal: support Windows drivers through an NT-compatible driver model.
- **64-bit only.** OnoOS targets x86-64 only. 32-bit and 16-bit Windows applications will never be supported (decision of 2026-12-05: a WoW64-like layer adds a second ABI and a large attack surface for little gain). See [Target platform](#target-platform).
- **Per-application sandboxing.** Every installed application gets its own identity (SID), a restricted token, its own data folder, and only the permissions the user grants it (network, camera, microphone, devices, clipboard, files picked through a system file picker). Strict by default for modern apps; a graded, more permissive profile for older or tightly coupled Windows software; a dedicated, high-performance space with full GPU access for large games and professional suites, kept apart from everyday personal data.
- **Privacy by design.** No telemetry, no automated diagnostics sent anywhere, no advertising ID, no mandatory online account, no background tracking. Anything that talks to the network must be visible and opt-in.
- **Performance.** Aim to be faster and lighter than Windows 11 for applications, games, and office work, by shipping only what is needed and keeping background services to a minimum. Claims will be backed by published, reproducible benchmarks.
- **Modest hardware.** Usable on older or low-end machines (low RAM, HDDs, older CPUs). No TPM: not required, not used, not supported (see [Vision](#vision)).
- **Fully open source.** All code is public and developed in the open.

## Target platform

| | Target |
| --- | --- |
| CPU | **x86-64 only** (Intel 64 / AMD64). Minimum: NX/XD, `CMPXCHG16B`, `LAHF`/`SAHF` in long mode, the same baseline as 64-bit Windows 10, so older and modest CPUs are supported. |
| Firmware | **UEFI only** (no legacy BIOS boot). **Secure Boot is mandatory** for release images; CI test ISOs for virtual machines are not signed for the firmware and need it off. |
| TPM | **Not supported.** OnoOS does not need or use a TPM (privacy choice, see [Vision](#vision)). |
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
| Kernel & executive | Minimal 64-bit NT-compatible kernel (object manager, I/O manager, memory manager, security reference monitor, NT system calls), so that Windows drivers and low-level software can work. Written from scratch for OnoOS. |
| Driver model | WDM / KMDF compatible, to reuse existing x64 Windows drivers. Third-party kernel drivers are a trust boundary: only signed drivers load, non-essential ones are kept out of the kernel (user-mode drivers and services where possible), and I/O interfaces are hardened. |
| Security | Tokens, ACLs, integrity levels and restricted tokens as the base of a native per-app sandbox; window, clipboard and named-object isolation designed in from the start. See [docs/SECURITY.md](docs/SECURITY.md) and [docs/HARDENING.md](docs/HARDENING.md). |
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
