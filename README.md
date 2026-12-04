# OnoOS

**OnoOS is an open-source operating system that aims to be compatible with Windows NT**: it is meant to run Windows applications and drivers natively, without telemetry, intrusive services, or tracking.

> **Project status: early planning.** Nothing below is implemented yet. Everything in this README describes *goals*, not current features. There is no bootable image at this time.

## Goals

- **Windows compatibility.** Run applications built for Windows 10/11 (Win32, and progressively newer APIs) natively, with no emulation layer for the user to manage. Long-term goal: support Windows drivers through an NT-compatible driver model.
- **Privacy by design.** No telemetry, no automated diagnostics sent anywhere, no advertising ID, no mandatory online account, no background tracking. Anything that talks to the network must be visible and opt-in.
- **Performance.** Aim to be faster and lighter than Windows 11 for applications, games, and office work, by shipping only what is needed and keeping background services to a minimum. Claims will be backed by published, reproducible benchmarks.
- **Modest hardware.** Usable on older or low-end machines (low RAM, no TPM requirement, HDDs and older CPUs).
- **Fully open source.** All code is public and developed in the open.

## Non-goals

- OnoOS does not contain, redistribute, or derive from Microsoft source code or leaked code. Contributors who have seen Microsoft Windows source code must not contribute to the kernel or system components (clean-room policy, see [CONTRIBUTING.md](CONTRIBUTING.md)).
- OnoOS is not a Linux distribution with a Windows theme.

## Architecture direction

OnoOS is **NT-compatible**, not *based on* Windows NT: Microsoft's NT kernel is proprietary, so an open-source system can only reimplement the NT architecture and its interfaces.

The intended direction (to be refined in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):

| Layer | Direction |
| --- | --- |
| Kernel & executive | NT-compatible kernel (object manager, I/O manager, memory manager, NT system calls), so that Windows drivers and low-level software can work. OnoOS starts from the [ReactOS](https://reactos.org) codebase as a foundation, and plans to progressively rewrite most components. |
| Driver model | WDM / KMDF compatible, to reuse existing Windows drivers. |
| User mode (Win32) | `ntdll`, `kernel32`, `user32`, etc., sharing work with [Wine](https://www.winehq.org) where licences allow. |
| Graphics & games | Modern GPU stack with DirectX support through Vulkan translation (e.g. DXVK / VKD3D-Proton). |
| Shell | Lightweight desktop, familiar to Windows users, with no ads or suggested content. |

## Related projects

- [ReactOS](https://reactos.org): the long-running open-source NT-compatible OS (Windows Server 2003 era, moving towards NT 6).
- [LiberNT](https://libernt.com): a ReactOS fork targeting Windows 11 compatibility.
- [Wine](https://www.winehq.org): Windows API implementation for Unix-like systems.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for phases, milestones and current status.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the branch workflow and rules.

## Licence

OnoOS is licensed under the [GNU Affero General Public License v3.0](LICENSE).
