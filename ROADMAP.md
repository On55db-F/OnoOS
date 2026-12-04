# OnoOS Roadmap

This roadmap is both the public plan and the project's internal tracking document. It says **where we start, what comes next, and where we want to go**. It is updated whenever a milestone moves.

> **Status (2026-12-04): Phase 0 — Foundations.** There is no code and no bootable image yet. Everything after Phase 0 is a plan, not a promise.

Legend: ✅ done · 🟡 in progress · ⬜ not started · ❓ decision needed

---

## 1. Reality check

OnoOS aims at something very large: an NT-compatible OS that runs Windows 10/11 applications and drivers natively, faster and lighter than Windows 11.

For scale: [ReactOS](https://reactos.org), started in 1998 and with a long list of contributors, is still alpha software (0.4.16 is the current release line), mostly targets the Windows Server 2003 (NT 5.2) API level, and is only now moving towards NT 6 and solid x86-64 support. [LiberNT](https://libernt.com) is a fork of it aiming at Windows 11 compatibility.

**Decision (2026-12-04): OnoOS is written from scratch.** It does not import ReactOS or any other NT reimplementation (this replaces the earlier plan to start from the ReactOS codebase). ReactOS, Wine and Windows are used only as references, in a clean-room style. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/LICENSING.md](docs/LICENSING.md).

What this means for OnoOS:

- **Full control and a clean licence model**, at the cost of a **much longer road to the first bootable image**. This is accepted.
- **No legacy.** We start directly with x86-64, UEFI, and NT 6+ / Windows 10-11 interfaces as the target, instead of carrying 32-bit and NT 5.x code.
- **Each phase must end with something that boots and that we can measure.** No phase is "done" on paper.
- **Small team, narrow focus.** One CPU architecture (x86-64), one firmware type (UEFI), and a short list of virtual and then real hardware.

---

## 2. Principles that drive priorities

1. **Always bootable.** As soon as Phase 1 delivers a first boot, `dev` must build and boot in a VM at all times. CI enforces it.
2. **Measure before claiming.** Performance and compatibility claims come from published, reproducible benchmarks and test results.
3. **Privacy is a release blocker.** No telemetry, no hidden network traffic, no mandatory online account. A privacy regression blocks a release like a crash does.
4. **Legally clean.** Clean-room rules, provenance of every contribution, and licence headers (see [CONTRIBUTING.md](CONTRIBUTING.md)) are checked before code is merged, not after.
5. **Test against real behaviour.** Behaviour is specified by documentation and by tests run on Windows, then the same tests run on OnoOS.
6. **Safe by default for users.** Every image built before 1.0 is labelled for virtual machines and testing only, with no warranty.

---

## 3. Phases at a glance

| Phase | Goal | Exit criterion | Status |
| --- | --- | --- | --- |
| **0. Foundations** | Repository, rules, licence, toolchain, CI | CI builds and checks every pull request (licence headers included) | 🟡 |
| **1. First boot** | OnoOS's own UEFI loader starts the OnoOS kernel in a VM | Kernel boots in QEMU and reports over the serial port, checked by CI | ⬜ |
| **2. Kernel core** | Executive basics and the first user-mode process | A native user-mode program runs on top of `ntdll`, checked by CI | ⬜ |
| **3. Win32 base** | Win32 subsystem, console and first graphics | A defined list of console and simple GUI apps runs in a VM | ⬜ |
| **4. Modern NT** | NT 6+ APIs, storage, file systems, security model | A defined list of "modern" apps (milestone M4) installs and runs | ⬜ |
| **5. Apps and games** | DirectX via Vulkan, GPU drivers, modern runtimes | A defined list of games and office apps runs, with published frame rates | ⬜ |
| **6. Real hardware** | Drivers (WDM/KMDF), power management, Wi-Fi, USB 3 | OnoOS runs as a daily driver on 3 reference machines | ⬜ |
| **7. Product 1.0** | Shell, installer, updates, docs | Public 1.0 release | ⬜ |

Phases overlap: work on a later phase can start early, but a phase is only marked ✅ when its exit criterion is met.

---

## 4. Phase 0 — Foundations (now)

Goal: a clean repository with clear legal rules, a chosen toolchain, and CI that builds and checks every change.

### 0.1 Repository hygiene

| Task | Status |
| --- | --- |
| README, architecture draft, `.editorconfig`, `.gitignore`, PR template on `main` | ✅ |
| `CONTRIBUTING.md` and this roadmap on `main` | ✅ |
| Bring `test` up to date with `main` | 🟡 |
| Branch protection on `main`, `test`, `dev` (pull requests only, CI must pass) | ⬜ |

### 0.2 Legal foundations

| Task | Status |
| --- | --- |
| Decision: write everything from scratch, no ReactOS import | ✅ |
| Clean-room and provenance policy in `CONTRIBUTING.md`; *Provenance* section in the PR template | 🟡 |
| No Microsoft proprietary or leaked code, no trade secrets; same rule for ReactOS/Wine source code | 🟡 |
| Licence model: kernel side GPL-2.0-or-later, user-mode DLLs and shared headers LGPL-2.1-or-later, docs CC-BY-SA-4.0 | ✅ |
| `LICENSES/` (REUSE layout), `REUSE.toml`, `docs/LICENSING.md` with per-directory rules and SPDX templates | 🟡 |
| Decide on a kernel licence exception for third-party drivers, before the first outside contribution to `kernel/` or `drivers/` | ❓ |
| Decide whether any third-party code (for example Wine DLLs, MinGW-w64 headers) may be reused, and under which conditions | ❓ |
| Clear OnoOS identity: name, logo, boot artwork; no third-party trademarks or look-alike artwork | ⬜ |

### 0.3 Toolchain and build

| Task | Status |
| --- | --- |
| Choose the toolchain that produces PE/COFF images (proposal: LLVM/Clang + `lld-link`; MinGW-w64 GCC or MSVC as alternatives) | ❓ |
| Choose the build system (proposal: CMake + Ninja) | ❓ |
| Choose the Windows API headers (OnoOS-written, or third-party with a compatible licence; never Microsoft SDK/WDK headers) | ❓ |
| Document a local build on Linux and Windows (`docs/BUILDING.md`) | ⬜ |
| Pinned, reproducible toolchain version (container image or script) | ⬜ |

### 0.4 CI (GitHub Actions)

| Task | Status |
| --- | --- |
| Build workflow on every pull request to `dev` | ⬜ |
| Shallow checkouts: `actions/checkout` with `fetch-depth: 1` by default; full history only for jobs that need tags or `git describe` | ⬜ |
| Cache the toolchain (keyed by its pinned version) and compiler outputs (ccache or equivalent) with `actions/cache` | ⬜ |
| Licence checks on every pull request: `reuse lint` and a ScanCode scan (see `docs/LICENSING.md`) | ⬜ |
| Directory licence check: fail if a file's SPDX licence does not match its directory (GPL-2.0-or-later vs LGPL-2.1-or-later), or if `dll/` includes a header from `kernel/` | ⬜ |
| Publish build outputs as CI artefacts, named and labelled **"VM / test only"**, with a `WARNING.txt` (experimental, may lose data, no warranty) | ⬜ |
| Build promotion: `dev` → `test` for testing, then `test` → `main` once tested and stable; releases tagged from `main` | ⬜ |

**Phase 0 is done when:** every pull request to `dev` is built and licence-checked by CI, the toolchain is pinned and cached, and the per-directory licence check is in place.

---

## 5. Phase 1 — First boot

Goal: OnoOS's own code boots in a VM, and CI proves it on every change. Nothing is borrowed: the loader and the kernel are OnoOS code.

- **UEFI boot loader** (x86-64): reads the kernel image from the EFI system partition, gets the memory map, sets up long-mode page tables, and passes a boot information block to the kernel.
- **Kernel entry**: early console over the serial port and the UEFI framebuffer, CPU setup (GDT, IDT, exceptions), physical memory allocator, kernel heap, timer interrupt, a debug log.
- **HAL skeleton**: APIC and timer, ACPI table parsing for the basics.
- **Bootable image**: a script that builds a disk/ISO image with the loader and kernel.
- **Automated boot test**: start the image in QEMU with OVMF, read the serial log, fail the build if the kernel does not reach its "boot complete" marker in time.

**Milestone M1 — "It boots":** first nightly image (VM / test only) that boots the OnoOS kernel in QEMU, with a green automated boot test.

---

## 6. Phase 2 — Kernel core

Goal: an NT-style executive that can run a first user-mode process.

- **Executive:** object manager and namespace, handles, process and thread manager, scheduler (SMP-ready design from the start), synchronisation objects, virtual memory manager, I/O manager with IRPs.
- **System calls:** the native system-call interface, designed for NT 6+ semantics.
- **Minimal drivers:** storage for the VM (AHCI or virtio), a first read-only file system, keyboard, serial.
- **User mode:** PE loader, `ntdll` with the native API, a native "init" process (in the spirit of `smss`).
- **Tests:** kernel unit tests and a user-mode native test suite run in QEMU by CI.
- **Design notes:** one short document in `docs/` per executive component, citing the public references used (clean-room provenance).

**Milestone M2 — "First process":** a native user-mode program starts on `ntdll`, makes system calls, and its output is checked by CI.

---

## 7. Phase 3 — Win32 base

Goal: real Windows programs start, first in a console, then with a simple GUI.

- **Win32 base:** `kernelbase`/`kernel32`, API sets, CSR-style subsystem server, console host.
- **First graphics:** framebuffer driver, window manager and `win32k`-style kernel part, `user32`/`gdi32` basics.
- **Compatibility tests:** API behaviour tests written against public documentation, run on Windows to record the expected results, then on OnoOS. Results stored per build.
- **Identity:** OnoOS branding in boot screens and the first shell; version scheme (proposal: `0.x` until 1.0, date-based nightlies).
- **Benchmark harness:** boot time, idle RAM, disk footprint, plus a few CPU and I/O benchmarks, run on the same VM as Windows 11 to compare.
- **Privacy audit:** list every component that opens a network connection (none yet), and keep that list as a release check (`docs/PRIVACY.md`).

**Milestone M3 — "Win32 runs":** a fixed list of console tools and simple GUI programs runs in a VM, and every build has published test and benchmark results.

---

## 8. Phase 4 — Modern NT

Goal: the kernel and user mode expose enough of NT 6+ (Vista to Windows 11) for modern applications to install and run.

- **Boot and disks:** GPT, installer-friendly disk layout.
- **Kernel/executive:** SMP stability, memory manager features, the NT 6+ system calls and kernel objects that modern software relies on.
- **User mode:** `kernelbase` / API sets, NT 6+ Win32 APIs, modern loader features, Unicode and locale updates.
- **Storage and file systems:** NVMe/AHCI, NTFS read-write as a first-class file system (written from the public on-disk format documentation).
- **Security model:** enough of tokens, ACLs and integrity levels for installers and modern apps.

**Milestone M4 — "Modern apps run":** a fixed list of applications installs and runs on x86-64: for example a current web browser, 7-Zip, Notepad++, LibreOffice, VLC, a .NET (Framework and modern .NET) application. The list is agreed at the start of the phase and tracked with the compatibility tests started in Phase 3.

---

## 9. Phase 5 — Apps and games

Goal: the "faster than Windows 11 for apps and games" promise becomes testable.

- **Graphics stack:** a working Vulkan path, then DirectX 9–11 via [DXVK](https://github.com/doitsujin/dxvk) and DirectX 12 via [VKD3D-Proton](https://github.com/HansKristian-Work/vkd3d-proton). These are third-party projects: reusing them requires approval under the third-party policy in `docs/LICENSING.md`; otherwise OnoOS writes its own translation layer.
- **GPU drivers:** the hardest open question. Options to evaluate: running the vendors' own Windows drivers (needs a strong WDDM implementation), or open-source drivers ported to OnoOS. ❓
- **Runtimes:** Visual C++ redistributables, .NET, DirectX redistributables, common game launchers.
- **Audio and input:** modern audio stack, game controllers.

**Milestone M5 — "Games run":** a fixed list of games runs with published frame-rate comparisons against Windows 11 on the same hardware.

---

## 10. Phase 6 — Real hardware

Goal: OnoOS is usable as a daily system on real, modest machines.

- **Driver model:** WDM completeness, then KMDF and UMDF, so that vendor drivers load.
- **Hardware support:** ACPI and power management (sleep, battery), USB 3, Wi-Fi, Bluetooth, laptop touchpads.
- **Reference machines:** pick 3 real machines (for example one older laptop with 4 GB RAM and an HDD, one mid-range desktop, one recent laptop) and test every release on them.

**Milestone M6 — "Daily driver":** the team uses OnoOS daily on the 3 reference machines.

---

## 11. Phase 7 — Product 1.0

- Lightweight shell familiar to Windows users, with no ads or suggested content.
- Graphical installer with no online account and privacy-respecting defaults.
- Update system that the user controls (no forced restarts), with signed updates.
- User and developer documentation, release notes, security disclosure process.
- Images may drop the "VM / test only" label only from this phase, after a security review; the no-warranty clauses of the licence always apply.

**Milestone M7 — 1.0:** public release from `main`.

---

## 12. From-scratch strategy

Writing everything from scratch only works if each piece stays small, tested, and legally clean.

- **One component at a time**, in the order of the phases above; no component is started before what it depends on boots and is tested.
- **Design note first:** a short document in `docs/` for each component, listing the public references used (this is also the provenance record).
- **Tests first where possible:** behaviour tests written from documentation and checked on Windows, then implemented on OnoOS.
- **Clean room:** ReactOS, Wine and Windows are references for behaviour only, never for code (see [CONTRIBUTING.md](CONTRIBUTING.md#clean-room-and-provenance-policy)).
- **Benchmarks from the start** for anything on a hot path (scheduler, memory manager, I/O, graphics).

---

## 13. How OnoOS differs from LiberNT and ReactOS

| | OnoOS focus |
| --- | --- |
| **Privacy** | Privacy as a release blocker, with a published audit of every network-facing component. |
| **Codebase** | Written from scratch: a clear per-directory licence model, known provenance for every line, no legacy NT 5.x or 32-bit code. |
| **Performance** | Published benchmarks against Windows 11 from Phase 3 onwards. |
| **Modest hardware** | Reference low-end machine tested at every release; no TPM or online account requirement. |
| **x86-64 and modern APIs first** | Older targets are kept only while they cost little. |
| **Process** | Always-bootable `dev`, automated boot tests, public tracking. |

---

## 14. Tracking

Proposal (not set up yet, pending the maintainer's approval):

- **GitHub Milestones** for M1 to M7, matching the phases above.
- **GitHub Issues** for each task in this document, with labels per area (`area:boot`, `area:kernel`, `area:build`, `area:licence`, `area:graphics`, …) and per type (`type:task`, `type:bug`, `type:decision`).
- **A GitHub Project board** with columns *Backlog / Next / In progress / Review / Done*.
- This file stays the summary: each task row links to its issue once issues exist, and the status column is updated when a milestone moves.

---

## 15. Next actions

In order:

1. Merge this update (from-scratch decision, licensing and provenance rules) from `dev` into `main`, then bring `test` up to date with `main`.
2. Decide on the kernel licence exception for third-party drivers, see `docs/LICENSING.md`.
3. Choose the toolchain, build system and API headers (0.3), and document the local build.
4. Add the GitHub Actions workflow: shallow checkout, cached toolchain, `reuse lint`, the directory licence check and ScanCode.
5. Write the UEFI loader and a kernel that prints to the serial port (Phase 1).
6. Add the automated QEMU boot test and publish nightly images labelled "VM / test only".
7. Set up Milestones, labels, Issues and the Project board.

## 16. Open decisions

| Decision | Options | Status |
| --- | --- | --- |
| Kernel licence exception for third-party drivers | None / exception for drivers using only documented interfaces (see `docs/LICENSING.md`) | ❓ |
| Reuse of any third-party code | None / case-by-case (for example Wine DLLs under LGPL-2.1-or-later, an exception to the clean-room rule) | ❓ |
| Toolchain | LLVM/Clang + `lld-link` / MinGW-w64 GCC / MSVC as an extra | ❓ |
| Windows API headers | OnoOS-written / third-party with a compatible licence | ❓ |
| GPU driver strategy | Vendor Windows drivers via WDDM / ported open-source drivers | ❓ (Phase 5) |

## 17. Main risks

- **Scope and time to first boot:** writing everything from scratch is a very large effort, and the first useful image is far away. Mitigation: narrow targets (x86-64, UEFI, VMs), small milestones that each boot and are tested.
- **Contributors:** few people know NT internals. Mitigation: good docs and design notes, small well-defined issues.
- **Legal (contamination):** a single file copied from Microsoft, leaked, or ReactOS code would taint the repository. Mitigation: clean-room policy, provenance in every pull request, REUSE and ScanCode checks in CI.
- **Licence boundary:** GPL code leaking into the LGPL DLLs would change their licence. Mitigation: per-directory rules in `docs/LICENSING.md`, a CI check on SPDX headers and include paths.
- **Trademarks:** confusion with Windows or ReactOS. Mitigation: clear OnoOS name and identity, third-party names used only to describe compatibility.
- **User safety:** early images are unstable and insecure. Mitigation: images labelled "VM / test only", no-warranty notice, no real-hardware support claimed before Phase 6.
- **Hardware and GPU drivers:** the biggest technical unknown for games and real hardware. Mitigation: VMs first, a short list of reference hardware, early research during Phase 4.
