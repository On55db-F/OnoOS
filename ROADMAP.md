# OnoOS Roadmap

**Vision: the open-source operating system that aims to be the most performant, most compatible and most secure on the desktop (x86-64).** No TPM (not supported: it works against the user's privacy), mandatory Secure Boot, post-quantum cryptography, per-application sandboxing, no telemetry. See the [README](README.md#vision).

This roadmap is both the public plan and the project's internal tracking document. It says **where we start, what comes next, and where we want to go**. It is updated whenever a milestone moves.

> **Status (2026-12-05): Phases 0 to 2 in progress.** Target: **x86-64 only**. The ISO boots in virtual machines (CI-tested), with a signed boot chain, a kernel core, a first user-mode process and a security reference monitor. Everything after Phase 2 is a plan, not a promise. Security work that spans every phase (app sandbox, isolation, drivers, crypto) is tracked in [section 19](#19-security-tracks-across-phases).

Legend: ✅ done or decided · 🟡 in progress, or recommended and waiting for the maintainer's sign-off · ⬜ not started

All earlier ❓ open decisions now carry a recommendation; see [section 17](#17-decisions-and-recommendations).

---

## 1. Reality check

OnoOS aims at something very large: an NT-compatible OS that runs Windows 10/11 applications and drivers natively, faster and lighter than Windows 11.

For scale: [ReactOS](https://reactos.org), started in 1998 and with a long list of contributors, is still alpha software (0.4.16 is the current release line), mostly targets the Windows Server 2003 (NT 5.2) API level, and is only now moving towards NT 6 and solid x86-64 support. [LiberNT](https://libernt.com) is a fork of it aiming at Windows 11 compatibility.

**Decision (2026-12-04): OnoOS is written from scratch.** It does not import ReactOS or any other NT reimplementation (this replaces the earlier plan to start from the ReactOS codebase). ReactOS, Wine and Windows are used only as references, in a clean-room style. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/LICENSING.md](docs/LICENSING.md).

What this means for OnoOS:

- **Full control and a clean licence model**, at the cost of a **much longer road to the first bootable image**. This is accepted.
- **No legacy.** We start directly with x86-64, UEFI, and the **NT 10.0** interface (the Windows 10 and 11 API level, reported as 10.0.26100) as the target, instead of carrying 32-bit, NT 5.x or NT 6.x code. See [docs/NT10.md](docs/NT10.md).
- **64-bit only (decision, 2026-12-04).** OnoOS targets **x86-64 only**. There is no 32-bit kernel, no 32-bit build and no native 32-bit user mode. 32-bit and 16-bit Windows applications are **not supported and never will be** (decision of 2026-12-05, see [section 12](#12-out-of-scope-for-now)): the extra ABI and compatibility-mode paths are too much attack surface. Reasons: much less work, one clean ABI (the Microsoft x64 calling convention, 64-bit pointers everywhere), and hardware memory protection that is always available, because every x86-64 CPU OnoOS supports has the NX/XD (no-execute) bit.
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
| **1. First boot** | OnoOS's own UEFI loader starts the OnoOS kernel from a bootable ISO in a VM | The ISO boots in QEMU (OVMF) and the kernel reports over the serial port, checked by CI | 🟡 |
| **2. Kernel core** | Executive basics and the first user-mode process | A native user-mode program runs on top of `ntdll`, checked by CI | 🟡 |
| **3. Win32 base** | Win32 subsystem, console and first graphics | A defined list of console and simple GUI apps runs in a VM | ⬜ |
| **4. Modern NT** | NT 10.0 APIs, storage, file systems, security model | A defined list of "modern" apps (milestone M4) installs and runs | ⬜ |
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
| Kernel licence exception for third-party drivers. **Recommendation:** yes, a narrow written exception for drivers that use only the documented Windows driver interfaces (WDM, KMDF, NDIS, WDDM…), added to `LICENSE` and `docs/LICENSING.md` **before** the first outside contribution to `kernel/` or `drivers/`. Needed for the goal of loading vendor Windows drivers (GPU, Wi-Fi). Exact wording to be approved by the maintainer | 🟡 |
| Third-party code reuse. **Recommendation:** none by default; case by case only for large, well-delimited components that would cost years to rewrite and have a compatible licence (candidates: DXVK and VKD3D-Proton in Phase 5, an ACPI interpreter such as ACPICA or uACPI in Phase 6). Wine DLLs and MinGW-w64 headers: not imported (clean-room stays the rule) | 🟡 |
| Clear OnoOS identity: name, logo, boot artwork; no third-party trademarks or look-alike artwork | ⬜ |

### 0.3 Toolchain and build

| Task | Status |
| --- | --- |
| Target: **x86-64 only**, UEFI only; CPU baseline x86-64 + NX + `CMPXCHG16B` + `LAHF`/`SAHF` in long mode (the Windows 10 x64 minimum, so older and modest CPUs keep working) | ✅ |
| Toolchain: **LLVM/Clang + `lld-link`**, producing PE32+ images directly for the loader, kernel, drivers and DLLs, with the Microsoft x64 ABI. Same compiler on Linux and Windows hosts; MSVC and MinGW-w64 GCC are not supported for building OnoOS | ✅ |
| Languages: **C17** for boot, kernel, drivers and DLLs; assembly only where needed (clang integrated assembler). C++ allowed later in user mode where an API is C++/COM by nature (for example DirectX); no C++ in `boot/`, `kernel/`, `drivers/` | ✅ |
| Build system: **CMake (≥ 3.20) + Ninja**, with a toolchain file in `cmake/` | ✅ |
| Windows API headers: **OnoOS-written**, from public documentation, in `include/` (LGPL-2.1-or-later). Never Microsoft SDK/WDK headers; no MinGW-w64 headers in the repository | ✅ |
| Bootable image: **UEFI-bootable ISO** (El Torito with an embedded FAT EFI system partition, `EFI/BOOT/BOOTX64.EFI`), built with `xorriso` and `mtools`; tested with QEMU + OVMF | ✅ |
| Document a local build (`docs/BUILDING.md`; Linux and WSL, plus a Docker build) | ✅ |
| Pinned toolchain: LLVM 18 | ✅ |
| Pinned, reproducible toolchain version (container image or script): `tools/docker/Dockerfile` | ✅ |

### 0.4 CI (GitHub Actions)

| Task | Status |
| --- | --- |
| Build workflow on every push and pull request (`.github/workflows/build.yml`) | ✅ |
| Shallow checkouts: `actions/checkout` with `fetch-depth: 1` by default; full history only for jobs that need tags or `git describe` | ✅ |
| Cache the toolchain (keyed by its pinned version) and compiler outputs (ccache or equivalent) with `actions/cache` (LLVM 18 comes from the runner's packages for now) | ⬜ |
| Licence checks on every pull request: `reuse lint` (done) and a ScanCode scan (not yet) (see `docs/LICENSING.md`) | 🟡 |
| Directory licence check: fail if a file's SPDX licence does not match its directory (GPL-2.0-or-later vs LGPL-2.1-or-later), or if `dll/` includes a header from `kernel/` (`tools/check-licences.sh`) | ✅ |
| Publish build outputs as CI artefacts, named and labelled **"VM / test only"**, with a `WARNING.txt` (experimental, may lose data, no warranty): artefact `onoos-x86_64-vm-test-only-iso` | ✅ |
| Build promotion: `dev` → `test` for testing, then `test` → `main` once tested and stable; releases tagged from `main` | ⬜ |

**Phase 0 is done when:** every pull request to `dev` is built and licence-checked by CI, the toolchain is pinned and cached, and the per-directory licence check is in place.

---

## 5. Phase 1 — First boot

Goal: OnoOS's own code boots in a VM, and CI proves it on every change. Nothing is borrowed: the loader and the kernel are OnoOS code.

Status (2026-12-04): ✅ loader, ✅ kernel entry (serial and framebuffer console, GDT/IDT, physical page allocator, pool), ✅ bootable ISO, ✅ automated boot test in CI; ⬜ timer interrupt, ⬜ APIC/IOAPIC and HAL timer, ⬜ ACPI table parsing (parsed by `hal/acpi.c` since the drivers work).

- **UEFI boot loader** (x86-64, PE32+ EFI application): reads the kernel image from the EFI system partition, gets the memory map, sets up long-mode page tables with NX enabled (`EFER.NXE`), and passes a boot information block (memory map, GOP framebuffer, ACPI RSDP, kernel image base and size, command line) to the kernel. No legacy BIOS boot.
- **Kernel entry**: the kernel is a PE32+ image; early console over the serial port (COM1) and the UEFI framebuffer, CPU setup (GDT, TSS, IDT, exceptions), physical memory allocator, kernel heap, timer interrupt, a debug log. All memory is mapped W^X (never writable and executable at once).
- **HAL skeleton**: local APIC and IOAPIC (legacy 8259 PIC masked), APIC timer, ACPI table parsing for the basics.
- **Bootable image**: a script that builds `onoos-<version>-x86_64-vm-test-only.iso` with the loader and kernel, plus `WARNING.txt`. It boots in QEMU, VirtualBox (EFI enabled), VMware (UEFI firmware) and Hyper-V Generation 2 (Secure Boot off).
- **Automated boot test**: start the image in QEMU with OVMF, read the serial log, fail the build if the kernel does not reach its "boot complete" marker in time.

**Milestone M1 — "It boots":** first ISO (VM / test only) that the maintainer can boot in a VM, and that boots the OnoOS kernel in QEMU with a green automated boot test.

---

## 6. Phase 2 — Kernel core

Goal: an NT-style executive that can run a first user-mode process.

- **Executive:** object manager and namespace, handles, process and thread manager, scheduler (SMP-ready design from the start), synchronisation objects, virtual memory manager, I/O manager with IRPs. Status (2026-12-04): ✅ multiprocessor support (application processors started from the MADT, per-processor KPCR/GDT/TSS, IPIs, TLB shootdown, affinity, CI boots with 1, 2 and 4 processors), ✅ kernel and user APCs, alertable waits, `NtQueueApcThread`/`NtContinue`, ✅ priority boosts, ✅ terminating other threads and processes; ⬜ device interrupts spread over processors, ⬜ per-processor ready queues, ⬜ thread suspension, ⬜ I/O completion queues.
- **Memory manager:** Status (2026-12-04): ✅ per-process address spaces (VADs), demand-zero pages, guard pages and stack growth, ✅ section objects (shared memory, read-only file mappings read on demand, image sections cached per file so that every process shares the pages of `ntdll` and other DLLs), ✅ copy-on-write, ✅ working-set aging and trimming (shared pages, all-zero pages, file cache) and memory statistics (`ProcessVmCounters`), ✅ page file (`PAGEFILE.SYS`, transition pages, page-in on fault), ✅ writable file mappings written back in place and coherent with `NtReadFile`/`NtWriteFile`, ✅ user-mode file handles (`NtCreateFile`/`NtOpenFile`/`NtReadFile`/`NtWriteFile`) and file sections (`NtCreateSection` on a file, data and `SEC_IMAGE`); ✅ user large pages (`MEM_LARGE_PAGES`, 2 MiB) and XSAVE state for AVX/AVX-512/AMX (local-AI track, [section 20](#20-local-ai-track-across-phases)); ⬜ creating and growing files, ⬜ commit limits, ⬜ ASLR. See [docs/KERNEL.md](docs/KERNEL.md).
- **Security reference monitor:** Status (2026-12-04): ✅ SIDs, access tokens (user, groups, privileges, integrity level, default DACL), system token, security descriptors with inheritance, `SeAccessCheck` (DACLs, owner rights, `MAXIMUM_ALLOWED`, mandatory integrity) wired into object open, creation and handle duplication, namespace security, token and object-security system services, no auditing by design. Status (2026-12-05): ✅ thread impersonation (levels, `SeImpersonatePrivilege` rules, integrity and restriction limits), ✅ logon sessions and `NtCreateToken`, ✅ restricted, write-restricted and LUA tokens (`NtFilterToken`, two-pass access check), ✅ linked (elevated/limited) tokens, ✅ object ACEs and `NtAccessCheckByType(ResultList)`; ✅ impersonation scope guards (revoked on every path and at thread exit), linked tokens checked as subsets (no cycle, no leak, no climb from a restricted token), bounded non-recursive object type trees; ✅ minimal user-mode LSA (accounts, logon sessions via `NtCreateLogonSession`/`NtDeleteLogonSession`, user, administrator (UAC pair) and service tokens); ⬜ credential store, LSA as its own process. See [docs/SECURITY.md](docs/SECURITY.md).
- **System calls:** the native system-call interface, designed for NT 10.0 semantics, entered only through `SYSCALL`/`SYSRET` (no `int 2e` path, no 32-bit entry points).
- **Minimal drivers:** storage for the VM (AHCI or virtio), a first read-only file system, keyboard, serial. Status (2026-12-04): ✅ ACPI static tables (MADT, FADT, MCFG), ✅ PCI/PCIe enumeration, ✅ I/O manager skeleton (driver/device objects, synchronous IRPs, mounting), ✅ AHCI (SATA disks, ATAPI) and PCI IDE (PIO), ✅ MBR/GPT/El Torito partitions, ✅ read-only FAT12/16/32 with long names and the kernel file API, ✅ PS/2 keyboard (IRQ 1); ⬜ virtio, ⬜ asynchronous I/O, ⬜ object-manager namespace for devices.
- **User mode:** PE32+ loader (64-bit images only; 32-bit images are refused with a clear error), `ntdll` with the native API, a native "init" process (in the spirit of `smss`). *Started (2026-12-04):* `SYSCALL` entry and generated service table, kernel image mapper on image sections (shared pages, relocations, dependent DLLs, W^X), `ntdll` start-up loader (imports, forwarders), first process `onoinit` checked by the CI boot test. See [docs/USERMODE.md](docs/USERMODE.md).
- **Tests:** kernel unit tests and a user-mode native test suite run in QEMU by CI.
- **Design notes:** one short document in `docs/` per executive component, citing the public references used (clean-room provenance).

**Milestone M2 — "First process":** a native user-mode program starts on `ntdll`, makes system calls, and its output is checked by CI.

---

## 7. Phase 3 — Win32 base

Goal: real Windows programs start, first in a console, then with a simple GUI.

- **Win32 base:** `kernelbase`/`kernel32`, API sets, CSR-style subsystem server, console host.
- **First graphics:** framebuffer driver, window manager and `win32k`-style kernel part, `user32`/`gdi32` basics.
- **Compatibility tests:** API behaviour tests written against public documentation, run on Windows to record the expected results, then on OnoOS. Results stored per build.
- **Identity:** OnoOS branding in boot screens and the first shell; version scheme: `0.<minor>.<patch>` until 1.0, nightlies named `0.<minor>-nightly-YYYYMMDD`.
- **Benchmark harness:** boot time, idle RAM, disk footprint, plus a few CPU and I/O benchmarks, run on the same VM as Windows 11 to compare.
- **Privacy audit:** list every component that opens a network connection (none yet), and keep that list as a release check (`docs/PRIVACY.md`).

**Milestone M3 — "Win32 runs":** a fixed list of console tools and simple GUI programs runs in a VM, and every build has published test and benchmark results.

---

## 8. Phase 4 — Modern NT

Goal: the kernel and user mode expose enough of NT 10.0 (the Windows 10 and Windows 11 API level; older NT 6.x behaviour only where NT 10.0 itself keeps it) for modern applications to install and run.

- **Boot and disks:** GPT, installer-friendly disk layout.
- **Kernel/executive:** SMP stability, memory manager features, the NT 10.0 system calls and kernel objects that modern software relies on. Status (2026-12-05): ✅ NT 10.0 version reporting (PEB, `RtlGetVersion`, `RtlVerifyVersionInfo`), ✅ `KUSER_SHARED_DATA` (read-only, tick count and performance counter without a system call), ✅ `NtQuerySystemInformation` (basic, processor, time of day, debugger, code integrity, Secure Boot); ⬜ the other information classes, ⬜ API set schema.
- **User mode:** `kernelbase` / API sets, NT 10.0 Win32 APIs, modern loader features, Unicode and locale updates.
- **Storage and file systems:** NVMe/AHCI, NTFS read-write as a first-class file system (written from the public on-disk format documentation).
- **Security model:** enough of tokens, ACLs and integrity levels for installers and modern apps (the core exists since Phase 2, with impersonation, restricted and linked tokens: see [docs/SECURITY.md](docs/SECURITY.md); and a minimal logon service; still needed: a credential store and UAC prompts on top of linked tokens).

**Milestone M4 — "Modern apps run":** a fixed list of **64-bit** applications installs and runs on x86-64: for example a current web browser, 7-Zip, Notepad++, LibreOffice, VLC, a .NET (Framework and modern .NET) application, all in their x64 builds. 32-bit installers and applications are not supported at all. The list is agreed at the start of the phase and tracked with the compatibility tests started in Phase 3.

---

## 9. Phase 5 — Apps and games

Goal: the "faster than Windows 11 for apps and games" promise becomes testable.

- **Graphics stack:** a working Vulkan path, then DirectX 9–11 via [DXVK](https://github.com/doitsujin/dxvk) and DirectX 12 via [VKD3D-Proton](https://github.com/HansKristian-Work/vkd3d-proton). These are third-party projects: reusing them requires approval under the third-party policy in `docs/LICENSING.md`; otherwise OnoOS writes its own translation layer.
- **GPU drivers.** **Recommendation:** in VMs, OnoOS's own simple drivers first (UEFI GOP framebuffer, then virtio-gpu), so that the desktop works early. For real GPUs, the primary path is a **WDDM implementation that loads the vendors' own x64 Windows drivers**, because that is the only path to day-one support of new GPUs and matches the "Windows drivers natively" goal; it depends on the kernel driver exception (Phase 0.2). Porting open-source drivers stays a research fallback only. 🟡
- **Runtimes:** Visual C++ redistributables, .NET, DirectX redistributables, common game launchers.
- **Audio and input:** modern audio stack, game controllers.

**Milestone M5 — "Games run":** a fixed list of 64-bit games runs with published frame-rate comparisons against Windows 11 on the same hardware.

---

## 10. Phase 6 — Real hardware

Goal: OnoOS is usable as a daily system on real, modest machines.

- **Driver model:** WDM completeness, then KMDF and UMDF, so that vendor x64 drivers load (Windows has no 32-bit drivers on x64, so nothing is lost).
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

## 12. Out of scope for now

- **32-bit and 16-bit applications: cancelled for good (2026-12-05).** No WoW64-like layer, no 16-bit support. A second user-mode ABI with compatibility-mode code and thunked system calls is too much attack surface for OnoOS's security goals. The loader refuses 32-bit images with a clear error. Consequences: 32-bit-only programs and games, and 32-bit installers, do not run.
- **32-bit kernel and 32-bit drivers.** Never planned: 64-bit Windows has none either.
- **16-bit (DOS, Win16) programs.** Never planned natively.
- **Legacy BIOS boot.** Not planned; UEFI only (every VM tool and every PC sold since about 2012 supports it).
- **Other CPU architectures (ARM64).** Not before 1.0.
- **TPM.** Not supported, ever: OnoOS does not require, use or talk to a TPM. Disk encryption, measured boot and anti-rollback are done without one (see [section 19.5](#195-cryptography-and-boot)). Reason: user privacy (an opaque chip, remote attestation) and no real gain over a passphrase-unlocked volume.
- **Auditing (security event log of access checks).** Deliberately absent: it costs performance and mostly serves surveillance of users; debugging tools cover the rest.

Secure Boot is **not** out of scope: it is mandatory for release images (the shim refuses to start when the firmware's Secure Boot is off), and only the CI test ISOs for virtual machines run without it. See [docs/SECURE-BOOT.md](docs/SECURE-BOOT.md).

## 13. From-scratch strategy

Writing everything from scratch only works if each piece stays small, tested, and legally clean.

- **One component at a time**, in the order of the phases above; no component is started before what it depends on boots and is tested.
- **Design note first:** a short document in `docs/` for each component, listing the public references used (this is also the provenance record).
- **Tests first where possible:** behaviour tests written from documentation and checked on Windows, then implemented on OnoOS.
- **Clean room:** ReactOS, Wine and Windows are references for behaviour only, never for code (see [CONTRIBUTING.md](CONTRIBUTING.md#clean-room-and-provenance-policy)).
- **Benchmarks from the start** for anything on a hot path (scheduler, memory manager, I/O, graphics).

---

## 14. How OnoOS differs from LiberNT and ReactOS

| | OnoOS focus |
| --- | --- |
| **Privacy** | Privacy as a release blocker, with a published audit of every network-facing component. |
| **Codebase** | Written from scratch: a clear per-directory licence model, known provenance for every line, no legacy NT 5.x or 32-bit code. |
| **Performance** | Published benchmarks against Windows 11 from Phase 3 onwards. |
| **Modest hardware** | Reference low-end machine tested at every release; no online account requirement. |
| **No TPM, mandatory Secure Boot** | TPM not supported (privacy); Secure Boot required, with OnoOS's own keys and a post-quantum signed chain after the firmware. |
| **Per-app sandbox** | Every installed app has its own SID, restricted token, data folder and explicit permissions, like a hardened mobile OS, with a fast path for games and pro apps. |
| **x86-64 only, modern APIs first** | One 64-bit ABI with NX always on; no 32-bit or 16-bit apps, ever; no BIOS, no NT 5.x. |
| **Process** | Always-bootable `dev`, automated boot tests, public tracking. |

---

## 15. Tracking

Proposal (not set up yet, pending the maintainer's approval):

- **GitHub Milestones** for M1 to M7, matching the phases above.
- **GitHub Issues** for each task in this document, with labels per area (`area:boot`, `area:kernel`, `area:build`, `area:licence`, `area:graphics`, …) and per type (`type:task`, `type:bug`, `type:decision`).
- **A GitHub Project board** with columns *Backlog / Next / In progress / Review / Done*.
- This file stays the summary: each task row links to its issue once issues exist, and the status column is updated when a milestone moves.

---

## 16. Next actions

In order:

1. Merge this update (x86-64 only, decisions and recommendations) from `dev` into `main`.
2. Write the UEFI loader, a kernel that prints to the serial port, and the ISO build script (Phase 1, in progress), following [docs/BUILDING.md](docs/BUILDING.md).
3. Add the GitHub Actions workflow: shallow checkout, cached pinned LLVM, `reuse lint`, the directory licence check, ScanCode, the ISO build and the QEMU boot test; publish the ISO as a "VM / test only" artefact.
4. Approve the wording of the kernel driver exception (Phase 0.2) before any outside contribution to `kernel/` or `drivers/`.
5. Set up Milestones, labels, Issues and the Project board.

## 17. Decisions and recommendations

Every question that was open now has an answer. ✅ rows are decided; 🟡 rows are recommendations that need the maintainer's explicit sign-off because they are legal or far away.

| Question | Decision or recommendation | Why | Status |
| --- | --- | --- | --- |
| NT version | NT 10.0 only, reported as 10.0.26100 (Windows 11 24H2 SDK API level); no NT 6.x target (2026-12-05) | Recent apps, games and runtimes check for 10.0 and a minimum build; one modern ABI (`KUSER_SHARED_DATA`, PEB, version APIs) instead of several | ✅ |
| CPU architecture | x86-64 only; no 32-bit or 16-bit applications, ever (2026-12-05) | Less work, one clean ABI, NX/XD always available, no second ABI to attack | ✅ |
| TPM | Not supported | User privacy: opaque chip, remote attestation; passphrase + ML-KEM recovery key instead | ✅ |
| Secure Boot | Mandatory for release images; OnoOS's own db key, not Microsoft's third-party CA; hybrid Ed25519 + ML-DSA-65 after the firmware | A verified chain from firmware to the last driver, controlled by OnoOS and the user | ✅ |
| CPU baseline | x86-64 + NX + `CMPXCHG16B` + `LAHF`/`SAHF` (Windows 10 x64 level); no SSE4.2/POPCNT requirement | Runs on older, modest CPUs that Windows 11 rejects | ✅ |
| Firmware and image | UEFI only; hybrid ISO with an embedded EFI system partition; QEMU + OVMF in CI | Works in every current VM tool; one boot path to maintain | ✅ |
| Toolchain | LLVM/Clang + `lld-link`, pinned version | Native PE/COFF and Microsoft x64 ABI, cross-compiles from Linux and Windows with one compiler, permissive licence | ✅ |
| Languages | C17 + minimal assembly; C++ only in user mode later where APIs need it | Simple, predictable code generation in the kernel; easy for contributors | ✅ |
| Build system | CMake + Ninja | Widely known, works on Linux and Windows, good LLVM support | ✅ |
| Windows API headers | OnoOS-written, in `include/` (LGPL-2.1-or-later) | No licence or provenance question; only what OnoOS implements | ✅ |
| Version scheme | `0.x` until 1.0; nightlies `0.<minor>-nightly-YYYYMMDD` | Clear "not stable" signal | ✅ |
| Kernel licence exception for third-party drivers | Yes: narrow exception for drivers that use only documented Windows driver interfaces; to be added before the first outside contribution to `kernel/` or `drivers/` | Required to load vendor Windows drivers (GPU, Wi-Fi) without GPL questions; impossible to add later without every contributor's agreement | 🟡 |
| Reuse of third-party code | None by default; case by case for large isolated components (DXVK, VKD3D-Proton, an ACPI interpreter); Wine DLLs and MinGW-w64 headers not imported | Keeps the clean-room promise while not rewriting decades of graphics/ACPI work | 🟡 |
| GPU driver strategy | VMs: own GOP framebuffer then virtio-gpu driver. Real GPUs: WDDM implementation loading vendor x64 Windows drivers; ported open-source drivers only as fallback research | Day-one support of new GPUs, matches the native-drivers goal | 🟡 (Phase 5) |

## 18. Main risks

- **Scope and time to first boot:** writing everything from scratch is a very large effort, and the first useful image is far away. Mitigation: narrow targets (x86-64 only, UEFI only, VMs first), small milestones that each boot and are tested.
- **Contributors:** few people know NT internals. Mitigation: good docs and design notes, small well-defined issues.
- **Legal (contamination):** a single file copied from Microsoft, leaked, or ReactOS code would taint the repository. Mitigation: clean-room policy, provenance in every pull request, REUSE and ScanCode checks in CI.
- **Licence boundary:** GPL code leaking into the LGPL DLLs would change their licence. Mitigation: per-directory rules in `docs/LICENSING.md`, a CI check on SPDX headers and include paths.
- **Trademarks:** confusion with Windows or ReactOS. Mitigation: clear OnoOS name and identity, third-party names used only to describe compatibility.
- **User safety:** early images are unstable and insecure. Mitigation: images labelled "VM / test only", no-warranty notice, no real-hardware support claimed before Phase 6.
- **32-bit software:** some programs and many older games exist only as 32-bit builds and will never run (decision of 2026-12-05). Mitigation: the compatibility lists for M4 and M5 use 64-bit software; the loader shows a clear message for 32-bit images.
- **Sandbox cost and breakage:** a strict per-app sandbox can slow games or break older Windows software. Mitigation: checks at open time only (no per-call cost), a graded compatibility profile, a dedicated profile for games and pro suites, and benchmarks that fail the build when the budget is exceeded (section 19.1).
- **Third-party kernel drivers:** one bug in a ring-0 vendor driver compromises the whole system. Mitigation: section 19.3.
- **Hardware and GPU drivers:** the biggest technical unknown for games and real hardware. Mitigation: VMs first, a short list of reference hardware, early research during Phase 4.

## 19. Security tracks (across phases)

OnoOS wants to be as secure as a hardened mobile OS (GrapheneOS is the model for the sandbox) **without** slowing down games, the OS itself or large professional applications. These tracks run alongside the phases above; each item lands as soon as what it depends on exists.

Design rule for every item: **pay at open time, not per call.** NT already checks access when a handle is opened and then only compares the granted rights; the sandbox, the per-app namespaces and the permission checks follow the same rule, so a running game or a compile job pays nothing per system call. Every item comes with a benchmark, and a measurable slowdown on the reference games and pro apps is a bug.

### 19.1 Native App Sandbox

Goal: every installed application has its **own identity**, not just the user's. Today, on Windows, two applications started by the same user usually share one token and the same files, registry and named objects.

| Task | Status |
| --- | --- |
| Per-app identity: each installed application gets a unique SID (derived from its package identity), added to its token | ⬜ |
| Restricted / filtered token by default (`NtFilterToken`, low or a dedicated integrity level), built from the existing restricted tokens, integrity levels and object manager ([docs/SECURITY.md](docs/SECURITY.md)) | ⬜ |
| AppContainer-compatible SIDs and **capability SIDs** (network client/server, camera, microphone, devices, shared folders, clipboard…), so that per-app policy is expressed in normal ACLs | ⬜ |
| Per-app data folder, registry hive and object namespace; no direct access to the rest of the user profile | ⬜ |
| Permissions **denied or partitioned by default**, granted per application by the user: network, camera/microphone, other devices, shared folders, clipboard | ⬜ |
| **File picker broker:** the app sees only the files the user picks in a system dialog (a handle is passed), never the whole disk | ⬜ |
| **Graded compatibility profiles:** *strict* (default for modern third-party apps), *compatible* (older or tightly coupled Windows software: more permissive, still isolated from other apps' data), *dedicated space* (below) | ⬜ |
| **Dedicated space for games and pro suites:** full, direct GPU access and extended compatibility (anti-cheat, launchers, plug-ins), with its own storage, kept apart from everyday personal data (documents, browser, mail) | ⬜ |
| Policy per application, not only per account or integrity level; settings UI to grant and revoke | ⬜ |
| Performance budget: no measurable frame-rate or load-time difference between a game in the dedicated space and the same game unsandboxed; benchmarks in CI | ⬜ |

### 19.2 Win32, GUI and IPC isolation

On Windows, the window manager, window messages (`user32`/`win32k`) and named objects (`\BaseNamedObjects`) have historically been a major way out of sandboxes. OnoOS designs their isolation **before** writing them (Phase 3).

| Task | Status |
| --- | --- |
| Window isolation: a sandboxed app cannot send messages to, hook, read or inject into windows of other apps or of a higher integrity level (UIPI-like, extended to per-app identity) | ⬜ |
| Clipboard partitioned per app; reading another app's data needs a user action (paste) | ⬜ |
| Per-app (and per-session) named-object namespaces instead of one shared `\BaseNamedObjects` | ⬜ |
| IPC (LPC/ALPC, pipes, sections) checked against the per-app identity at connect time; brokers validate every request | ⬜ |
| Kernel graphics/window code kept minimal; as much as possible in a user-mode server, fuzzed like the system calls ([docs/HARDENING.md](docs/HARDENING.md)) | ⬜ |

### 19.3 Trust boundary of Windows drivers (WDM/KMDF)

OnoOS aims to load x64 Windows drivers, and on NT a kernel driver runs in ring 0: one bug or exploit in a third-party driver can take over the whole system.

| Task | Status |
| --- | --- |
| Mandatory signatures for the kernel and every driver (hybrid Ed25519 + ML-DSA-65) ([docs/CODE-INTEGRITY.md](docs/CODE-INTEGRITY.md)) | ✅ |
| Control-flow guard for kernel and driver indirect calls | ✅ |
| Limit third-party kernel drivers to what is essential (storage, GPU, network); everything else as user-mode drivers (UMDF-like) or isolated services | ⬜ |
| Hardened I/O interfaces: strict checks of IOCTL buffers and lengths, `METHOD_NEITHER` restricted, device objects with secure default ACLs | ⬜ |
| IOMMU (VT-d / AMD-Vi) protection against DMA from devices and their drivers | ⬜ |
| Block list for known vulnerable signed drivers (`CiBlockedImages`) kept up to date | 🟡 |
| Hypervisor-enforced code integrity and protected kernel data (later) | ⬜ |

### 19.4 Security model: remaining work

From [docs/SECURITY.md](docs/SECURITY.md):

| Task | Status |
| --- | --- |
| Credential store and a real credential verifier for the LSA (with the crypto work: memory-hard password hashing, keys sealed by the user's secret, no TPM) | ⬜ |
| LSA as its own process, called from other processes through LPC/ALPC | ⬜ |
| UAC consent prompts on top of linked tokens, on a secure desktop | ⬜ |
| Dynamic context tracking for impersonation (today copies are always static) | ⬜ |
| AppContainer and capability SIDs (needed by 19.1) | ⬜ |
| Callback ACEs and conditional expressions (conditional ACEs), for context-dependent access rules | ⬜ |
| Automatic inheritance when a parent's DACL changes, so that permissions on a tree of files or objects stay consistent when an upstream rule changes | ⬜ |
| Auditing | deliberately absent |

### 19.5 Cryptography and boot

From [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md), [docs/SECURE-BOOT.md](docs/SECURE-BOOT.md), [docs/DISK-ENCRYPTION.md](docs/DISK-ENCRYPTION.md), [docs/MEASURED-BOOT.md](docs/MEASURED-BOOT.md) and [docs/TLS.md](docs/TLS.md). None of it uses a TPM.

| Task | Status |
| --- | --- |
| Hybrid signatures (Ed25519 + ML-DSA-65), boot shim under Secure Boot, ONOVOL disk encryption with ML-KEM recovery key | ✅ |
| Constant-time bitsliced AES for processors without AES-NI (old Pentium/Celeron), so that disk encryption works there too | ✅ |
| LMS / XMSS signature verification (SP 800-208) for firmware-grade signatures; host-side stateful signers | ✅ (signing key store for real firmware keys: ⬜) |
| Measured boot without a TPM: SHA-512 hash-chain log of each stage, handed to the kernel, boot fingerprint shown to the user ([docs/MEASURED-BOOT.md](docs/MEASURED-BOOT.md)) | ✅ |
| Anti-rollback: security version in every signature, minimums in a boot-only UEFI variable and in the encrypted volume header | ✅ |
| Boot from an encrypted system volume (unlock in the loader, kernel read from the decrypted volume, key handed to the kernel, then wiped) | ✅ (installer: ⬜) |
| TLS stack: TLS 1.3, hybrid X25519MLKEM768 key exchange, ML-DSA-65 / Ed25519, pinned keys ([docs/TLS.md](docs/TLS.md)) | ✅ (network stack, web PKI validation, Schannel-compatible provider: ⬜) |

### 19.6 CET shadow stacks, and testing them in CI

CET shadow stacks protect return addresses (control-flow guard covers only forward edges), and indirect branch tracking (IBT) stops jumps into the middle of code. The QEMU emulator (TCG) that CI uses does not implement CET, and GitHub's runners have no CET hardware. Bochs 3.1 (August 2026) emulates CET and boots UEFI through OVMF, so CI tests CET there. Details: [docs/HARDENING.md](docs/HARDENING.md#cet-indirect-branch-tracking-and-shadow-stacks).

| Task | Status |
| --- | --- |
| Kernel support **optional at run time** (CPUID check, `cet=off\|on\|strict`): everything keeps booting in today's QEMU CI, CET turns on wherever the processor has it | ✅ |
| Kernel indirect branch tracking (`-fcf-protection=branch`, ENDBR64 on IDT/SYSCALL entries); drivers without landing pads turn it off (or are refused with `cet=strict`) | ✅ |
| User shadow stacks for `/CETCOMPAT` executables, as on Windows (onoinit runs on one) | ✅ |
| Static check of the landing pads on every build (`tools/check-endbr.py`) | ✅ |
| **Emulated CET in CI:** job `cet-bochs` boots the ISO in Bochs 3.1 (Tiger Lake model); a kernel jump without ENDBR64 and a user return-address overwrite must raise #CP (`tools/cet-test.sh`) | ✅ |
| **Hardware-backed CI job:** QEMU with KVM (`-enable-kvm -cpu host`) on a CET-capable machine (Intel 11th gen / Tiger Lake or later, AMD Zen 3 or later), registered as a self-hosted GitHub runner. Guest CET under KVM needs a recent host kernel ([KVM CET virtualization](https://patchew.org/linux/20250704085027.182163-1-chao.gao@intel.com)) and a QEMU with CET support for KVM ([QEMU series](https://patchew.org/QEMU/20251211060801.3600039-1-zhao1.liu@intel.com)); measures the real cost | ⬜ |
| Kernel shadow stacks (per-thread and IST supervisor shadow stacks, tokens, SAVEPREVSSP/RSTORSSP); shadow stacks for new threads and SEH unwinding once user mode has them | ⬜ |

---

## 20. Local AI track (across phases)

Goal: the Windows x64 builds of common local-AI runtimes (llama.cpp, Ollama, LM Studio, ONNX Runtime with DirectML, PyTorch, whisper.cpp) run unchanged on OnoOS, at least as fast as on Windows 11 on the same machine, inside the App Sandbox, with nothing leaving the device. Design, security model and test plan: [docs/LOCAL-AI.md](docs/LOCAL-AI.md).

| Task | Phase | Status |
| --- | --- | --- |
| XSAVE state for user threads: AVX/AVX2/FMA, AVX-512, AMX enabled in `XCR0`; per-thread state switched with `XSAVEOPT`; AMX tiles allocated on first use (`IA32_XFD`); boot self-test of register isolation | 2 | ✅ |
| Large pages: `MEM_LARGE_PAGES` (2 MiB, zeroed, resident, never executable), `SeLockMemoryPrivilege` checked; boot self-tests | 2 | ✅ |
| `ONOAITST.EXE` boot test in a Performance sandbox (feature reporting, AVX2/AVX-512 compute against scalar results, registers across system calls, AMX, large pages) | 2 | ✅ |
| AVX-512 paths tested in CI under Bochs (Tiger Lake model, `cet-bochs` job); AMX on hardware with KVM | 2 | 🟡 |
| `KUSER_SHARED_DATA.XState` and `ProcessorFeatures[]` follow `XCR0` (✅); `IsProcessorFeaturePresent`, `GetEnabledXStateFeatures` in kernel32 | 3 | 🟡 |
| `CONTEXT_XSTATE` / `CONTEXT_EX` in thread contexts and exception dispatch | 3 | ⬜ |
| Hybrid CPUs: core type (CPUID 0x1A), `EfficiencyClass`, compute threads preferred on P-cores, EcoQoS honoured | 3–4 | ⬜ |
| `NtLockVirtualMemory`, `PrefetchVirtualMemory`, model files over 4 GiB, read-ahead | 4 | ⬜ |
| NUMA: ACPI SRAT/SLIT, per-node page lists, `VirtualAllocExNuma` | 4 | ⬜ |
| AI sandbox profile (Performance minus network by default, model-download broker, large-page privilege on user consent) | 4 | ⬜ |
| GPU compute through WDDM and vendor drivers: Vulkan, D3D12 + DirectML, CUDA, ROCm/HIP, OpenCL | 5 | ⬜ |
| NPUs through MCDM (Intel NPU, AMD XDNA) | 5–6 | ⬜ |
| Published benchmarks against Windows 11 (`llama-bench`, whisper.cpp, ONNX Runtime) | 5 | ⬜ |

**Milestone M5-AI — "Local AI runs":** llama.cpp (CPU and Vulkan or CUDA) and ONNX Runtime run a fixed list of models on OnoOS with published tokens/s against Windows 11 on the same hardware.
