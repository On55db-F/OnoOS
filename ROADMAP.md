# OnoOS Roadmap

This roadmap is both the public plan and the project's internal tracking document. It says **where we start, what comes next, and where we want to go**. It is updated whenever a milestone moves.

> **Status (2026-12-04): Phase 0 — Foundations, Phase 1 — First boot started.** Target: **x86-64 only**. There is no bootable image yet. Everything after Phase 1 is a plan, not a promise.

Legend: ✅ done or decided · 🟡 in progress, or recommended and waiting for the maintainer's sign-off · ⬜ not started

All earlier ❓ open decisions now carry a recommendation; see [section 17](#17-decisions-and-recommendations).

---

## 1. Reality check

OnoOS aims at something very large: an NT-compatible OS that runs Windows 10/11 applications and drivers natively, faster and lighter than Windows 11.

For scale: [ReactOS](https://reactos.org), started in 1998 and with a long list of contributors, is still alpha software (0.4.16 is the current release line), mostly targets the Windows Server 2003 (NT 5.2) API level, and is only now moving towards NT 6 and solid x86-64 support. [LiberNT](https://libernt.com) is a fork of it aiming at Windows 11 compatibility.

**Decision (2026-12-04): OnoOS is written from scratch.** It does not import ReactOS or any other NT reimplementation (this replaces the earlier plan to start from the ReactOS codebase). ReactOS, Wine and Windows are used only as references, in a clean-room style. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/LICENSING.md](docs/LICENSING.md).

What this means for OnoOS:

- **Full control and a clean licence model**, at the cost of a **much longer road to the first bootable image**. This is accepted.
- **No legacy.** We start directly with x86-64, UEFI, and NT 6+ / Windows 10-11 interfaces as the target, instead of carrying 32-bit and NT 5.x code.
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
- **Memory manager:** Status (2026-12-04): ✅ per-process address spaces (VADs), demand-zero pages, guard pages and stack growth, ✅ section objects (shared memory, read-only file mappings read on demand, image sections cached per file so that every process shares the pages of `ntdll` and other DLLs), ✅ copy-on-write, ✅ working-set aging and trimming (shared pages, all-zero pages, file cache) and memory statistics (`ProcessVmCounters`), ✅ page file (`PAGEFILE.SYS`, transition pages, page-in on fault), ✅ writable file mappings written back in place and coherent with `NtReadFile`/`NtWriteFile`, ✅ user-mode file handles (`NtCreateFile`/`NtOpenFile`/`NtReadFile`/`NtWriteFile`) and file sections (`NtCreateSection` on a file, data and `SEC_IMAGE`); ⬜ creating and growing files, ⬜ commit limits, ⬜ ASLR. See [docs/KERNEL.md](docs/KERNEL.md).
- **Security reference monitor:** Status (2026-12-04): ✅ SIDs, access tokens (user, groups, privileges, integrity level, default DACL), system token, security descriptors with inheritance, `SeAccessCheck` (DACLs, owner rights, `MAXIMUM_ALLOWED`, mandatory integrity) wired into object open, creation and handle duplication, namespace security, token and object-security system services, no auditing by design. Status (2026-12-05): ✅ thread impersonation (levels, `SeImpersonatePrivilege` rules, integrity and restriction limits), ✅ logon sessions and `NtCreateToken`, ✅ restricted, write-restricted and LUA tokens (`NtFilterToken`, two-pass access check), ✅ linked (elevated/limited) tokens, ✅ object ACEs and `NtAccessCheckByType(ResultList)`; ✅ impersonation scope guards (revoked on every path and at thread exit), linked tokens checked as subsets (no cycle, no leak, no climb from a restricted token), bounded non-recursive object type trees; ✅ minimal user-mode LSA (accounts, logon sessions via `NtCreateLogonSession`/`NtDeleteLogonSession`, user, administrator (UAC pair) and service tokens); ⬜ credential store, LSA as its own process. See [docs/SECURITY.md](docs/SECURITY.md).
- **System calls:** the native system-call interface, designed for NT 6+ semantics, entered only through `SYSCALL`/`SYSRET` (no `int 2e` path, no 32-bit entry points).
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

Goal: the kernel and user mode expose enough of NT 6+ (Vista to Windows 11) for modern applications to install and run.

- **Boot and disks:** GPT, installer-friendly disk layout.
- **Kernel/executive:** SMP stability, memory manager features, the NT 6+ system calls and kernel objects that modern software relies on.
- **User mode:** `kernelbase` / API sets, NT 6+ Win32 APIs, modern loader features, Unicode and locale updates.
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
- **Secure Boot.** Images are unsigned until Phase 7; VMs must have Secure Boot turned off.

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
| **Modest hardware** | Reference low-end machine tested at every release; no TPM or online account requirement. |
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
| CPU architecture | x86-64 only; 32-bit apps later via a WoW64-like layer (out of scope for now) | Less work, one clean ABI, NX/XD always available | ✅ |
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
- **32-bit software:** some programs and many older games exist only as 32-bit builds and will not run until the WoW64-like layer exists. Mitigation: the compatibility lists for M4 and M5 use 64-bit software; the loader shows a clear message for 32-bit images.
- **Hardware and GPU drivers:** the biggest technical unknown for games and real hardware. Mitigation: VMs first, a short list of reference hardware, early research during Phase 4.
