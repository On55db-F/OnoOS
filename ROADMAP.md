# OnoOS Roadmap

This roadmap is both the public plan and the project's internal tracking document. It says **where we start, what comes next, and where we want to go**. It is updated whenever a milestone moves.

> **Status (2026-12-04): Phase 0 — Foundations.** There is no code and no bootable image yet. Everything after Phase 0 is a plan, not a promise.

Legend: ✅ done · 🟡 in progress · ⬜ not started · ❓ decision needed

---

## 1. Reality check

OnoOS aims at something very large: an NT-compatible OS that runs Windows 10/11 applications and drivers natively, faster and lighter than Windows 11.

For scale: [ReactOS](https://reactos.org), started in 1998 and with a long list of contributors, is still alpha software (0.4.16 is the current release line), mostly targets the Windows Server 2003 (NT 5.2) API level, and is only now moving towards NT 6 and solid x86-64 support. [LiberNT](https://libernt.com) is a fork of it aiming at Windows 11 compatibility.

What this means for OnoOS:

- **We do not start from zero.** Starting from ReactOS gives us a kernel, a boot path, a Win32 subsystem, drivers and test suites on day one.
- **"Rewrite most of it" is a multi-year goal**, done one component at a time, only when a rewrite clearly brings something (64-bit, NT 6+ APIs, performance, maintainability).
- **Each phase must end with something that boots and that we can measure.** No phase is "done" on paper.
- **Small team, narrow focus.** Early on, we support one CPU architecture (x86-64), one firmware type (UEFI, BIOS kept only while it costs nothing), and a short list of virtual and real hardware.

---

## 2. Principles that drive priorities

1. **Always bootable.** `dev` must build and boot in a VM at all times. CI enforces it.
2. **Measure before claiming.** Performance and compatibility claims come from published, reproducible benchmarks and test results.
3. **Privacy is a release blocker.** No telemetry, no hidden network traffic, no mandatory online account. A privacy regression blocks a release like a crash does.
4. **Legally clean.** Clean-room policy (see [CONTRIBUTING.md](CONTRIBUTING.md)) and licence compatibility are checked before code is merged, not after.
5. **Upstream-friendly while it is useful.** As long as most of the code comes from ReactOS, we keep the ability to pull fixes from it, and we send generic fixes back.

---

## 3. Phases at a glance

| Phase | Goal | Exit criterion | Status |
| --- | --- | --- | --- |
| **0. Foundations** | Repository, licence, ReactOS import, build, CI | CI builds an ISO from `dev` on every push | 🟡 |
| **1. First boot** | OnoOS boots and installs in a VM, automatically tested | Unattended install + boot to desktop in QEMU, checked by CI | ⬜ |
| **2. Own the base** | OnoOS identity, x86-64 first, test and benchmark infrastructure | x86-64 build is the default; test and benchmark results published per build | ⬜ |
| **3. Modern NT foundations** | UEFI, NT 6+ kernel and user-mode APIs, SMP, modern storage | A defined list of "modern" apps (see milestone M3) starts and runs | ⬜ |
| **4. Apps and games** | DirectX via Vulkan, GPU drivers, modern runtimes | A defined list of games and office apps runs, with published frame rates | ⬜ |
| **5. Real hardware** | Drivers (WDM/KMDF), power management, Wi-Fi, USB 3 | OnoOS runs as a daily driver on 3 reference machines | ⬜ |
| **6. Product 1.0** | Shell, installer, updates, docs | Public 1.0 release | ⬜ |

Phases overlap: work on Phase 3 can start before Phase 2 is closed, but a phase is only marked ✅ when its exit criterion is met.

---

## 4. Phase 0 — Foundations (now)

Goal: a clean repository that builds an OnoOS ISO automatically.

### 0.1 Repository hygiene

| Task | Status |
| --- | --- |
| README, architecture draft, `.editorconfig`, `.gitignore`, PR template on `main` | ✅ |
| `CONTRIBUTING.md` on `main`, stating that documentation goes from `dev` to `main` and code goes through `dev` → `test` → `main` | 🟡 |
| Bring `dev` and `test` up to date with `main` | 🟡 (`dev` done, `test` pending) |
| This roadmap merged | 🟡 |
| Branch protection on `main`, `test`, `dev` (pull requests only, CI must pass) | ⬜ |

### 0.2 Licence decision ❓

The repository is under **AGPL-3.0**. ReactOS is mostly **GPL-2.0-or-later** and **LGPL-2.1-or-later** (Wine-derived DLLs), which can be used in an AGPL-3.0 work. Some files may be **GPL-2.0-only** or carry other licences that are not compatible.

| Task | Status |
| --- | --- |
| Run a licence scan on the ReactOS tree (e.g. [ScanCode](https://github.com/aboutcode-org/scancode-toolkit) or [REUSE](https://reuse.software)) and list every file that is not compatible with AGPL-3.0 | ⬜ |
| Decide: keep AGPL-3.0 for the whole tree, or use GPL-2.0-or-later / GPL-3.0-or-later for the imported tree and AGPL-3.0 for new OnoOS code only | ❓ |
| For each incompatible file: remove, replace, or keep under its own licence if it is a separate work | ⬜ |
| Document the result in `docs/LICENSING.md` and add a licence check to CI | ⬜ |

Things to weigh in the decision: the AGPL network clause brings little to an OS; a licence identical to ReactOS makes exchanging code with them easier; third-party drivers and applications are not affected either way.

### 0.3 Import ReactOS

| Task | Status |
| --- | --- |
| Pick the import point: the latest ReactOS release tag (0.4.16) or a recent `master` commit | ❓ |
| Import **with full git history** (keeps attribution, `git blame`, and makes upstream merges possible), merged into the OnoOS history | ⬜ |
| Add ReactOS as an `upstream` remote and document how to pull upstream fixes (`docs/UPSTREAM.md`) | ⬜ |
| Keep the ReactOS tree at the repository root (easier upstream merges than a subdirectory) | ⬜ |

Recommendation: import from the latest release tag for a stable first boot, then follow upstream `master` regularly until our changes diverge too much.

### 0.4 Build pipeline and CI

| Task | Status |
| --- | --- |
| Document a local build: [RosBE](https://github.com/reactos/RosBE) (GCC) on Linux and Windows, and MSVC on Windows | ⬜ |
| GitHub Actions workflow: build x86 and x86-64 ISOs on every pull request to `dev` (start from ReactOS's own workflow) | ⬜ |
| Cache the toolchain and build outputs to keep CI times reasonable | ⬜ |
| Publish the ISO as a CI artefact on every `dev` build | ⬜ |
| Build promotion: `dev` → `test` for testing, then `test` → `main` once tested and stable; releases tagged from `main` | ⬜ |

**Phase 0 is done when:** every push to `dev` produces a downloadable ISO, and the licence status of every file is known.

---

## 5. Phase 1 — First boot

Goal: OnoOS boots, installs and reaches the desktop in a VM, and CI proves it on every change.

- Boot and install in QEMU/KVM, VirtualBox and VMware (x86 and x86-64).
- Unattended install mode used by CI.
- Automated boot test in CI: start the ISO in QEMU, read the serial debug log, fail the build if the desktop is not reached within a time limit.
- Run the existing ReactOS and Wine test suites (`rostests`, `winetests`) and store results per build, to have a compatibility baseline.
- Known-issues list for the first image.

**Milestone M1 — "It boots":** first public nightly ISO that installs and boots in QEMU, with a green automated boot test.

---

## 6. Phase 2 — Own the base

Goal: OnoOS stops being "ReactOS with another name" and gets the tools to measure progress.

- **Identity:** OnoOS branding in boot screens, installer and shell; version scheme (proposal: `0.x` until 1.0, date-based nightlies).
- **x86-64 first:** make the 64-bit build the default and the CI priority; fix the blockers that keep it behind the 32-bit build. 32-bit stays as long as it costs little.
- **Privacy audit:** list every component that opens a network connection, check that each one is visible and can be turned off; write a short privacy policy for the system (`docs/PRIVACY.md`).
- **Compatibility dashboard:** a list of target applications with their status (installs / starts / usable), updated by CI where it can be automated.
- **Benchmark harness:** boot time, idle RAM, disk footprint, plus a few CPU and I/O benchmarks, run on the same VM and hardware as Windows 11 to compare. Results published per release.
- **Upstream process:** regular merges from ReactOS, and generic fixes sent back.

**Milestone M2 — "Measured":** x86-64 is the default build, and every release has published test and benchmark results.

---

## 7. Phase 3 — Modern NT foundations

Goal: the kernel and user mode expose enough of NT 6+ (Vista to Windows 11) for modern applications to start. This is where most of the rewriting begins.

- **Boot:** UEFI boot loader as the default path, GPT disks.
- **Kernel/executive:** SMP stability, memory manager improvements, NT 6+ system calls and kernel objects that modern software relies on; rewrite components where this is the cleaner path.
- **User mode:** `kernelbase` / API sets, NT 6+ Win32 APIs, modern loader features, Unicode and locale updates.
- **Storage and file systems:** NVMe/AHCI, NTFS read-write as a first-class file system.
- **Security model:** enough of tokens, ACLs and integrity levels for installers and modern apps.

**Milestone M3 — "Modern apps start":** a fixed list of applications installs and runs on x86-64: for example a current web browser, 7-Zip, Notepad++, LibreOffice, VLC, a .NET (Framework and modern .NET) application. The list is agreed at the start of the phase and tracked in the compatibility dashboard.

---

## 8. Phase 4 — Apps and games

Goal: the "faster than Windows 11 for apps and games" promise becomes testable.

- **Graphics stack:** a working Vulkan path, then DirectX 9–11 via [DXVK](https://github.com/doitsujin/dxvk) and DirectX 12 via [VKD3D-Proton](https://github.com/HansKristian-Work/vkd3d-proton).
- **GPU drivers:** the hardest open question. Options to evaluate: running the vendors' own Windows drivers (needs a strong WDDM implementation), or open-source drivers ported to OnoOS. ❓
- **Runtimes:** Visual C++ redistributables, .NET, DirectX redistributables, common game launchers.
- **Audio and input:** modern audio stack, game controllers.

**Milestone M4 — "Games run":** a fixed list of games runs with published frame-rate comparisons against Windows 11 on the same hardware.

---

## 9. Phase 5 — Real hardware

Goal: OnoOS is usable as a daily system on real, modest machines.

- **Driver model:** WDM completeness, then KMDF and UMDF, so that vendor drivers load.
- **Hardware support:** ACPI and power management (sleep, battery), USB 3, Wi-Fi, Bluetooth, laptop touchpads.
- **Reference machines:** pick 3 real machines (for example one older laptop with 4 GB RAM and an HDD, one mid-range desktop, one recent laptop) and test every release on them.

**Milestone M5 — "Daily driver":** the team uses OnoOS daily on the 3 reference machines.

---

## 10. Phase 6 — Product 1.0

- Lightweight shell familiar to Windows users, with no ads or suggested content.
- Graphical installer with no online account and privacy-respecting defaults.
- Update system that the user controls (no forced restarts), with signed updates.
- User and developer documentation, release notes, security disclosure process.

**Milestone M6 — 1.0:** public release from `main`.

---

## 11. Rewrite strategy

"Rewrite most of ReactOS" is done component by component, never as a big-bang rewrite.

A component is rewritten when at least one of these is true:

- it blocks x86-64 or NT 6+ support and is cheaper to rewrite than to fix;
- it is a measured performance bottleneck;
- it has a licence problem (Phase 0.2);
- it is too hard to maintain or test as it is.

Each rewrite: a short design note in `docs/`, the same tests passing before and after, benchmarks before and after, and clean-room rules respected.

---

## 12. How OnoOS differs from LiberNT and ReactOS

| | OnoOS focus |
| --- | --- |
| **Privacy** | Privacy as a release blocker, with a published audit of every network-facing component. |
| **Performance** | Published benchmarks against Windows 11 from Phase 2 onwards. |
| **Modest hardware** | Reference low-end machine tested at every release; no TPM or online account requirement. |
| **x86-64 and modern APIs first** | Older targets are kept only while they cost little. |
| **Process** | Always-bootable `dev`, automated boot tests, public tracking. |

---

## 13. Tracking

Proposal (not set up yet, pending the maintainer's approval):

- **GitHub Milestones** for M0 to M6, matching the phases above.
- **GitHub Issues** for each task in this document, with labels per area (`area:kernel`, `area:build`, `area:licence`, `area:graphics`, …) and per type (`type:task`, `type:bug`, `type:decision`).
- **A GitHub Project board** with columns *Backlog / Next / In progress / Review / Done*.
- This file stays the summary: each task row links to its issue once issues exist, and the status column is updated when a milestone moves.

---

## 14. Next actions

In order:

1. Merge `CONTRIBUTING.md` and this roadmap from `dev` into `main`, then bring `test` up to date with `main`.
2. Decide the ReactOS import point (release tag or `master`).
3. Import ReactOS with full history into a feature branch; run the licence scan on it.
4. Make the licence decision (0.2) based on the scan results.
5. Get a local build working (RosBE) and document it.
6. Add the GitHub Actions build workflow, producing an ISO on each pull request.
7. Add the automated QEMU boot test.
8. Set up Milestones, labels, Issues and the Project board.

## 15. Open decisions

| Decision | Options | Status |
| --- | --- | --- |
| Licence of the imported tree and of new code | AGPL-3.0 everywhere / GPL for the imported tree + AGPL for new code / GPL-2.0-or-later everywhere | ❓ |
| ReactOS import point | 0.4.16 release tag / recent `master` | ❓ |
| Keep 32-bit x86 builds | Until Phase 3 / drop earlier | ❓ |
| GPU driver strategy | Vendor Windows drivers via WDDM / ported open-source drivers | ❓ (Phase 4) |
| Relationship with ReactOS upstream | Follow `master` / follow releases only / diverge | ❓ |

## 16. Main risks

- **Scope:** the goal is huge. Mitigation: narrow targets, always-bootable builds, measurable milestones.
- **Contributors:** few people know NT internals. Mitigation: good docs, small well-defined issues, collaboration with ReactOS.
- **Legal:** clean-room breaches or licence mix-ups. Mitigation: clean-room policy, licence scan in CI.
- **Hardware and GPU drivers:** the biggest technical unknown for games and real hardware. Mitigation: VMs first, a short list of reference hardware, early research in Phase 2.
