# Licensing

This document defines what licence applies to which part of the OnoOS repository, which third-party material is allowed, and how licence headers are checked.

> **Status (2026-12-04):** OnoOS contains only original code and documentation. No third-party code is imported. The repository licence is AGPL-3.0, and the final licence choice is still an open decision (see below).

## 1. Scope

| Scope | Licence | Notes |
| --- | --- | --- |
| All OnoOS code (kernel, drivers, libraries, tools, build scripts) | AGPL-3.0-only (see [LICENSE](../LICENSE)) | May change before outside contributions arrive, see section 4. |
| Documentation (`*.md`, `docs/`) | AGPL-3.0-only | A documentation-specific licence (for example CC-BY-SA-4.0) may be chosen later. |
| Third-party material | Its own licence | None today. Each future item must be listed in section 3. |

## 2. Why OnoOS does not import ReactOS code

OnoOS is written from scratch and uses ReactOS only as a reference (documentation and behaviour, never source code). Importing ReactOS would have required triaging every file:

- most of ReactOS is GPL-2.0-or-later, which can be used in a GPL-3.0 or AGPL-3.0 work;
- some files are **GPL-2.0-only**, which is **not compatible** with GPL-3.0 or AGPL-3.0: such a file cannot be relicensed, and a binary that combines it with AGPL-3.0 code cannot be distributed;
- other parts are LGPL-2.1-or-later (Wine-derived DLLs), MIT/BSD, public domain, or come from other imported projects (for example FastFAT or KMDF in recent releases), each with its own terms.

Writing everything from scratch removes this triage entirely and keeps a single licence. This only holds if the code is **really** independent: translating ReactOS source code line by line produces a derivative work under ReactOS's licence. The clean-room rules in [CONTRIBUTING.md](../CONTRIBUTING.md#clean-room-and-provenance-policy) exist to prevent that.

## 3. Third-party material

Third-party code, data, fonts, images or sounds may only enter the repository if:

1. the maintainer approves it in a pull request;
2. its licence is compatible with the OnoOS licence;
3. it keeps its original copyright and licence notices;
4. it is listed in the table below, and lives in its own directory (proposal: `third_party/<name>/`).

| Component | Version | Licence | Location | Approved in |
| --- | --- | --- | --- | --- |
| *(none)* | | | | |

Never allowed, whatever the licence claims: Microsoft proprietary or leaked source code, trade secrets, and redistributed Microsoft SDK/WDK headers or binaries.

## 4. Open decision: the OnoOS licence

Since nothing is imported, OnoOS is free to choose its licence. Changing it is easy now, and gets hard once outside contributors hold copyright on parts of the code.

| Option | For | Against |
| --- | --- | --- |
| **AGPL-3.0** (current) | Strongest copyleft; already in place. | The network clause brings little to an OS. Cannot accept GPL-2.0-only code. |
| **GPL-3.0-or-later** | Strong copyleft, widely understood, patent clause. | Cannot accept GPL-2.0-only code; may limit cooperation with GPL-2.0-only projects. |
| **GPL-2.0-or-later** | Same family as ReactOS, so OnoOS code could be shared with them. | No explicit patent clause. |
| **Permissive** (MIT, BSD, Apache-2.0) | Easiest reuse, including by vendors. | Others can ship closed versions. |

Decide before the first code contribution from someone other than the maintainer.

## 5. Drivers and applications

- **Applications** that run on OnoOS (Windows executables) are separate works. Running them on OnoOS does not put them under the OnoOS licence.
- **Drivers** are a harder case. Depending on the driver's licence and how tightly it is tied to the kernel (static or dynamic linking, use of internal interfaces), a proprietary driver or one under an incompatible licence can raise copyleft compliance questions. These are checked case by case before OnoOS ships or bundles any driver. A system-call or driver-interface exception (similar to Linux's syscall note) may be considered together with the licence decision.

## 6. Licence headers and CI checks

Every source file starts with an [SPDX](https://spdx.dev) header, for example:

```c
// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: AGPL-3.0-only
```

Files that cannot hold a comment (images, binary data) are covered by a `REUSE.toml` file at the repository root.

CI runs, on every pull request:

- **[REUSE](https://reuse.software) lint** (`reuse lint`): fails if any file has no licence or copyright information.
- **[ScanCode](https://github.com/aboutcode-org/scancode-toolkit)**: scans for licence texts and copyright notices, and flags any licence not on the allowed list, or text that matches known third-party code.

Planned in [ROADMAP.md](../ROADMAP.md), Phase 0.
