# Contributing to OnoOS

Thanks for your interest in OnoOS. The project is at an early planning stage, so discussions, design documents, and research are as welcome as code.

## Branch model

| Branch | Purpose |
| --- | --- |
| `main` | Stable branch. Documentation lands here. Releases are tagged from here. |
| `test` | Pre-release testing of code and builds. Receives `dev` when it is ready to be tested. |
| `dev` | Integration branch. **All contributions target `dev`.** |
| feature branches | Optional, one per change, e.g. `feature/object-manager`, `fix/boot-hang`. |

Flows:

- **Documentation** (README, CONTRIBUTING, ROADMAP, `docs/`, repository config): `dev` → pull request into `main`.
- **Code and builds:** `dev` → pull request into `test` for testing → `test` → `main` once tested and stable.
- **Releases** are tagged from `main` only.

Only the maintainer merges into `test` and `main` and publishes releases.

## Pull requests

- Keep pull requests small and focused on one change.
- Describe what changed and why, and how it was tested.
- Code, comments, commit messages, and documentation are written in **English**.
- OnoOS targets **x86-64 only**. Do not add 32-bit code paths, 32-bit builds or legacy BIOS support; 32-bit applications will come later through a WoW64-like layer (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#target-platform)).
- Code is C17 (plus minimal assembly) built with LLVM/Clang and `lld-link`; see [docs/BUILDING.md](docs/BUILDING.md).

## Commit messages

Use a short imperative summary line (max ~72 characters), e.g. `Add initial object manager skeleton`, followed by a blank line and details if needed.

## Clean-room and provenance policy

OnoOS is written from scratch and must stay legally clean. A single contaminated file could taint the whole repository, so these rules are strict and apply to every contribution.

### Forbidden sources

Never submit code, data, or text that is copied from, derived from, or written while looking at:

- Microsoft proprietary source code, **including leaked source code**, and any Microsoft trade secret or confidential document;
- disassembled or decompiled Microsoft binaries;
- source code of other NT reimplementations, such as **ReactOS** or LiberNT, or of Wine, unless the maintainer has explicitly approved that component for reuse and it is listed in [docs/LICENSING.md](docs/LICENSING.md) (none is today);
- any code whose origin or licence you cannot state.

Rewriting or translating another project's code line by line, even into another style or language, still produces a derivative work of that code under its licence. It is not a "rewrite" for OnoOS purposes and is not accepted.

If you have seen Microsoft Windows source code (leaked or under an NDA, for example the Shared Source programs), do not contribute to kernel, driver, or system DLL components.

### Allowed references

- Public documentation: Microsoft Learn, published SDK/WDK documentation, specifications (UEFI, ACPI, PE/COFF, etc.).
- Books and articles, for example *Windows Internals*.
- ReactOS and Wine **documentation**, wikis, and design discussions (not their source code).
- Black-box testing: observing how Windows or applications behave, and writing tests that check that behaviour.

### Documenting provenance

Every pull request that adds code, data, or assets must say where it comes from. Fill in the *Provenance* section of the pull request template:

- written from scratch, and which references were used (links, book chapters, tests);
- or third-party material: its project, version, licence, and the approval listed in `docs/LICENSING.md`.

Every source file must start with an SPDX header matching its directory (see [Licences per directory](#licences-per-directory)). CI checks it.

By opening a pull request, you confirm that you wrote the contribution yourself, or have the right to submit it, and that it follows this policy.

## Name and trademarks

- Use only the name "OnoOS" and the OnoOS visual identity in code, resources, boot screens, and documentation.
- Do not use third-party names, logos, or look-alike artwork (Windows, ReactOS, etc.) in a way that could suggest OnoOS is, or is endorsed by, those products. Naming them to describe compatibility is fine.
- Do not ship third-party logos, wallpapers, sounds, or fonts unless their licence allows it and they are listed in `docs/LICENSING.md`.

## Licences per directory

OnoOS uses two code licences. **Be careful at the boundary**: the full rules are in [docs/LICENSING.md](docs/LICENSING.md), and CI enforces them.

| Directory | Licence |
| --- | --- |
| `boot/`, `kernel/`, `drivers/`, `programs/`, `tools/`, `cmake/`, build files, `.github/` | GPL-2.0-or-later |
| `dll/`, `include/` | LGPL-2.1-or-later |
| `tests/` | Same as the code under test |
| `*.md`, `docs/` | CC-BY-SA-4.0 |

<!-- REUSE-IgnoreStart -->

Header for the kernel side:

```c
// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
```

Header for `dll/` and `include/`:

```c
// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
```

<!-- REUSE-IgnoreEnd -->

Use `#` instead of `//` for CMake, shell and Python files. You may add a copyright line with your own name.

The rules you must never break:

- **Never copy or move GPL code (kernel side) into `dll/` or `include/`.** LGPL code may go the other way, into the kernel side.
- **`dll/` code must not include headers from `kernel/`.** Anything both sides need goes into `include/`.
- Moving a file from one licence area to another is a licence change: open a separate pull request labelled `licence`.

## Licence of contributions

By contributing, you agree that your contribution is licensed under the licence of the directory it is added to, as listed above.
