# Licensing

This document defines which licence applies to which part of the OnoOS repository, what may move between those parts, which third-party material is allowed, and how licences are checked.

> **Status (2026-12-04):** licence model decided: **hybrid**. The kernel side is **GPL-2.0-or-later**, the user-mode system DLLs are **LGPL-2.1-or-later**, and the documentation is **CC-BY-SA-4.0**. OnoOS is original work, except the cryptographic libraries listed in section 6 (approved 2026-12-05), which keep their own permissive licences.

The licence texts are in [`LICENSES/`](../LICENSES), following the [REUSE](https://reuse.software) specification. The top-level [`LICENSE`](../LICENSE) file summarises the split.

## 1. Why a hybrid licence

| Part | Licence | Reason |
| --- | --- | --- |
| Kernel side | GPL-2.0-or-later | Strong copyleft: nobody can ship a closed fork of the OnoOS kernel. "Or later" keeps the door open to GPL-3.0 code and to exchanges with projects such as ReactOS. |
| User-mode system DLLs | LGPL-2.1-or-later | Windows applications, most of them proprietary, link against these DLLs. LGPL keeps the DLLs themselves free while leaving applications under their own licence. It is also the licence of Wine, so a Wine DLL could be reused later (see section 6). |
| Documentation | CC-BY-SA-4.0 | A licence made for text, with attribution and share-alike. |

Both GPL-2.0-or-later and LGPL-2.1-or-later are compatible in one direction: LGPL-2.1-or-later code can be used in a GPL-2.0-or-later work, but **not the other way round**. Most of the rules below follow from that.

## 2. Licence by directory

The licence of a file is set by the directory it lives in. These directories do not all exist yet; this table is the rule for when they do.

| Directory | Content | Licence |
| --- | --- | --- |
| `boot/` | UEFI boot loader | GPL-2.0-or-later |
| `kernel/` | Kernel, executive, HAL, kernel-internal headers (`kernel/include/`) | GPL-2.0-or-later |
| `drivers/` | In-tree drivers, including the kernel part of the graphics/window subsystem | GPL-2.0-or-later |
| `programs/` | User-mode system programs and services (session manager, subsystem server, shell, tools shipped in the OS) | GPL-2.0-or-later |
| `dll/` | User-mode system DLLs: `ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, CRT DLLs, etc. | LGPL-2.1-or-later |
| `include/` | Headers shared between the kernel and the DLLs, and public API headers used to build OnoOS and third-party software | LGPL-2.1-or-later |
| `lib/` | Libraries built into the kernel, the boot loader, the host tools **and** user-mode DLLs. Today `lib/crypto/`: the OnoOS crypto provider (SHA-2, Ed25519, AES, HKDF, AEAD, the glue to the vendored PQ libraries), and `lib/tls/`: the TLS 1.3 library on top of it | LGPL-2.1-or-later |
| `tools/`, `cmake/`, root build files, `.github/`, config files | Build system, host tools, CI | GPL-2.0-or-later |
| `tests/` and `*/tests/` | Tests | Same licence as the code they test (tests in `dll/` are LGPL, others GPL) |
| `*.md`, `docs/` | Documentation | CC-BY-SA-4.0 |
| `third_party/<name>/` | Approved third-party material | Its own licence (section 6) |

A new top-level directory needs a row in this table, agreed in a pull request, before any file is added to it.

## 3. Rules at the boundary

These rules matter most. Breaking one of them can silently turn LGPL code into GPL code, or put the project in breach of a licence.

1. **The SPDX header must match the directory.** A file in `dll/` or `include/` must say `LGPL-2.1-or-later`; a file in `kernel/` must say `GPL-2.0-or-later`. CI rejects any mismatch.
2. **GPL code never goes into `dll/` or `include/`.** Do not copy, move, or adapt code from a GPL-2.0-or-later directory into an LGPL-2.1-or-later directory. The only exception is when **every** author of that code agrees in writing to relicense it, recorded in the pull request.
3. **LGPL code may go into GPL directories.** Code from `dll/` or `include/` may be reused in `kernel/` or `drivers/`. Once there, it is distributed under GPL-2.0-or-later; keep the original copyright lines.
4. **DLLs never include kernel-internal headers.** Code in `dll/` may only include headers from `include/` (and from `dll/` itself). Anything the kernel and the DLLs both need (system-call numbers, shared structures, status codes) goes into `include/`, under LGPL-2.1-or-later. CI checks include paths.
5. **No static GPL code in the DLLs.** A DLL must not link a static library built from GPL directories.
6. **Moving a file across the boundary is a licence change.** It needs its own pull request, labelled `licence`, and rule 2 applies.
7. **`lib/` is LGPL code that the kernel also compiles in.** The kernel binary as a whole stays GPL-2.0-or-later (rule 3). A `lib/` file must never include a kernel-internal header or call a kernel-only function: what it needs from its host (memory, entropy, locks) goes through the environment hooks declared in its public header, implemented separately in each image (`kernel/crypto/crenv.c` is GPL, a DLL's own file is LGPL).
8. **Static code that ends up inside third-party binaries** (import libraries, CRT startup objects, header inline functions beyond small macros) has extra obligations under the LGPL. No such code exists yet; each case gets a decision recorded here before it is merged (a permissive licence or a linking exception may be needed).

## 4. SPDX headers

Every file starts with an SPDX header. Copy the one for the directory you work in.

<!-- REUSE-IgnoreStart -->

Kernel side (`boot/`, `kernel/`, `drivers/`, `programs/`, `tools/`):

```c
// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
```

User-mode DLLs and shared headers (`dll/`, `include/`):

```c
// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
```

Scripts and build files use the same two lines with their own comment syntax (`#` for CMake, shell and Python).

<!-- REUSE-IgnoreEnd -->

You may add your own `SPDX-FileCopyrightText` line with your name. Files that cannot hold a comment (Markdown, images, binary data, some config files) are covered by [`REUSE.toml`](../REUSE.toml).

## 5. Applications and drivers

- **Applications** that run on OnoOS (Windows executables) are separate works. Running them on OnoOS, or linking them against the LGPL DLLs, does not put them under an OnoOS licence.
- **Third-party drivers** are a harder case, because they run inside a GPL kernel. Depending on the driver's licence and how tightly it is tied to the kernel, a proprietary driver (for example a GPU vendor's Windows driver) can raise GPL compliance questions. **Recommendation (2026-12-04, waiting for the maintainer's sign-off on the wording):** add an explicit exception to the kernel licence for drivers that use only the documented Windows driver interfaces (WDM, KMDF, NDIS, WDDM…), similar in spirit to the Linux kernel's system-call note. It is needed to load vendor Windows drivers (GPU, Wi-Fi), which is a core goal. It must be added before the first outside contribution to `kernel/` or `drivers/`, because adding an exception later needs every contributor's agreement. Until it is approved, only the maintainer contributes to `kernel/` and `drivers/`.

## 6. Third-party material

Third-party code, data, fonts, images or sounds may only enter the repository if:

1. the maintainer explicitly approves it in a pull request;
2. its licence is compatible with the licence of the directory where it is used (LGPL-2.1-or-later for `dll/` and `include/`, GPL-2.0-or-later for the kernel side);
3. it keeps its original copyright and licence notices;
4. it lives in `third_party/<name>/` and is listed in the table below.

| Component | Version | Licence (option used by OnoOS) | Location | Approved in |
| --- | --- | --- | --- | --- |
| [mldsa-native](https://github.com/pq-code-package/mldsa-native) (ML-DSA, FIPS 204) | v2.1.0, commit `c9999d77599a` | Apache-2.0 OR ISC OR MIT (**MIT**) | `third_party/mldsa-native/` | Maintainer request in the project thread "Ajouter la crypto post-quantique et le chiffrement disque", 2026-12-05 |
| [mlkem-native](https://github.com/pq-code-package/mlkem-native) (ML-KEM, FIPS 203) | v2.1.0, commit `4d69d6b0358e` | Apache-2.0 OR ISC OR MIT (**MIT**) | `third_party/mlkem-native/` | same |
| [Monocypher](https://monocypher.org) (X25519, Argon2id, BLAKE2b, ChaCha20) | 4.0.3, commit `ab2b16dd619a` | BSD-2-Clause OR CC0-1.0 (**BSD-2-Clause**) | `third_party/monocypher/` | same |

**Why these.** The maintainer asked for a proven, maintained library that already implements the post-quantum standards rather than home-made post-quantum code. Candidates were weighed for (1) licence compatibility with *both* GPL-2.0-or-later and LGPL-2.1-or-later, (2) running freestanding in the UEFI shim, the loader and the kernel (no libc, no allocator, no threads), (3) assurance and maintenance:

- **mldsa-native / mlkem-native** (PQ Code Package, Linux Foundation): the ML-DSA/ML-KEM code also used by AWS-LC and liboqs; constant-time by design and tested for it, the C code proved free of memory and type errors with CBMC (the assembly backends, not used by OnoOS, also have HOL-Light correctness proofs), tested against the NIST ACVP vectors. Plain C99, no libc beyond `memcpy`/`memset`, custom allocator and RNG hooks. Licence choice includes MIT, compatible with both OnoOS licences.
- **Monocypher**: small, audited (Cure53, 2020), constant time, no dependencies. Supplies X25519 (hybrid key exchange), Argon2id (disk passphrase KDF), BLAKE2b and ChaCha20 (random generator).
- **Not chosen:** OpenSSL 3.5+ / AWS-LC / BoringSSL (Apache-2.0 or OpenSSL licences: Apache-2.0 is incompatible with GPL-2.0, and they need a C library, threads and an allocator in the kernel); wolfSSL (GPL-3.0-or-later or commercial: would force the kernel to GPL-3.0); mbedTLS / TF-PSA-Crypto (no stable release with ML-KEM and ML-DSA when checked, 2026-12); liboqs (MIT, but its ML-KEM/ML-DSA are the same PQ Code Package sources wrapped in a larger library with a libc dependency); Rustls (Rust: no Rust toolchain in OnoOS yet).

**How they are vendored.** Only the library directories are copied (`mldsa/`, `mlkem/`, `src/monocypher.*`), unchanged, without the native assembly backends (the kernel is built without SSE/AVX; the portable C backend is used everywhere). The OnoOS configuration (`lib/crypto/onoos_*_config.h`) plugs in the OnoOS allocator, random generator and zeroisation. To update a component: copy the new release over the directory, update the table, rerun `tools/crypto-test.sh` and the boot test (the known-answer tests in `lib/crypto/crtest.c` must still pass).

**Policy (recommendation, 2026-12-04):** no third-party code by default, except where writing it ourselves would be less safe (cryptography, see above). A component is considered only if it is large, well isolated, would take years to rewrite, and has a compatible licence. Candidates to evaluate when their phase starts: DXVK and VKD3D-Proton (graphics translation, Phase 5) and an ACPI interpreter such as ACPICA or uACPI (Phase 6). Each one still needs approval and a row in the table above.

**Wine DLLs.** Wine is LGPL-2.1-or-later, so its code is licence-compatible with `dll/`. Reusing it would still be an **exception to the clean-room rule** (OnoOS is written from scratch, see [CONTRIBUTING.md](../CONTRIBUTING.md#clean-room-and-provenance-policy)). **Recommendation: not imported**; Wine stays a reference for documentation and behaviour only.

**Windows API headers.** OnoOS writes its own headers in `include/`. Microsoft SDK/WDK headers are never redistributed, and MinGW-w64 headers are not imported. Host toolchains (LLVM, CMake, Ninja, `xorriso`, `mtools`, QEMU, OVMF) are build tools used from outside the repository, not part of OnoOS.

**Never allowed**, whatever the licence claims: Microsoft proprietary or leaked source code, trade secrets, redistributed Microsoft SDK/WDK headers or binaries, any GPL code in `dll/` or `include/`, and anywhere in the repository any code under a licence that is not compatible with GPL-2.0-or-later and LGPL-2.1-or-later (for example GPL-3.0-only, AGPL-3.0 or Apache-2.0 alone, which would force the kernel onto GPL-3.0 only). A component offered under a choice of licences (such as "Apache-2.0 OR ISC OR MIT") is used under the compatible option, named in the table above; the texts of all the options stay in `LICENSES/` because REUSE requires them.

## 7. Why OnoOS does not import ReactOS code

OnoOS is written from scratch and uses ReactOS only as a reference (documentation and behaviour, never source code). Importing ReactOS would have required triaging every file: most of it is GPL-2.0-or-later, but some files are GPL-2.0-only, others LGPL, MIT/BSD or public domain, and recent releases include further imported components (for example FastFAT or KMDF), each with its own terms.

Writing everything from scratch removes this triage. This only holds if the code is **really** independent: translating ReactOS source code line by line produces a derivative work under ReactOS's licence. The clean-room rules in CONTRIBUTING.md exist to prevent that.

## 8. CI checks

CI runs, on every pull request:

- **`reuse lint`**: fails if any file has no licence or copyright information, or uses a licence whose text is not in `LICENSES/`.
- **Directory licence check** (OnoOS script): fails if a file's SPDX licence does not match the table in section 2, or if a file in `dll/` includes a header from `kernel/`.
- **[ScanCode](https://github.com/aboutcode-org/scancode-toolkit)**: scans for licence texts and copyright notices, and flags any licence not allowed in that directory, or text that matches known third-party code.

Planned in [ROADMAP.md](../ROADMAP.md), Phase 0. Until the first file exists in `dll/` or `include/`, `reuse lint` reports the LGPL licence text as unused; this is expected.

## Relicensing record

- **2026-12-05, crypto provider to `lib/crypto/` (LGPL-2.1-or-later).** The
  OnoOS-written crypto files (`crcore.c`, `crpk.c`, `craes.c`, `crtest.c`,
  `mldsa.c`, `mlkem.c`, `crpq.h`, the two PQ configuration headers, formerly
  in `kernel/crypto/`; `sha2.c`, `ed25519.c`, formerly in `kernel/rtl/`; the
  headers `cr.h` and `crypto.h`, formerly in `kernel/include/onoos/`) moved
  from GPL-2.0-or-later to LGPL-2.1-or-later so that user-mode libraries (the
  TLS stack, a BCrypt-compatible DLL) can use the same audited code as the
  kernel. Every commit touching these files was authored by the project owner
  (GitHub `On55db-F`), who decided this relicensing in the project
  discussion (rule 2). `kernel/crypto/crvol.c` (volume format) and
  `kernel/crypto/crenv.c` (kernel environment) stay GPL-2.0-or-later.
