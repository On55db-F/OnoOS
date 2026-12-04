# dll/

User-mode system DLLs (`ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, ...).

| DLL | Status |
| --- | --- |
| `ntdll/` | Started: system-call stubs generated from `include/onoos/syscall.h`, process start-up loader (`LdrInitializeThunk`: imports by name and ordinal, export forwarders, DLL entry points), `Rtl*` string helpers, `mem*`/`str*`/`wcs*`, `_vsnprintf`. See [docs/USERMODE.md](../docs/USERMODE.md). |

Everything in this directory is **LGPL-2.1-or-later**. Code here may only include headers from `include/` and `dll/`, never from `kernel/`. See [docs/LICENSING.md](../docs/LICENSING.md).
