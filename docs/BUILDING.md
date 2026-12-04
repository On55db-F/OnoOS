# Building OnoOS

> **Status (2026-12-04):** the build is being set up together with the first boot loader and kernel (Roadmap Phase 1). Commands below are the intended interface; if a script changes, this file is updated in the same pull request.

OnoOS builds on a **Linux** or **Windows** host and produces a **UEFI-bootable ISO for x86-64 virtual machines**. There is no 32-bit build.

## Requirements

| Tool | Use | Notes |
| --- | --- | --- |
| LLVM: `clang`, `lld-link`, `llvm-lib`, `llvm-rc` | Compiler and PE/COFF linker for the loader, kernel, drivers and DLLs | One pinned version, recorded in `cmake/` and in CI. MSVC and MinGW-w64 GCC are not supported. |
| CMake ≥ 3.20 and Ninja | Build system | |
| `xorriso` and `mtools` | Build the ISO and its FAT EFI system partition image | Linux host, or WSL on Windows |
| QEMU (`qemu-system-x86_64`) and OVMF | Run and test the image | OVMF is the UEFI firmware for QEMU (package `ovmf` on Debian/Ubuntu, `edk2-ovmf` on Fedora) |
| Python 3 | Small host tools and the CI boot test | |

On Debian or Ubuntu:

```sh
sudo apt install clang lld llvm cmake ninja-build xorriso mtools qemu-system-x86 ovmf python3
```

## Build

```sh
cmake -S . -B build -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-x86_64.cmake
cmake --build build
```

Outputs, under `build/`:

- `BOOTX64.EFI`: the OnoOS UEFI loader (PE32+ EFI application);
- the OnoOS kernel (PE32+ native image);
- `onoos-<version>-x86_64-vm-test-only.iso` and `WARNING.txt`.

## Run in a virtual machine

**The image is for virtual machines and testing only.** It is experimental, may lose data, and comes with no warranty.

QEMU:

```sh
qemu-system-x86_64 -machine q35 -m 512M -cpu qemu64,+nx \
  -bios /usr/share/ovmf/OVMF.fd \
  -cdrom build/onoos-<version>-x86_64-vm-test-only.iso \
  -serial stdio
```

The kernel log appears on the serial port (here, the terminal). A successful boot ends with `OnoOS: boot complete`. The OVMF path differs between distributions (for example `/usr/share/OVMF/OVMF_CODE.fd`).

Other hypervisors (create a 64-bit VM, attach the ISO as a CD/DVD drive):

- **VirtualBox:** type "Other / Unknown (64-bit)", enable *EFI* in System settings.
- **VMware Workstation / Player:** firmware type *UEFI*, Secure Boot off.
- **Hyper-V:** *Generation 2* VM, Secure Boot off.

Secure Boot must be off: OnoOS images are not signed before Phase 7.

## Boot test (CI)

CI builds the ISO, starts it in QEMU with OVMF and no display, reads the serial log, and fails if `OnoOS: boot complete` does not appear within the time limit. The same test can be run locally once its script lands in `tools/`.

## Licence headers

Every new file needs an SPDX header matching its directory; see [LICENSING.md](LICENSING.md). Build files, `cmake/` and `tools/` are GPL-2.0-or-later.
