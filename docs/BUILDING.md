# Building OnoOS

> **Status (2026-12-04):** the build is being set up together with the first boot loader and kernel (Roadmap Phase 1). Commands below are the intended interface; if a script changes, this file is updated in the same pull request.

OnoOS builds on a **Linux** or **Windows** host and produces a **UEFI-bootable ISO for x86-64 virtual machines**. There is no 32-bit build.

## Requirements

| Tool | Use | Notes |
| --- | --- | --- |
| LLVM 18: `clang`, `lld-link` | Compiler and PE/COFF linker for the loader, kernel, drivers and DLLs | LLVM 18 is pinned: CMake warns on another version; with versioned binaries pass `-DONOOS_LLVM_SUFFIX=-18` (as CI does). MSVC and MinGW-w64 GCC are not supported. |
| CMake ≥ 3.20 and Ninja | Build system | |
| `xorriso`, `mtools`, `dosfstools` | Build the ISO and its FAT EFI system partition image | Linux host, or WSL on Windows. A containerised build is provided in `tools/docker/Dockerfile`. |
| QEMU (`qemu-system-x86_64`) and OVMF | Run and test the image | OVMF is the UEFI firmware for QEMU (package `ovmf` on Debian/Ubuntu, `edk2-ovmf` on Fedora) |

On Ubuntu 24.04 (or Debian):

```sh
sudo apt install clang lld cmake ninja-build mtools dosfstools xorriso qemu-system-x86 ovmf
```

## Build

```sh
cmake -S . -B build -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-x86_64-onoos.cmake
cmake --build build --target iso
```

Outputs, under `build/`:

- `onoos-<version>-x86_64-vm-test-only.iso` (for example `onoos-0.1.0-x86_64-vm-test-only.iso`), with `WARNING.txt`.

Layout of the EFI system partition inside the ISO:

- `EFI/BOOT/BOOTX64.EFI`: the OnoOS boot shim, which verifies the loader's signature (docs/SECURE-BOOT.md);
- `EFI/ONOOS/ONOLDR.EFI`: the OnoOS UEFI loader (PE32+ EFI application, signed, usage `bootloader`);
- `ONOOS/SYSTEM/ONOKRNL.EXE`: the OnoOS kernel (PE32+ native image, linked at `0xFFFFF80000000000`; physical memory is mapped from `0xFFFF800000000000`).

## Run in a virtual machine

**The image is for virtual machines and testing only.** It is experimental, may lose data, and comes with no warranty.

QEMU, the simple way:

```sh
cmake --build build --target run
```

This wraps `tools/run-qemu.sh`, which reads `ONOOS_QEMU_MEMORY`, `ONOOS_QEMU_CPU`, `ONOOS_QEMU_SMP` (number of processors, default 2), `ONOOS_QEMU_HEADLESS=1`, `OVMF_CODE` and `OVMF_VARS`. By hand:

```sh
qemu-system-x86_64 -machine q35 -m 512M -cpu qemu64,+nx \
  -bios /usr/share/ovmf/OVMF.fd \
  -cdrom build/onoos-<version>-x86_64-vm-test-only.iso \
  -serial stdio
```

The kernel log appears on the serial port (here, the terminal). A successful boot ends with `OnoOS: boot complete`. The OVMF path differs between distributions (for example `/usr/share/OVMF/OVMF_CODE.fd`).

Other hypervisors (create a 64-bit VM, attach the ISO as a CD/DVD drive):

- **VirtualBox:** type "Other", version **"Other/Unknown (64-bit)"**, enable *EFI* in System settings. The plain "Other/Unknown" version is a 32-bit VM with 32-bit UEFI firmware, which cannot run OnoOS: the ISO then shows a notice (`EFI/BOOT/BOOTIA32.EFI`) explaining how to switch the VM to 64-bit.
- **VMware Workstation / Player:** firmware type *UEFI*, Secure Boot off.
- **Hyper-V:** *Generation 2* VM, Secure Boot off.

Secure Boot must be off for these CI test ISOs: their boot shim is not signed for the firmware. Release images are the opposite: they require Secure Boot and refuse to start without it (see [SECURE-BOOT.md](SECURE-BOOT.md)).

## Boot test (CI)

CI (`.github/workflows/build.yml`) checks licences (`reuse lint`, `tools/check-licences.sh`), builds the ISO, starts it in QEMU with OVMF and no display, reads the serial log, and fails if `OnoOS: boot complete` does not appear within the time limit. The ISO is published as the artefact `onoos-x86_64-vm-test-only-iso`. On every push to the `test` branch, once the build and the boot test pass, the ISO is also published as the GitHub pre-release **`test-latest`** (Releases page), replaced at each update. ISO files are never committed to the repository. Run it locally with `tools/smoke-test.sh`.

A second test, `tools/io-test.sh ISO`, builds small test disks (MBR with FAT16 and FAT32, GPT with FAT32, a long file name) and boots twice: on a q35 machine with the CD and disks on the AHCI controller, typing keys through the QEMU monitor to check the PS/2 keyboard, and on a `pc` machine with the CD and a disk on the PIIX IDE controller (VirtualBox's default layout for the optical drive). The MBR disk also holds `ONOMAP.DAT` (mapped and written by the memory tests) and a 4 MiB `PAGEFILE.SYS`. It checks the kernel's serial log for the expected volumes, file contents, typed line, page file and file mapping tests, then reads `ONOMAP.DAT` back from the disk image to check that the writes reached it. It needs `python3` in addition to the image tools.

## Licence headers

Every new file needs an SPDX header matching its directory; see [LICENSING.md](LICENSING.md). Build files, `cmake/` and `tools/` are GPL-2.0-or-later.
