# Exploit hardening and fuzzing

This note lists what OnoOS does to make memory-safety bugs hard to exploit, what each measure costs, and how the system calls and the access check are fuzzed. It is for contributors who add kernel code, system services or drivers. The aim is the protection of a current NT-class system without a measurable slowdown and without breaking programs or drivers written for other NT systems.

All of it was written from public sources: the Intel and AMD manuals (SMEP, SMAP, UMIP, SWAPGS, speculation), the public documentation of the PE format and of `/GS`, `/DYNAMICBASE` and `/HIGHENTROPYVA`, and the LLVM/Clang documentation. No code was taken from other systems.

## Summary

| Measure | Where | Run-time cost |
| --- | --- | --- |
| SMEP, SMAP, NX, W^X kernel sections | `ke/amd64/cpu.c`, loader | none (already in place) |
| Stack cookies (`-fstack-protector-strong`) | whole kernel, `ke/gs.c` | a load, a XOR and a compare in 377 functions |
| Zeroed locals (`-ftrivial-auto-var-init=zero`) | whole kernel | stores on function entry; +9 % code size |
| UMIP, with emulation for user mode | `ke/amd64/cpu.c`, `trap.c` | none, except a #GP for each emulated instruction |
| CR0.WP / CR4 pinning | `amd64.h`, `ke/sched.c` | two register reads per context switch |
| LFENCE after SWAPGS, AC cleared on entry | `ke/amd64/trap.S` | one LFENCE per interrupt or exception from user mode |
| Paranoid GS base for NMI, #DF, #MC | `ke/amd64/trap.S` | an MSR read on those three vectors only |
| Service index masked against speculation | `ke/syscall.c` | two instructions per system call |
| Hardened pool | `ex/pool.c` | a checksum per allocation and free |
| User ASLR (stacks, heaps, PEB/TEB, views) | `mm/virtual.c` | none |
| Image ASLR, shared, per boot | `mm/section.c` | a few additions per image page read from disk |
| No mapping below 64 KiB | `mm/virtual.c` | none |
| Kernel stack guard pages | `mm/` | none (already in place) |

### Measured cost

The CI machines have no hardware virtualisation, so the guest runs under QEMU's TCG emulator, whose timings follow the number of instructions far more than the micro-architecture. The syscall fuzzer below was used as the workload. It makes 6 × 30 000 system calls across every service, with process creation, faults, waits and APCs.

| Kernel | Wall time, 2 processors |
| --- | --- |
| Without the compiler mitigations | 287 s |
| With them | 283 s |

The difference is within run-to-run noise.

The kernel's code grows by 11.5 % (`.text` 387 074 → 431 518 bytes):

- the stack protector accounts for 2.3 % of that;
- zero-initialisation accounts for the rest, mostly stores at the top of functions that have large local structures.

On real hardware the LFENCE after SWAPGS costs a few tens of cycles per kernel entry from user mode. That is the same price other systems pay for the same Spectre variant.

## Kernel mitigations

### Stack cookies

The kernel is compiled with `-fstack-protector-strong`, which uses the MSVC `/GS` convention on Windows targets. A function with a local array, or with a local whose address is taken, stores `__security_cookie` XOR its stack pointer under the return address and checks it before returning.

The cookie is random per boot. `KiInitializeSecurityCookie` sets it from `KeGetRandom64` (RDRAND mixed with the TSC) and clears the top 16 bits, as on other NT systems, so that a string copy cannot reproduce it.

A mismatch stops the system with `KERNEL_SECURITY_CHECK_FAILURE` (0x139), parameter 1 = 2 (stack cookie), parameter 2 = the return address. `KiInitializeKernel` and the two routines in `ke/gs.c` are not instrumented, because they run before the cookie exists or change it.

### Zeroed locals

`-ftrivial-auto-var-init=zero` makes every local variable that the code does not initialise start at zero. A forgotten field or the padding of a structure copied to user mode can no longer leak kernel stack contents (pointers that would defeat ASLR). An uninitialised pointer is NULL instead of attacker-controlled. Only bytes the compiler cannot prove are written get stored.

### Control registers

SMEP and SMAP are on when the CPU has them. The kernel reaches user memory only through `MmCopyFromUser`, `MmCopyToUser` and `MmZeroUser`, which open SMAP with `RFLAGS.AC` for the copy (see KERNEL.md).

UMIP is turned on when the CPU has it (CPUID.7.0:ECX[2]). It stops user mode from running SGDT, SIDT, SLDT, SMSW and STR, which reveal the addresses of kernel tables. Some older programs and runtimes run these instructions to detect virtual machines, so the #GP handler emulates them for user mode (`KiEmulateUmip`). The emulation decodes the operand (prefixes, REX, ModRM, SIB, RIP-relative, FS/GS overrides), writes fixed values through `MmCopyToUser` and skips the instruction:

- table base 0xFFFFFFFFFFFE0000;
- GDT limit 0x7F;
- IDT limit 0xFFF;
- MSW 0x33;
- TR 0x40.

`onoinit` checks these values at every boot.

CR0.WP and CR4.SMEP/SMAP/UMIP are pinned. `KeWriteCr0` and `KeWriteCr4` always set them again, and every context switch checks that they are still set. A ROP chain that clears them with a bare `mov cr4` stops the system with 0x139, parameter 1 = 11, at the next switch on that processor.

### Entry and exit paths

- **SWAPGS speculation:** after each SWAPGS on entry from user mode, an LFENCE keeps the processor from speculatively running kernel code with the user GS base, and the reverse.
- **RFLAGS.AC:** user mode can set AC. The entry path clears it so that SMAP is in force from the first kernel instruction.
- **Paranoid GS for NMI, #DF and #MC:** these can arrive on the instructions next to SWAPGS, where the CS of the interrupted code no longer tells which GS base is loaded. For these vectors the entry path reads IA32_GS_BASE and runs SWAPGS only when it does not hold a kernel address. It records that choice in bit 63 of the frame's error code, so the exit path undoes exactly what the entry did.
- **System service number:** after the bounds check, the number is masked with a CMP/SBB sequence (`KiIndexNoSpeculation`), so a mispredicted check cannot read past the service table (Spectre variant 1).

### Pool

`ex/pool.c` protects its metadata so that a buffer overflow into the next block is caught instead of being turned into a write primitive:

- **Header checksum:** every block header carries a check value computed from the header fields, the block address and a per-boot secret, verified on free and on every free-list operation.
- **Free list links:** they are stored XORed with the secret and with their own address (safe linking), and checked against the pool's segment ranges before use.
- **Double free and overlaps:** detected under the pool lock.
- **Per-tag statistics:** `ExGetPoolTagStatistics` reports allocations per tag, which is how the fuzzer finds leaks.

Corruption stops the system with `BAD_POOL_HEADER` or `POOL_CORRUPTION`.

## User-mode ASLR

### Allocations

Every address space gets two random values when it is created:

- a bottom-up start, up to 1 GiB above 64 KiB in 64 KiB steps (14 bits). It stays below 4 GiB for programs that keep pointers in 32-bit variables.
- a top-down limit, up to 4 GiB below the top of user space (16 bits).

`MiFindFreeRange` searches from there and uses the rest of the address space only once that window is full. Stacks, heaps, the PEB, TEBs and views without a requested address therefore land somewhere different in each process, and the cost is nil.

The first 64 KiB are never mapped, so a NULL pointer (or NULL plus a small offset) dereference cannot be turned into a controlled read or write.

### Images

An image whose headers allow it (`DYNAMIC_BASE`, relocations not stripped) gets a random base the first time it is loaded after boot:

- 64-bit images marked `HIGH_ENTROPY_VA` are packed downwards from a random start up to 4 GiB below 0x7FF800000000 (16 bits).
- Other images stay below 2 GiB, up to 512 MiB lower than 0x7FFE0000 (13 bits).

The relocation is applied to the image's shared segment pages as they are read from disk. The segment keeps a per-page index of its DIR64 fixups and patches `OptionalHeader.ImageBase` in the headers. Every process maps the image at that base and shares its pages, as on other NT systems: no private copies and no per-process cost.

If a process already uses that range, the image is mapped elsewhere and relocated by copy-on-write, as before. Images that cannot move (no `DYNAMIC_BASE`, relocations stripped, other fixup types, or a fixup that crosses a page) keep their preferred base.

## Fuzzing

### Security reference monitor on the host

`tests/fuzz` builds `kernel/se/access.c`, `kernel/se/sd.c` and `dll/ntdll/rtlsec.c` for the build machine with libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer. `host_stubs.c` stands in for the pool, locks, user-memory copies and token lookup; update it when `se/` gains a dependency.

- **`fuzz_security`:**
  - builds a random token, including restricted SIDs;
  - captures security descriptors from "user mode" and "kernel mode";
  - runs `SeAccessCheck`, `SeAccessCheckByType` with object type trees, `SeAssignSecurity` and the query/set routines.
  - It also checks invariants:
    - no generic bit or MAXIMUM_ALLOWED in a grant;
    - ACCESS_SYSTEM_SECURITY only through the privilege;
    - capture is stable;
    - every descriptor it builds is valid.
- **`fuzz_rtlsec`:** fuzzes the SID, ACL and self-relative descriptor validators, ACE walking and insertion, and absolute/self-relative conversion round trips.

Run `tools/fuzz-host.sh [seconds] [build-dir]` (0 seconds only builds). It needs `libclang-rt-18-dev`. CI job `fuzz-host` runs both fuzzers for 120 s on every push and keeps any crash input.

### System calls in a VM

`programs/onofuzz` (ONOFUZZ.EXE) calls every system service with hostile and well-formed arguments:

- **Arguments:**
  - bad, kernel and unaligned pointers;
  - pointers to a guard page or a read-only page;
  - every kind of handle;
  - extreme sizes;
  - malformed strings, object attributes and descriptors.
- **Per-service signatures:** in half of the calls a table of argument kinds per service (`Signatures[]`) builds plausible arguments, so the call gets past the first checks and reaches deeper code.
- **Self-protection:** a policy keeps the fuzzer from killing or unmapping itself, so a round runs to the end.
- **Other cases:** it also tries out-of-range service numbers and `NtContinue` with hostile contexts.

After each call it checks for:

- a write to its read-only page;
- a kernel address left in its buffers;
- after `NtContinue`, a privileged CS/SS or RFLAGS bit.

`cmake --build build --target fuzz-iso` builds an ISO that contains it. The kernel runs it six times after `onoinit` and prints the pool use per tag between rounds. `tools/syscall-fuzz.sh ISO [timeout]` fails if any of these happens:

- a bug check or a hang;
- a finding;
- pool growth above `ONOOS_FUZZ_POOL_SLACK` bytes (default 4096).

CI runs it on two processors (about 5 minutes under TCG).

A new system service needs an entry in `Signatures[]` to be fuzzed in depth. If it could end the process or unmap its memory, it also needs a rule in `Prepare()`.

### Bugs found and fixed

- An access-allowed ACE could grant ACCESS_SYSTEM_SECURITY or MAXIMUM_ALLOWED as ordinary rights (host fuzzer).
- A user-mode caller could make objects permanent (`OBJ_PERMANENT`) without SeCreatePermanentPrivilege, leaking them until reboot (syscall fuzzer, through the pool statistics).
- `ExCaptureObjectAttributes` leaked the captured security descriptor when a later step failed (syscall fuzzer).
- The ACL getter in `rtlsec.c` (used for the DACL and SACL) left its outputs unset on some error paths (host fuzzer).
- The pool's double-free check ran outside the pool lock (review while hardening the pool).

## Not done yet

- **Kernel ASLR:** the kernel and drivers load at fixed addresses. The loader already relocates drivers, so the next step is a random base chosen by the UEFI loader.
- **CET shadow stacks:** user and kernel shadow stacks need XSAVES state management and a CET-aware user mode.
- **Indirect call checks:** forward-edge checks like Clang's KCFI are not used, because KCFI needs a type hash in front of every called function and drivers built with other toolchains (Windows drivers) have none. A check against a bitmap of valid call targets, in the style of Control Flow Guard, would work with such drivers and is the planned route.
- **Hypervisor-enforced code integrity:** needs the hypervisor work on the roadmap.
- **Stack cookies in user mode:** the compiler flags apply to the kernel. Setting the `SecurityCookie` of each image's load configuration at load time (for programs built with `/GS`) belongs to the ntdll loader.
