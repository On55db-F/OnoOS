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
| LFENCE after SWAPGS, AC cleared on every entry | `ke/amd64/trap.S` | one LFENCE per entry from user mode, a POPFQ per interrupt |
| Kernel ASLR (KASLR), 18 bits | `boot/uefi/osloader.c` | none at run time |
| Control-flow guard on indirect calls | `ke/guard.c`, `ke/amd64/guard.S` | about ten instructions per indirect call; no measurable change |
| CET indirect branch tracking in the kernel (when the CPU has it) | `ke/amd64/cet.c`, `-fcf-protection=branch` | ENDBR64 is a 4-byte NOP; +2.2 % code size; no measurable change |
| CET shadow stacks for `/CETCOMPAT` programs (when the CPU has it) | `ke/amd64/cet.c`, `mm/virtual.c` | hardware; MSR reads/writes only on switches involving such a thread |
| 2 KiB stack frame limit (build error) | `CMakeLists.txt` | none |
| Last system calls per processor on the STOP screen | `ke/syscall.c` | a few stores per system call |
| Stack cookies in user images (`/GS`) | `dll/gs`, ntdll loader | as in the kernel |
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
- **RFLAGS.AC:** the entry path clears AC on every interrupt and exception, so SMAP is in force from the first kernel instruction. This covers AC set by user mode and AC left set by a kernel user-memory copy that was interrupted; the IRETQ gives the copy its AC back.
- **Paranoid GS for NMI, #DF and #MC:** these can arrive on the instructions next to SWAPGS, where the CS of the interrupted code no longer tells which GS base is loaded. For these vectors the entry path reads IA32_GS_BASE and runs SWAPGS only when it does not hold a kernel address. It records that choice in bit 63 of the frame's error code, so the exit path undoes exactly what the entry did.
- **System service number:** after the bounds check, the number is masked with a CMP/SBB sequence (`KiIndexNoSpeculation`), so a mispredicted check cannot read past the service table (Spectre variant 1).

### Kernel ASLR

The UEFI loader loads `ONOKRNL.EXE` at a random 2 MiB boundary of its 512 GiB slot (0xFFFFF80000000000 to 0xFFFFF87FFFFFFFFF), which gives 18 bits of entropy. It mixes three sources: `EFI_RNG_PROTOCOL`, RDRAND and the time stamp counter.

The loader then applies the kernel's DIR64 relocations. The headers keep the file's `ImageBase`. The kernel's start-up check that compares its read-only sections with the file on disk applies the same fixups to the file copy first.

The STOP screen prints the image base, so an address in it can be turned into an offset in the file.

### Bounded stack use

- **Frame limit:** no kernel function may use more than 2 KiB of stack (`-Wframe-larger-than=2048` is an error). Large buffers go to the pool.
- **Exception:** the vendored post-quantum and Argon2 code keeps its temporaries on the stack and gets 8 KiB. Kernel stacks are 32 KiB.
- **Recursion:** every recursive function in the kernel and ntdll has a fixed bound:
  - the namespace walk at boot stops at depth 8;
  - page tables have four levels;
  - forwarded exports are followed at most 8 deep;
  - symbolic links are followed at most 32 times per lookup.
- **Intermediate arrays:**
  - handles: at most 64;
  - groups: at most 256;
  - privileges: at most 64;
  - object type nodes: at most 256.

  The limit is checked before anything is allocated.

### System service audit

Every `Nt*` service was reviewed for the same rules:

- each user pointer is reached only through `MmCopyFromUser`/`MmCopyToUser`/`MmProbeFor*`;
- variable-length data is captured into kernel memory once, then validated;
- a length that is read twice is checked again after the second read;
- sizes are bounded before any addition or multiplication that could wrap.

The audit found three integer-wrap cases and fixed them: the view size in `MmMapViewOfSection`, and the base plus size in `MmFreeVirtualMemory` and `MmProtectVirtualMemory`. None corrupted memory, but each could create empty or wrong ranges.

### Control-flow guard (indirect calls)

The kernel is compiled with Clang's `-cfguard` and linked with `/guard:cf`. Every indirect call or jump in C code goes through `__guard_dispatch_icall_fptr`, with the target in RAX and the arguments untouched in RCX, RDX, R8, R9 and on the stack.

That pointer is read-only and leads to `KiGuardDispatch` (`ke/amd64/guard.S`). It looks the target up in a bitmap of the kernel's valid call targets, one bit per byte of the image, then jumps to it. The fast path changes only RAX, R10, R11 and the flags.

**Valid targets:**
- **Kernel:** the function table the linker builds into the load configuration. It lists every function whose address is taken, plus the entry point. The bitmap is built at boot (`KiGuardInitialize`, right after the pool) and then made read-only.
- **Drivers with a function table** (built with `/guard:cf`, like `ONOTEST.SYS`): the same kind of bitmap. The loader also points the driver's own guard pointers at the kernel's routines before the driver's code runs, so the driver's indirect calls are checked too. `drivers/lib/guard` gives OnoOS drivers the needed load configuration.
- **Drivers without a table** (other toolchains, older Windows drivers): valid as a whole, so that they keep working. This is the rule other NT systems use.

**Everything else is refused.** That includes the middle of a function (a ROP/JOP pivot), pool memory, stacks and user memory. A refused target stops the system with `KERNEL_SECURITY_CHECK_FAILURE` (0x139), parameter 1 = 10, parameter 2 = the target.

**Where the state lives:** the image ranges and bitmap pointers sit on a page of their own (section `.guard`). That page is read-only except while a driver is being registered, and the bitmaps are read-only too. Turning the check off therefore needs a page-table write first, not just a data write.

**Self-tests at every boot:**
- a valid call goes through;
- calls into the middle of a function and into pool memory are refused (through a test hook that records the refusal instead of stopping);
- the state page and the bitmap are read-only.

The NX and paging self-tests that must reach a page fault call through `KiCallUnchecked`.

**Cost:** about ten instructions per indirect call (two loads, a compare, a bit test). The syscall fuzzer workload took 304 s with the guard and 326 s without, within the run-to-run noise. Kernel code grows by 416 bytes. The bitmap takes 1/8 of the image size, 120 KiB today.

KCFI (type-hash checks) is still not used. It needs a hash in front of every called function, and drivers built with other toolchains have none.

### CET: indirect branch tracking and shadow stacks

Control-flow enforcement technology (Intel since Tiger Lake, AMD shadow stacks since Zen 3) is used only when `CPUID.(7,0)` reports it. Without it nothing is turned on and nothing costs anything, so OnoOS still runs on older x86-64 processors. `cet=off` on the boot command line turns it off, `cet=strict` makes driver checks refuse instead of fall back (below). The boot log says which parts are on.

**Kernel indirect branch tracking (IBT).** With `IA32_S_CET.ENDBR_EN`, every indirect call or jump in ring 0 must land on `ENDBR64`, otherwise the processor raises #CP and the system stops with `KERNEL_SECURITY_CHECK_FAILURE` (0x139, type 12). Control-flow guard decides which functions may be called; IBT stops jumps into the middle of code that never pass through the guard (a corrupted jump table, a gadget inside a function).

- The kernel and OnoOS drivers are built with `-fcf-protection=branch` (ENDBR64 at each function whose address can be taken) and `-fno-jump-tables`. Switch tables would otherwise use `NOTRACK` jumps, and OnoOS never sets `NO_TRACK_EN`, because that would let any `NOTRACK` gadget skip the check. Linux makes the same choice.
- Every IDT stub, the SYSCALL entry and the assembly routines reached indirectly start with `ENDBR64`. The interrupt stubs keep their 16-byte stride; the assembler stops the build if one grows.
- `NO_TRACK_EN` and `WR_SHSTK_EN` stay clear, and `CR4.CET` is pinned like SMEP and SMAP.
- **Drivers.** Before a driver runs, its entry point and every entry of its guard function table must start with `ENDBR64`, and a conservative byte scan must find no `NOTRACK` branch. Drivers built for Windows never have these landing pads. By default (compatibility first), loading such a driver turns kernel IBT off on every processor and logs why. With `cet=strict`, the driver is refused instead.

**User shadow stacks.** As on Windows ("hardware-enforced stack protection"), a program opts in with the `/CETCOMPAT` flag (`IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` in its debug directory). The first thread of such a process gets a shadow stack: half the size of its stack reservation, filled on demand. Its pages use the shadow-stack encoding (present, not writable, dirty), so only CALL, RET and the shadow stack instructions write them. User mode can neither free nor re-protect that region, and the kernel's own copies to user memory fail on it. A RET to an address that does not match the shadow stack raises #CP. The thread then ends with `STATUS_STACK_BUFFER_OVERRUN` (0xC0000409), the code Windows uses. Programs without the flag run as before.

- The user SSP lives in `IA32_PL3_SSP` while a thread runs: the processor saves it there on each kernel entry and reloads it on the return. The context switch saves and restores it, and toggles `IA32_U_CET`, only when a thread with a shadow stack is involved.
- `NtContinue` never returns to its caller, so it drops the return address that its CALL pushed on the shadow stack (only if it matches the one on the stack). User APCs and `NtTestAlert` then resume with a matching shadow stack.
- `onoinit.exe` is linked with `/CETCOMPAT`, so its whole test suite (APCs, NtContinue, deep recursion) runs on a shadow stack where the CPU has one.

**Testing without CET hardware.** QEMU's TCG emulator, used by every other boot test, does not implement CET, and the CI runners have no CET hardware to pass through. Three layers cover this:

1. `tools/check-endbr.py` (every build, job `build`): checks statically that every guard target and kernel export starts with `ENDBR64`, and finds no `NOTRACK` branch in the disassembly. It also runs the kernel's driver scan on the OnoOS drivers, so they never turn IBT off. The first run found `KiThreadStartup` without a landing pad.
2. The boot self-test checks the landing pads of all 256 IDT handlers and the SYSCALL entry on every processor, CET or not. Under QEMU it also proves the fallback path ("CET off (not supported by this processor)").
3. `tools/cet-test.sh` (job `cet-bochs`): boots the ISO in Bochs 3.1, which emulates CET and boots UEFI through OVMF, with a Tiger Lake CPU model. Bochs is built from its pinned release tarball by `tools/build-bochs.sh` and cached. The self-tests must see #CP for a kernel indirect jump without `ENDBR64` and for a user return to an overwritten return address. They also check that a balanced CALL/RET pushes the right entry on the shadow stack and that ordinary stores cannot write it. Finally, onoinit must finish on its shadow stack.

Running Bochs locally: `tools/build-bochs.sh ~/bochs`, then `BOCHS=~/bochs/bin/bochs tools/cet-test.sh build/onoos-*-vm-test-only.iso`.

**Cost.** `ENDBR64` decodes as a NOP on every x86-64 processor. Kernel `.text` grows 2.2 % (685 134 → 700 398 bytes, endbr and no jump tables). The syscall fuzzer workload (1 processor, TCG) took 483 s against 475 s before, within the run-to-run noise. On CET hardware, IBT and shadow stacks are checked by the processor in parallel with execution.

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

### Stack cookies in user mode

User images are compiled with `-fstack-protector-strong` and linked with `dll/gs` (`onoos_gs`). That library provides `__security_cookie`, its check and the image's load configuration (`_load_config_used`), which publishes the cookie's address.

Before any code of a module runs, the ntdll loader replaces the linker's default cookie of every module with a random value for this process. It does the same for programs built with Microsoft's tools, which carry the same structure.

A mismatch ends the process with `STATUS_STACK_BUFFER_OVERRUN` through a direct system call. That path does no unwinding and runs no handlers, so it does not depend on anything the overflow may have damaged. `onoinit` checks at every boot that its cookie was randomised.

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

### Corpus

`tests/fuzz/corpus/<target>` keeps the inputs that the fuzzers found interesting, minimised: valid structures and the edge cases.

- `tools/fuzz-host.sh` replays every input before fuzzing, and CI does the same on every push. A change to the security structures or to `Rtl*` is therefore checked against all of them at once.
- `tools/fuzz-host.sh replay` only replays.
- `tools/fuzz-host.sh merge` adds the new coverage of earlier runs to the corpus. Commit the new files.

### Reproducing a crash

- **The seed:** `onofuzz` prints its seed first. Build with `-DONOFUZZ_SEED=n` to replay the same sequence of calls.
- **The last calls:** the kernel keeps the last 16 system calls of each processor (time stamp, process, thread, service, first four arguments) and the STOP screen prints them. A crash that depends on a race between processors shows which calls ran just before it, and in which order.
- **Races:** the kernel runs two fuzzer instances at once, and they share a few object names (`\BaseNamedObjects\OnoFuzz0`–`3`). Their create, open, security and close calls on those names therefore race on different processors.

### Bugs found and fixed

- An access-allowed ACE could grant ACCESS_SYSTEM_SECURITY or MAXIMUM_ALLOWED as ordinary rights (host fuzzer).
- A user-mode caller could make objects permanent (`OBJ_PERMANENT`) without SeCreatePermanentPrivilege, leaking them until reboot (syscall fuzzer, through the pool statistics).
- `ExCaptureObjectAttributes` leaked the captured security descriptor when a later step failed (syscall fuzzer).
- The ACL getter in `rtlsec.c` (used for the DACL and SACL) left its outputs unset on some error paths (host fuzzer).
- The pool's double-free check ran outside the pool lock (review while hardening the pool).

## Not done yet

- **Kernel shadow stacks:** the kernel's own returns are not yet protected by CET. That needs a supervisor shadow stack per thread and per IST stack, with tokens (`IA32_INTERRUPT_SSP_TABLE`, `SETSSBSY`/`CLRSSBSY` around SYSCALL/SYSRET), and a context switch with `SAVEPREVSSP`/`RSTORSSP`. Windows drivers that rewrite return addresses would also need a compatibility policy.
- **User shadow stacks for more threads and for exceptions:** OnoOS user mode has no thread creation service and no SEH unwinding yet. When they come, each new thread needs its own shadow stack, and unwinding needs the shadow stack pointer in the context (`INCSSP`, the CET_U part of the extended context).
- **CET for every program:** shadow stacks stay opt-in (`/CETCOMPAT`), as on Windows, so that old programs keep working. A per-application policy can make them mandatory later.
- **Real hardware in CI:** Bochs proves the logic. A runner with a CET processor and KVM CET virtualisation (recent Linux and QEMU) would also measure the cost ([ROADMAP.md section 19.6](../ROADMAP.md#196-cet-shadow-stacks-and-testing-them-in-ci)).
- **Finer guard for drivers without a function table:** such a driver is valid as a whole, as on other NT systems. Its exports and the entry points it registers could later narrow this down.
- **Hypervisor-enforced code integrity:** needs the hypervisor work on the roadmap.
- **Drivers in a random place:** driver images already load at addresses chosen at run time in system space, but not yet at random ones.
- **Protecting the mitigation variables:** `KiCr4Pinned` and the pool secret sit in writable data. An attacker who already has an arbitrary kernel write could change them. Hypervisor protection would close this.
