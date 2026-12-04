# User mode: system calls, processes, image loading

Design note for the path from the kernel to the first user-mode process (Roadmap Phase 2). Written from public references only: the Intel 64 and AMD64 manuals (`SYSCALL`, `SYSRET`, `SWAPGS`), the Microsoft "PE Format" specification, the Microsoft Learn documentation of the native API (`Nt*`/`Zw*`, `Rtl*`) and of `NT_TIB`, and the x64 calling convention documentation.

## System calls

- Entry only through `SYSCALL`/`SYSRET` (`kernel/ke/amd64/syscall.S`). `IA32_STAR` gives kernel CS 0x10 / SS 0x18 and user CS 0x33 / SS 0x2B (base 0x23, as on x64 Windows); `IA32_FMASK` clears IF, TF, DF, AC and NT on entry.
- ABI: `EAX` = service number; arguments 1-4 in `R10`, `RDX`, `R8`, `R9` (the stub copies `RCX` to `R10`); arguments 5 and up on the user stack at `RSP+0x28`. Result in `RAX` (an `NTSTATUS`).
- The entry switches to the thread's kernel stack (`gs:0x10`), saves a `KTRAP_FRAME` in the same layout as the exception stubs (vector 0x1FF), and calls `KiSystemServiceDispatch`. Stack arguments are copied with `MmCopyFromUser`. All user pointers are accessed through `MmCopyFromUser`/`MmCopyToUser` (SMAP is on when the CPU has it).
- Return through `SYSRET`, or `IRETQ` if the return address is not a canonical user address (Intel CPUs fault in ring 0 on `SYSRET` with a non-canonical `RCX`).
- One list, `ONOOS_SYSTEM_SERVICES` in `include/onoos/syscall.h`, generates both the kernel dispatch table and the ntdll stubs. Numbers are private to OnoOS; programs call ntdll exports, as on Windows.

Services so far: `NtTerminateProcess`, `NtTerminateThread`, `NtDisplayString`, `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtYieldExecution`, `NtQuerySystemTime`. Only the pseudo handles `NtCurrentProcess()`/`NtCurrentThread()` are accepted until the object manager hands out process and thread handles.

## Process creation (`kernel/ps/`)

`PsCreateUserProcess("ONOINIT.EXE")`:

1. Creates the process (`EPROCESS`, with the kernel's `KPROCESS` first) and its address space.
2. Maps `NTDLL.DLL`, the executable, and every DLL they import, recursively (`kernel/mm/image.c`): headers validated, sections laid out, mapped at the preferred base if free or relocated otherwise (`IMAGE_REL_BASED_DIR64`), then each section gets its protection. **W^X:** a section that asks to be writable and executable is mapped without execute. **x86-64 only:** 32-bit images are refused with a clear message.
3. Allocates the PEB, the TEB of the first thread (documented x64 offsets: `GS:[0x30]` = TEB, `GS:[0x60]` = PEB) and the user stack: `SizeOfStackReserve` reserved, `SizeOfStackCommit` committed at the top with a guard page below; the memory manager grows the stack on guard-page faults.
4. Writes a read-only `ONOOS_START_INFO` page (`include/onoos/peb.h`) listing the mapped modules, dependencies first.
5. Starts the first thread at `ntdll!LdrInitializeThunk` with `RCX` = the start information.

System files come from `\ONOOS\SYSTEM\` on the boot volume (`\SystemRoot\SYSTEM\`), read through the I/O manager (`IoLoadFile`). If the boot volume cannot be read (no supported storage controller), the copies the UEFI loader preloaded (`LOADER_BLOCK.BootFiles`) are used instead.

## ntdll start-up (`dll/ntdll/ldr.c`)

`LdrInitializeThunk` resolves the imports of every module (by name with a binary search of the export names, or by ordinal; export forwarders followed; the import address table is made writable with `NtProtectVirtualMemory` for the update and protected again), calls each DLL's entry point with `DLL_PROCESS_ATTACH` in dependency order, calls the executable's entry point, and terminates the process with its return value. Native programs get the PEB as argument (`NtProcessStartup(PEB *)`).

## Termination and faults

`NtTerminateProcess` on the current process ends its thread; processes have one thread so far, so that ends the process. An exception raised in user mode (page fault, invalid opcode, ...) terminates the process with the matching status (`STATUS_ACCESS_VIOLATION`, ...) and a message on the console, since structured exception handling in user mode does not exist yet. The creator waits for the thread, then frees the address space.

## The first process: onoinit

`programs/onoinit` is a native program (subsystem `NATIVE`), the first user-mode process, in the spirit of a session manager. Today it prints through `NtDisplayString`, checks its PEB/TEB, allocates, uses, protects and frees virtual memory, recurses deep enough to make its stack grow, and exits with `STATUS_SUCCESS`. The kernel then prints `OnoOS: boot complete`. If it fails, the kernel stops with a bug check, as Windows does when its session manager fails.

## Not done yet

- `NtCreateSection`/`NtMapViewOfSection` and loading DLLs at run time (`LdrLoadDll`), shared image pages, `PEB_LDR_DATA` module lists, TLS callbacks, ASLR.
- Process and thread handles, `NtCreateUserProcess`, more than one thread per process.
- User-mode exception dispatch (`KiUserExceptionDispatcher`), APCs.
