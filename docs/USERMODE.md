# User mode: system calls, processes, image loading

Design note for the path from the kernel to the first user-mode process (Roadmap Phase 2). Written from public references only: the Intel 64 and AMD64 manuals (`SYSCALL`, `SYSRET`, `SWAPGS`), the Microsoft "PE Format" specification, the Microsoft Learn documentation of the native API (`Nt*`/`Zw*`, `Rtl*`) and of `NT_TIB`, and the x64 calling convention documentation.

## System calls

- Entry only through `SYSCALL`/`SYSRET` (`kernel/ke/amd64/syscall.S`). `IA32_STAR` gives kernel CS 0x10 / SS 0x18 and user CS 0x33 / SS 0x2B (base 0x23, as on x64 Windows); `IA32_FMASK` clears IF, TF, DF, AC and NT on entry.
- ABI: `EAX` = service number; arguments 1-4 in `R10`, `RDX`, `R8`, `R9` (the stub copies `RCX` to `R10`); arguments 5 and up on the user stack at `RSP+0x28`. Result in `RAX` (an `NTSTATUS`).
- The entry switches to the thread's kernel stack (`gs:0x10`), saves a `KTRAP_FRAME` in the same layout as the exception stubs (vector 0x1FF), and calls `KiSystemServiceDispatch`. Stack arguments are copied with `MmCopyFromUser`. All user pointers are accessed through `MmCopyFromUser`/`MmCopyToUser` (SMAP is on when the CPU has it).
- Return through `SYSRET`, or `IRETQ` if the return address is not a canonical user address (Intel CPUs fault in ring 0 on `SYSRET` with a non-canonical `RCX`).
- One list, `ONOOS_SYSTEM_SERVICES` in `include/onoos/syscall.h`, generates both the kernel dispatch table and the ntdll stubs. Numbers are private to OnoOS; programs call ntdll exports, as on Windows.

Services so far:

- processes and threads: `NtTerminateProcess`, `NtTerminateThread` (the current process/thread only), `NtYieldExecution`, `NtDelayExecution`;
- memory: `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory` (`MemoryBasicInformation`);
- sections: `NtCreateSection` (memory-backed, or on a file handle: data or `SEC_IMAGE`), `NtOpenSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtQuerySection` (`SectionBasicInformation`), `NtFlushVirtualMemory`; `NtQueryInformationProcess` (`ProcessVmCounters`);
- files: `NtCreateFile`, `NtOpenFile` (existing files), `NtReadFile`, `NtWriteFile` (inside the file's size), `NtQueryInformationFile` (`FileBasicInformation`, `FileStandardInformation`, `FilePositionInformation`), `NtSetInformationFile` (`FilePositionInformation`), see [KERNEL.md](KERNEL.md#files);
- objects and waits: `NtClose`, `NtDuplicateObject`, `NtWaitForSingleObject`, `NtWaitForMultipleObjects`, `NtCreateEvent`, `NtOpenEvent`, `NtSetEvent`, `NtResetEvent`, `NtClearEvent`;
- security: `NtOpenProcessToken(Ex)`, `NtOpenThreadToken(Ex)`, `NtQueryInformationToken`, `NtSetInformationToken`, `NtAdjustTokenPrivileges`, `NtDuplicateToken`, `NtAccessCheck`, `NtPrivilegeCheck`, `NtQuerySecurityObject`, `NtSetSecurityObject` (see [SECURITY.md](SECURITY.md));
- other: `NtDisplayString`, `NtQuerySystemTime`.

Handles are checked by the object manager with the caller's granted access, and opening an object is an access check against its security descriptor; `OBJECT_ATTRIBUTES`, names, security descriptors and quality of service are captured into kernel memory before use. Processes and threads are objects of the `Process` and `Thread` types and can be waited on.

## Process creation (`kernel/ps/`)

`PsCreateUserProcess("ONOINIT.EXE")`:

1. Creates the process and thread objects (`EPROCESS`/`ETHREAD`, with the kernel's `KPROCESS`/`KTHREAD` first), the address space and the handle table.
2. Maps `NTDLL.DLL`, the executable, and every DLL they import, recursively, as **image sections** (`kernel/mm/section.c`, `kernel/mm/image.c`): headers validated, one cached segment per file so that all processes share the pages, an image view at the preferred base if free or elsewhere with the relocations applied in place (`IMAGE_REL_BASED_DIR64`; only the pages with fixups become private copies). Each page has its section's protection; writable sections are copy-on-write. **W^X:** a section that asks to be writable and executable is mapped without execute. **x86-64 only:** 32-bit images are refused with a clear message.
3. Allocates the PEB, the TEB of the first thread (documented x64 offsets: `GS:[0x30]` = TEB, `GS:[0x60]` = PEB) and the user stack: `SizeOfStackReserve` reserved, `SizeOfStackCommit` committed at the top with a guard page below; the memory manager grows the stack on guard-page faults.
4. Writes a read-only `ONOOS_START_INFO` page (`include/onoos/peb.h`) listing the mapped modules, dependencies first.
5. Starts the first thread at `ntdll!LdrInitializeThunk` with `RCX` = the start information.

System files come from `\ONOOS\SYSTEM\` on the boot volume (`\SystemRoot\SYSTEM\`), read through the I/O manager (`IoLoadFile`). If the boot volume cannot be read (no supported storage controller), the copies the UEFI loader preloaded (`LOADER_BLOCK.BootFiles`) are used instead.

## ntdll start-up (`dll/ntdll/ldr.c`)

`LdrInitializeThunk` resolves the imports of every module (by name with a binary search of the export names, or by ordinal; export forwarders followed; the import address table is made writable with `NtProtectVirtualMemory` for the update and protected again), calls each DLL's entry point with `DLL_PROCESS_ATTACH` in dependency order, calls the executable's entry point, and terminates the process with its return value. Native programs get the PEB as argument (`NtProcessStartup(PEB *)`).

## Termination and faults

`NtTerminateProcess` on the current process ends its thread; processes have one thread so far, so that ends the process. An exception raised in user mode (page fault, invalid opcode, ...) terminates the process with the matching status (`STATUS_ACCESS_VIOLATION`, ...) and a message on the console, since structured exception handling in user mode does not exist yet. The last thread closes the process's handles; the creator waits for the thread and drops its references, and the process object's delete routine frees the address space.

## The first process: onoinit

`programs/onoinit` is a native program (subsystem `NATIVE`), the first user-mode process, in the spirit of a session manager. Today it prints through `NtDisplayString`, checks its PEB/TEB, allocates, uses, protects and frees virtual memory, shares memory between views of a named section (`NtCreateSection`, `NtOpenSection`, `NtMapViewOfSection`, copy-on-write view, `NtQuerySection`, `NtUnmapViewOfSection`), reads its memory counters (`NtQueryInformationProcess`), opens `NTDLL.DLL` through a file handle, reads it and maps it as an image section, checks that a running image cannot be opened for writing, and, when the I/O test disks are attached, writes a file through `NtWriteFile` and through a writable mapped view, checks that both stay coherent and flushes the view (`NtFlushVirtualMemory`), checks that a read-only handle cannot create a writable section and that the page file cannot be opened; it also recurses deep enough to make its stack grow, and exits with `STATUS_SUCCESS`. The kernel then prints `OnoOS: boot complete`. If it fails, the kernel stops with a bug check, as Windows does when its session manager fails.

## Not done yet

- Loading DLLs at run time (`LdrLoadDll`: the file handles and image sections it needs now exist), `PEB_LDR_DATA` module lists, TLS callbacks, ASLR.
- Creating, growing, renaming and deleting files; drive letters (`\??\C:\...`) and relative opens.
- `NtCreateUserProcess`/`NtCreateThreadEx`, more than one thread per process, terminating another process.
- User-mode exception dispatch (`KiUserExceptionDispatcher`), APCs.
