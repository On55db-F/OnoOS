// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Process manager initialisation, the first user process, termination and
// the process/thread system services.

#include <onoos/ps.h>
#include <onoos/mm.h>

#define PS_INITIAL_PROCESS "ONOINIT.EXE"

static const char *const ExceptionNames[] = {
    [0] = "divide error", [1] = "debug", [3] = "breakpoint", [4] = "overflow",
    [5] = "bound range", [6] = "invalid opcode", [7] = "device not available",
    [13] = "general protection", [14] = "page fault", [16] = "x87 floating point",
    [17] = "alignment check", [19] = "SIMD floating point", [21] = "control protection",
};

// Called by the trap handler for exceptions raised in user mode. There is no
// user-mode exception dispatching yet (KiUserExceptionDispatcher, SEH): the
// process is terminated with the exception code, like an unhandled exception.
static bool PspUserException(KTRAP_FRAME *Frame, NTSTATUS Code, uint64_t FaultAddress)
{
    EPROCESS *Process = PsGetCurrentProcess();
    const char *Name = Frame->Vector < ARRAY_SIZE(ExceptionNames) && ExceptionNames[Frame->Vector]
                           ? ExceptionNames[Frame->Vector] : "exception";
    KdPrint("ps: %s (pid %llu): unhandled %s (0x%08x) at %p", Process->ImageFileName,
            Process->UniqueProcessId, Name, (unsigned)Code, (void *)Frame->Rip);
    if (Frame->Vector == 14)
        KdPrint(", address %p", (void *)FaultAddress);
    KdPrint("; terminating the process\n");
    Process->ExitStatus = Code;
    Process->Exiting = true;
    PspExitThread(Code);
}

void PsInitialize(LOADER_BLOCK *Lb)
{
    PspInitializeSystemFiles(Lb);
    KeUserExceptionHandler = PspUserException;
}

NORETURN void PspExitThread(NTSTATUS ExitStatus)
{
    // Single-threaded processes for now: the thread's end is the process's
    // end. The creator waits on the thread and frees the address space.
    EPROCESS *Process = PsGetCurrentProcess();
    if (!Process->Exiting) {
        Process->ExitStatus = ExitStatus;
        Process->Exiting = true;
    }
    KeTerminateThread(ExitStatus);
}

NTSTATUS PsRunInitialProcess(void)
{
    EPROCESS *Process;
    ETHREAD *Thread;
    NTSTATUS Status = PsCreateUserProcess(PS_INITIAL_PROCESS, &Process, &Thread);
    if (!NT_SUCCESS(Status))
        return Status;

    KeWaitForSingleObject(&Thread->Tcb, Executive, KernelMode, false, NULL);
    Status = Process->ExitStatus;
    KdPrint("ps: process %s (pid %llu) exited with status 0x%08x\n", Process->ImageFileName,
            Process->UniqueProcessId, (unsigned)Status);
    PsDeleteProcess(Process, Thread);
    return Status;
}

// --- System services ----------------------------------------------------------

static bool IsCurrentProcess(HANDLE Handle)
{
    return Handle == NULL || Handle == NtCurrentProcess();
}

NTSTATUS NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)
{
    // Handles to other processes need the object manager (next step).
    if (!IsCurrentProcess(ProcessHandle))
        return STATUS_NOT_IMPLEMENTED;
    EPROCESS *Process = PsGetCurrentProcess();
    Process->ExitStatus = ExitStatus;
    Process->Exiting = true;
    PspExitThread(ExitStatus);
}

NTSTATUS NtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus)
{
    if (ThreadHandle != NULL && ThreadHandle != NtCurrentThread())
        return STATUS_NOT_IMPLEMENTED;
    PspExitThread(ExitStatus);
}

NTSTATUS NtYieldExecution(void)
{
    return KeYieldExecution();
}

NTSTATUS NtQuerySystemTime(LARGE_INTEGER *SystemTime)
{
    LARGE_INTEGER Now;
    KeQuerySystemTime(&Now);
    return MmCopyToUser(SystemTime, &Now, sizeof(Now));
}
