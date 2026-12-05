// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Process manager initialisation, the first user process, termination and
// the process/thread system services.

#include <onoos/ps.h>
#include <onoos/mm.h>
#include <onoos/se.h>
#include <onoos/sb.h>
#include <onoos/alpc.h>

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

static void PspDeleteProcess(void *Object)
{
    EPROCESS *Process = Object;
    ObKillProcess(&Process->Pcb);   // no-op if already done at exit
    if (Process->AddressSpaceCreated)
        MmDeleteProcessAddressSpace(&Process->Pcb);
    if (Process->Token)
        ObDereferenceObject(Process->Token);
    SbDereferenceSandbox(Process->Sandbox);
}

static void PspDeleteThread(void *Object)
{
    ETHREAD *Thread = Object;
    SeReleaseThreadSecurity(Thread);
    if (Thread->Process)
        ObDereferenceObject(Thread->Process);
}

static void CreateType(const WCHAR *Name, uint32_t Tag, ACCESS_MASK Read, ACCESS_MASK Write,
                       ACCESS_MASK Execute, ACCESS_MASK All, OB_DELETE_METHOD Delete, OBJECT_TYPE **Type)
{
    OBJECT_TYPE_INITIALIZER Init = { 0 };
    Init.GenericMapping = (GENERIC_MAPPING){ Read, Write, Execute, All };
    Init.ValidAccessMask = All;
    Init.PoolTag = Tag;
    Init.WaitObjectOffset = 0;   // Pcb/Tcb, with their DISPATCHER_HEADER, come first
    Init.SecurityRequired = true;
    Init.DeleteProcedure = Delete;
    if (!NT_SUCCESS(ObCreateObjectType(Name, &Init, Type)))
        KeBugCheck(KE_STOP_OBJECT_MANAGER, (uint64_t)Name, 0, 0, 0);
}

void PsInitialize(LOADER_BLOCK *Lb)
{
    PspInitializeCreate();
    // Generic mappings as documented for process and thread objects.
    CreateType(u"Process", 0x636F7250u /* "Proc" */,
               STANDARD_RIGHTS_READ | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
               STANDARD_RIGHTS_WRITE | PROCESS_CREATE_PROCESS | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                   PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | PROCESS_TERMINATE | PROCESS_SET_INFORMATION |
                   PROCESS_SUSPEND_RESUME,
               STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
               PROCESS_ALL_ACCESS, PspDeleteProcess, &PsProcessType);
    CreateType(u"Thread", 0x65726854u /* "Thre" */,
               STANDARD_RIGHTS_READ | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
               STANDARD_RIGHTS_WRITE | THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_INFORMATION |
                   THREAD_SET_CONTEXT,
               STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION,
               THREAD_ALL_ACCESS, PspDeleteThread, &PsThreadType);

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
    // A dead thread keeps no client identity (handles to it may outlive it).
    SeRevertThreadImpersonation(PsGetCurrentThread());
    // Nor a request it was waiting on (lpc/alpc.c).
    AlpcRundownThread(PsGetCurrentThread());
    // The last thread closes the process's handles, in the process's context.
    if (Process->Pcb.ThreadCount <= 1)
        ObKillProcess(&Process->Pcb);
    KeTerminateThread(ExitStatus);
}

NTSTATUS PsRunInitialProcess(void)
{
    return PsRunSystemProgram(PS_INITIAL_PROCESS);
}

// Runs a system program (\SystemRoot\SYSTEM\ImageName) to its end and
// returns its exit status, or the reason it could not start.
NTSTATUS PsRunSystemProgram(const char *ImageName)
{
    return PsRunSandboxedProgram(ImageName, NULL);
}

// The same in an app sandbox (NULL: none).
NTSTATUS PsRunSandboxedProgram(const char *ImageName, struct SB_SANDBOX *Sandbox)
{
    EPROCESS *Process;
    ETHREAD *Thread;
    NTSTATUS Status = PsCreateSandboxedProcess(ImageName, Sandbox, &Process, &Thread);
    if (!NT_SUCCESS(Status))
        return Status;

    KeWaitForSingleObject(&Thread->Tcb, Executive, KernelMode, false, NULL);
    Status = Process->ExitStatus;
    KdPrint("ps: process %s (pid %llu) exited with status 0x%08x\n", Process->ImageFileName,
            Process->UniqueProcessId, (unsigned)Status);
    PsDeleteProcess(Process, Thread);
    return Status;
}

// Runs Count copies of a system program at the same time (at most 4) and
// waits for all of them: the syscall fuzzer uses it so that its instances
// race with each other on several processors. Statuses[i] receives the exit
// status of copy i, or why it could not start.
NTSTATUS PsRunSystemPrograms(const char *ImageName, uint32_t Count, NTSTATUS *Statuses)
{
    EPROCESS *Processes[4];
    ETHREAD *Threads[4];
    if (!Count || Count > 4)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS First = STATUS_SUCCESS;
    for (uint32_t i = 0; i < Count; i++) {
        Statuses[i] = PsCreateUserProcess(ImageName, &Processes[i], &Threads[i]);
        if (!NT_SUCCESS(Statuses[i])) {
            Processes[i] = NULL;
            if (NT_SUCCESS(First))
                First = Statuses[i];
        }
    }
    for (uint32_t i = 0; i < Count; i++) {
        if (!Processes[i])
            continue;
        KeWaitForSingleObject(&Threads[i]->Tcb, Executive, KernelMode, false, NULL);
        Statuses[i] = Processes[i]->ExitStatus;
        KdPrint("ps: process %s (pid %llu) exited with status 0x%08x\n", Processes[i]->ImageFileName,
                Processes[i]->UniqueProcessId, (unsigned)Statuses[i]);
        PsDeleteProcess(Processes[i], Threads[i]);
    }
    return First;
}

NTSTATUS PsStartSystemProgram(const char *ImageName, EPROCESS **Process, ETHREAD **Thread)
{
    return PsCreateUserProcess(ImageName, Process, Thread);
}

NTSTATUS PsStopSystemProgram(EPROCESS *Process, ETHREAD *Thread)
{
    if (Thread->Tcb.State != Terminated) {
        if (!Process->Exiting) {
            Process->ExitStatus = STATUS_SUCCESS;
            Process->Exiting = true;
        }
        PspTerminateThreadByApc(Thread, STATUS_SUCCESS);
    }
    KeWaitForSingleObject(&Thread->Tcb, Executive, KernelMode, false, NULL);
    NTSTATUS Status = Process->ExitStatus;
    KdPrint("ps: process %s (pid %llu) stopped with status 0x%08x\n", Process->ImageFileName,
            Process->UniqueProcessId, (unsigned)Status);
    PsDeleteProcess(Process, Thread);
    return Status;
}

// --- System services ----------------------------------------------------------

NTSTATUS NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)
{
    EPROCESS *Self = PsGetCurrentProcess();
    if (ProcessHandle) {
        EPROCESS *Target;
        NTSTATUS Status = ObReferenceObjectByHandle(ProcessHandle, PROCESS_TERMINATE, PsProcessType, UserMode,
                                                    (void **)&Target, NULL);
        if (!NT_SUCCESS(Status))
            return Status;
        if (Target != Self) {
            // Every thread of the target exits through a kernel APC; the
            // last one closes the process's handles (PspExitThread).
            if (!Target->Exiting) {
                Target->ExitStatus = ExitStatus;
                Target->Exiting = true;
            }
            KIRQL Old;
            KeAcquireSpinLock(&Target->Pcb.ProcessLock, &Old);
            for (LIST_ENTRY *E = Target->Pcb.ThreadListHead.Flink; E != &Target->Pcb.ThreadListHead;
                 E = E->Flink)
                PspTerminateThreadByApc((ETHREAD *)CONTAINING_RECORD(E, KTHREAD, ThreadListEntry), ExitStatus);
            KeReleaseSpinLock(&Target->Pcb.ProcessLock, Old);
            ObDereferenceObject(Target);
            return STATUS_SUCCESS;
        }
        ObDereferenceObject(Target);
    }
    // NULL means "all other threads": there are none yet, so it is a no-op.
    if (!ProcessHandle)
        return STATUS_SUCCESS;
    Self->ExitStatus = ExitStatus;
    Self->Exiting = true;
    PspExitThread(ExitStatus);
}

NTSTATUS NtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus)
{
    if (ThreadHandle) {
        ETHREAD *Target;
        NTSTATUS Status = ObReferenceObjectByHandle(ThreadHandle, THREAD_TERMINATE, PsThreadType, UserMode,
                                                    (void **)&Target, NULL);
        if (!NT_SUCCESS(Status))
            return Status;
        if (Target != PsGetCurrentThread()) {
            bool Done = (!Target->Tcb.SystemThread && PspTerminateThreadByApc(Target, ExitStatus)) ||
                        Target->Tcb.State == Terminated;
            ObDereferenceObject(Target);
            return Done ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
        }
        ObDereferenceObject(Target);
    }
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
