// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// APC and context system services: NtQueueApcThread, NtTestAlert,
// NtAlertThread, NtContinue, and the termination of other threads through a
// kernel APC. Semantics follow the documented native API (Microsoft Learn,
// QueueUserAPC / NtQueueApcThread, NtTestAlert, "Windows Internals").

#include <onoos/ps.h>
#include <onoos/mm.h>
#include <onoos/context.h>

#define PSP_APC_TAG POOL_TAG('P', 's', 'A', 'p')

static void PspFreeApc(KAPC *Apc)
{
    ExFreePoolWithTag(Apc, PSP_APC_TAG);
}

static void PspFreeApcKernelRoutine(KAPC *Apc, KNORMAL_ROUTINE *Normal, void **Context, void **A1, void **A2)
{
    PspFreeApc(Apc);
}

// NtQueueApcThread(Thread, ApcRoutine, Argument1, Argument2, Argument3):
// ApcRoutine(Argument1, Argument2, Argument3) runs in user mode in the
// target thread the next time it is in an alertable wait or calls
// NtTestAlert.
NTSTATUS NtQueueApcThread(HANDLE ThreadHandle, void *ApcRoutine, void *Argument1, void *Argument2,
                          void *Argument3)
{
    if (!ApcRoutine || (uint64_t)ApcRoutine >= MM_USER_PROBE_ADDRESS)
        return STATUS_INVALID_PARAMETER;
    ETHREAD *Target;
    NTSTATUS Status = ObReferenceObjectByHandle(ThreadHandle, THREAD_SET_CONTEXT, PsThreadType, UserMode,
                                                (void **)&Target, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    if (Target->Tcb.SystemThread) {
        ObDereferenceObject(Target);
        return STATUS_INVALID_HANDLE;
    }
    KAPC *Apc = ExAllocatePoolWithTag(sizeof(KAPC), PSP_APC_TAG);
    if (!Apc) {
        ObDereferenceObject(Target);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    KeInitializeApc(Apc, &Target->Tcb, PspFreeApcKernelRoutine, PspFreeApc, (KNORMAL_ROUTINE)ApcRoutine,
                    UserMode, Argument1);
    if (!KeInsertQueueApc(Apc, Argument2, Argument3, 0)) {
        PspFreeApc(Apc);
        Status = STATUS_UNSUCCESSFUL;
    }
    ObDereferenceObject(Target);
    return Status;
}

NTSTATUS NtTestAlert(void)
{
    return KeTestAlertThread(UserMode) ? STATUS_ALERTED : STATUS_SUCCESS;
}

NTSTATUS NtAlertThread(HANDLE ThreadHandle)
{
    ETHREAD *Target;
    NTSTATUS Status = ObReferenceObjectByHandle(ThreadHandle, THREAD_ALERT, PsThreadType, UserMode,
                                                (void **)&Target, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    KeAlertThread(&Target->Tcb, UserMode);
    ObDereferenceObject(Target);
    return STATUS_SUCCESS;
}

// Resumes the current thread with Context (as left by KiUserApcDispatcher,
// or built by the caller). TestAlert also arms the next queued user APC.
NTSTATUS NtContinue(const CONTEXT *UserContext, BOOLEAN TestAlert)
{
    CONTEXT Context;
    NTSTATUS Status = MmCopyFromUser(&Context, UserContext, sizeof(Context));
    if (!NT_SUCCESS(Status))
        return Status;
    Status = KeContinue(PsGetCurrentThread()->SystemCallFrame, &Context);
    if (!NT_SUCCESS(Status))
        return Status;
    if (TestAlert)
        KeTestAlertThread(UserMode);
    return STATUS_SUCCESS;
}

// --- Termination of another thread -------------------------------------------

static void PspExitNormalRoutine(void *Context, void *Argument1, void *Argument2)
{
    PspExitThread((NTSTATUS)(uintptr_t)Context);
}

// Ends Thread (not the current one) through a normal kernel APC: it exits
// the next time it runs at PASSIVE_LEVEL outside a critical region, waits
// included. Returns false if it is already terminating.
bool PspTerminateThreadByApc(ETHREAD *Thread, NTSTATUS ExitStatus)
{
    KAPC *Apc = ExAllocatePoolWithTag(sizeof(KAPC), PSP_APC_TAG);
    if (!Apc)
        return false;
    KeInitializeApc(Apc, &Thread->Tcb, PspFreeApcKernelRoutine, PspFreeApc, PspExitNormalRoutine, KernelMode,
                    (void *)(uintptr_t)(uint32_t)ExitStatus);
    if (!KeInsertQueueApc(Apc, NULL, NULL, 2)) {
        PspFreeApc(Apc);
        return false;
    }
    return true;
}
