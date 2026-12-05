// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Process and thread manager (Ps): executive process and thread objects,
// user-mode process creation and termination.

#ifndef ONOOS_PS_H
#define ONOOS_PS_H

#include <onoos/ke.h>
#include <onoos/peb.h>
#include <onoos/ob.h>
#include <onoos/mm.h>

typedef struct EPROCESS {
    KPROCESS Pcb;                   // must stay first
    uint64_t UniqueProcessId;
    void *SectionBaseAddress;       // the executable image
    ONOOS_PEB *Peb;                 // user address
    NTSTATUS ExitStatus;
    volatile bool Exiting;
    bool AddressSpaceCreated;
    char ImageFileName[48];
    struct TOKEN *Token;            // primary access token (se/), referenced
    // App Sandbox (sb/, docs/APP-SANDBOX.md): NULL when not sandboxed.
    // Set at creation, never changed: children inherit it.
    struct SB_SANDBOX *Sandbox;     // referenced
    const uint8_t *SyscallFilter;   // Sandbox->SyscallFilter, read on every system call
} EPROCESS;

typedef struct ETHREAD {
    KTHREAD Tcb;                    // must stay first
    CLIENT_ID Cid;
    EPROCESS *Process;
    ONOOS_TEB *Teb;                 // user address
    uint64_t UserStart;             // first user RIP (ntdll!LdrInitializeThunk)
    uint64_t UserStack;             // first user RSP
    uint64_t UserArgument;          // first user RCX
    uint64_t UserStackBase;         // top of the user stack reservation
    uint64_t UserStackReserveBase;  // bottom of the user stack reservation
    KTRAP_FRAME *SystemCallFrame;   // frame of the system service in progress
    // Security (se/impersonate.c), guarded by SecurityLock.
    KSPIN_LOCK SecurityLock;
    struct TOKEN *ImpersonationToken;   // referenced, or NULL
    bool ImpersonationEffectiveOnly;
    // The level the thread acts at (the token's own level, or below it
    // for a dynamically tracked client), and whether ImpersonationToken is
    // a client's live token (dynamic tracking) rather than the thread's own.
    int ImpersonationLevel;             // SECURITY_IMPERSONATION_LEVEL
    bool ImpersonationDynamic;
    // Ports (lpc/alpc.c): the request this thread waits a reply for, under
    // the port lock.
    struct ALPC_MESSAGE *AlpcWaitMessage;
} ETHREAD;

static inline ETHREAD *PsGetCurrentThread(void)
{
    return (ETHREAD *)KeGetCurrentThread();
}

static inline EPROCESS *PsGetCurrentProcess(void)
{
    return (EPROCESS *)KeGetCurrentThread()->Process;
}

void PsInitialize(LOADER_BLOCK *Lb);
// Creates a user process from a system file (e.g. "ONOINIT.EXE") and starts
// its first thread. Process and thread are objects of type PsProcessType /
// PsThreadType; the caller holds one reference on each: wait on
// &Thread->Tcb (or &Process->Pcb), then PsDeleteProcess drops them.
NTSTATUS PsCreateUserProcess(const char *ImageName, EPROCESS **Process, ETHREAD **Thread);
// The same in an app sandbox (sb.h). Sandbox NULL: the creator's own
// sandbox, if it has one (a sandbox is never left).
struct SB_SANDBOX;
NTSTATUS PsCreateSandboxedProcess(const char *ImageName, struct SB_SANDBOX *Sandbox, EPROCESS **Process,
                                  ETHREAD **Thread);
NTSTATUS PsRunSandboxedProgram(const char *ImageName, struct SB_SANDBOX *Sandbox);
void PsDeleteProcess(EPROCESS *Process, ETHREAD *Thread);
NTSTATUS PsRunSystemPrograms(const char *ImageName, uint32_t Count, NTSTATUS *Statuses);
// A system program that runs beside the others (a service such as the
// LSA): started, then stopped (terminated if still running) and deleted.
NTSTATUS PsStartSystemProgram(const char *ImageName, EPROCESS **Process, ETHREAD **Thread);
NTSTATUS PsStopSystemProgram(EPROCESS *Process, ETHREAD *Thread);
// Starts onoinit and waits for it. Returns its exit status.
NTSTATUS PsRunInitialProcess(void);
NTSTATUS PsRunSystemProgram(const char *ImageName);

// System-call MSRs (ke/syscall.c), set once per processor before user mode.
void KiInitializeSystemCalls(void);

// New image section (see mm.h) for a system file such as "NTDLL.DLL".
NTSTATUS PsOpenSystemImageSection(const char *Name, SECTION **Section);

// Internal.
void PspInitializeSystemFiles(LOADER_BLOCK *Lb);
void PspInitializeCreate(void);
NTSTATUS PspReadSystemFile(const char *Name, const void **Data, uint64_t *Size);
void PspReleaseSystemFile(const void *Data);
bool PspNamesEqual(const char *A, const char *B);
NORETURN void PspExitThread(NTSTATUS ExitStatus);
bool PspTerminateThreadByApc(ETHREAD *Thread, NTSTATUS ExitStatus);

#endif
