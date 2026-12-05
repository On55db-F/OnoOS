// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Impersonation: a thread may act with a client's identity by holding an
// impersonation token; access checks then use that token instead of the
// process's primary token. Rules from Microsoft Learn ("Impersonation
// Levels", "Client Impersonation", "SECURITY_IMPERSONATION_LEVEL",
// ImpersonateLoggedOnUser, SeImpersonatePrivilege):
//
//   - Anonymous and identification-level tokens may always be set on a
//     thread; they let a server ask who the client is, never act as it:
//     opening an object with one fails with STATUS_BAD_IMPERSONATION_LEVEL.
//   - An impersonation- or delegation-level token is used at that level
//     only if the caller holds SeImpersonatePrivilege, or the token's user
//     is the caller's own user. Otherwise the thread gets an
//     identification-level copy.
//   - A token above the caller's integrity level, or an unrestricted token
//     for a restricted caller, is likewise reduced to identification level
//     (OnoOS applies this even with SeImpersonatePrivilege).
//
// The thread's token lives in ETHREAD (ps.h) under its SecurityLock and is
// referenced; readers take their own reference under that lock, so a token
// replaced by another thread stays valid for them.

#include <onoos/se.h>
#include <onoos/ps.h>

// The current thread as an ETHREAD, or NULL for a system thread.
static ETHREAD *CurrentEThread(void)
{
    KTHREAD *Thread = KeGetCurrentThread();
    KPROCESS *Process = Thread->Process;
    if (Process && Process != &KiSystemProcess && PsProcessType && ObGetObjectType(Process) == PsProcessType)
        return (ETHREAD *)Thread;
    return NULL;
}

TOKEN *SeReferenceThreadToken(ETHREAD *Thread, bool *EffectiveOnly)
{
    KIRQL Old;
    KeAcquireSpinLock(&Thread->SecurityLock, &Old);
    TOKEN *Token = Thread->ImpersonationToken;
    if (Token)
        ObReferenceObject(Token);
    if (EffectiveOnly)
        *EffectiveOnly = Thread->ImpersonationEffectiveOnly;
    KeReleaseSpinLock(&Thread->SecurityLock, Old);
    return Token;
}

TOKEN *SeReferenceEffectiveTokenEx(bool *Impersonating, SECURITY_IMPERSONATION_LEVEL *Level)
{
    ETHREAD *Thread = CurrentEThread();
    TOKEN *Token = Thread ? SeReferenceThreadToken(Thread, NULL) : NULL;
    if (Impersonating)
        *Impersonating = Token != NULL;
    if (Token) {
        if (Level)
            *Level = Token->ImpersonationLevel;     // fixed at creation
        return Token;
    }
    if (Level)
        *Level = SecurityAnonymous;
    return SeReferencePrimaryToken();
}

TOKEN *SeReferenceEffectiveToken(void)
{
    return SeReferenceEffectiveTokenEx(NULL, NULL);
}

static bool SameUser(TOKEN *A, TOKEN *B)
{
    uint8_t Sid[SECURITY_MAX_SID_SIZE];
    KIRQL Old;
    KeAcquireSpinLock(&A->Lock, &Old);
    RtlCopySid(sizeof(Sid), Sid, A->UserAndGroups[0].Sid);
    KeReleaseSpinLock(&A->Lock, Old);
    KeAcquireSpinLock(&B->Lock, &Old);
    bool Same = RtlEqualSid(Sid, B->UserAndGroups[0].Sid);
    KeReleaseSpinLock(&B->Lock, Old);
    return Same;
}

// The level at which the caller (its primary token) may impersonate Token.
static SECURITY_IMPERSONATION_LEVEL AllowedLevel(TOKEN *Token, KPROCESSOR_MODE Mode)
{
    SECURITY_IMPERSONATION_LEVEL Level = Token->ImpersonationLevel;
    if (Mode == KernelMode || Level <= SecurityIdentification)
        return Level;
    TOKEN *Caller = SeReferencePrimaryToken();
    bool Ok = SePrivilegeEnabled(Caller, SeLuid(SE_IMPERSONATE_PRIVILEGE), UserMode) || SameUser(Caller, Token);
    if (Ok && SeTokenIntegrityLevel(Token) > SeTokenIntegrityLevel(Caller))
        Ok = false;
    if (Ok && SeTokenIsRestricted(Caller) && !SeTokenIsRestricted(Token))
        Ok = false;
    // An AppContainer never acts outside its own container.
    if (Ok && Caller->AppContainerSid &&
        (!Token->AppContainerSid || !RtlEqualSid(Caller->AppContainerSid, Token->AppContainerSid)))
        Ok = false;
    ObDereferenceObject(Caller);
    return Ok ? Level : SecurityIdentification;
}

// Prepares the token Thread will hold to impersonate Token: Token itself
// (referenced) or a copy at the level the caller is allowed. *New is NULL
// for Token == NULL (revert).
static NTSTATUS PrepareToken(TOKEN *Token, bool EffectiveOnly, KPROCESSOR_MODE Mode, TOKEN **New)
{
    *New = NULL;
    if (!Token)
        return STATUS_SUCCESS;
    if (Token->TokenType != TokenImpersonation)
        return STATUS_BAD_TOKEN_TYPE;
    SECURITY_IMPERSONATION_LEVEL Level = AllowedLevel(Token, Mode);
    if (Level == Token->ImpersonationLevel && !EffectiveOnly) {
        ObReferenceObject(Token);
        *New = Token;
        return STATUS_SUCCESS;
    }
    // A copy: at the reduced level, or without what is disabled.
    TOKEN *Copy;
    NTSTATUS Status = SeDuplicateToken(Token, TokenImpersonation, Level, EffectiveOnly, &Copy);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!NT_SUCCESS(Status = ObAssignObjectSecurity(Copy, NULL, Token, KernelMode))) {
        ObDereferenceObject(Copy);
        return Status;
    }
    *New = Copy;
    return STATUS_SUCCESS;
}

// Swaps Thread's impersonation token for New (whose reference it takes
// over). Returns the previous token, still referenced, and its flag.
static TOKEN *SwapToken(ETHREAD *Thread, TOKEN *New, bool EffectiveOnly, bool *PreviousEffectiveOnly)
{
    KIRQL Old;
    KeAcquireSpinLock(&Thread->SecurityLock, &Old);
    TOKEN *Previous = Thread->ImpersonationToken;
    if (PreviousEffectiveOnly)
        *PreviousEffectiveOnly = Thread->ImpersonationEffectiveOnly;
    Thread->ImpersonationToken = New;
    Thread->ImpersonationEffectiveOnly = New && EffectiveOnly;
    KeReleaseSpinLock(&Thread->SecurityLock, Old);
    return Previous;
}

NTSTATUS SeImpersonateClient(ETHREAD *Thread, TOKEN *Token, bool EffectiveOnly, KPROCESSOR_MODE Mode)
{
    TOKEN *New;
    NTSTATUS Status = PrepareToken(Token, EffectiveOnly, Mode, &New);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN *Previous = SwapToken(Thread, New, EffectiveOnly, NULL);
    if (Previous)
        ObDereferenceObject(Previous);
    return STATUS_SUCCESS;
}

// --- Scoped impersonation -------------------------------------------------------------

// SeBeginImpersonation on a given thread (self-tests).
NTSTATUS SepBeginImpersonationOn(SE_IMPERSONATION_SCOPE *Scope, ETHREAD *Thread, TOKEN *Client,
                                 KPROCESSOR_MODE Mode)
{
    memset(Scope, 0, sizeof(*Scope));
    if (!Thread)
        return STATUS_INVALID_PARAMETER;       // system threads never impersonate
    TOKEN *New;
    NTSTATUS Status = PrepareToken(Client, false, Mode, &New);
    if (!NT_SUCCESS(Status))
        return Status;
    Scope->Thread = Thread;
    Scope->Previous = SwapToken(Thread, New, false, &Scope->PreviousEffectiveOnly);
    Scope->Active = true;
    return STATUS_SUCCESS;
}

NTSTATUS SeBeginImpersonation(SE_IMPERSONATION_SCOPE *Scope, TOKEN *Client, KPROCESSOR_MODE Mode)
{
    return SepBeginImpersonationOn(Scope, CurrentEThread(), Client, Mode);
}

void SeEndImpersonation(SE_IMPERSONATION_SCOPE *Scope)
{
    if (!Scope->Active)
        return;
    Scope->Active = false;
    // Put back exactly what the thread had before the scope began.
    TOKEN *Client = SwapToken(Scope->Thread, Scope->Previous, Scope->PreviousEffectiveOnly, NULL);
    Scope->Previous = NULL;
    if (Client)
        ObDereferenceObject(Client);
}

void SeRevertThreadImpersonation(ETHREAD *Thread)
{
    TOKEN *Previous = SwapToken(Thread, NULL, false, NULL);
    if (Previous)
        ObDereferenceObject(Previous);
}

void SeReleaseThreadSecurity(ETHREAD *Thread)
{
    TOKEN *Token = Thread->ImpersonationToken;  // the thread is being deleted: no one else looks
    Thread->ImpersonationToken = NULL;
    if (Token)
        ObDereferenceObject(Token);
}
