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

TOKEN *SeReferenceThreadTokenEx(ETHREAD *Thread, SECURITY_IMPERSONATION_LEVEL *Level, bool *Dynamic)
{
    KIRQL Old;
    KeAcquireSpinLock(&Thread->SecurityLock, &Old);
    TOKEN *Token = Thread->ImpersonationToken;
    if (Token)
        ObReferenceObject(Token);
    if (Level)
        *Level = Token ? Thread->ImpersonationLevel : SecurityAnonymous;
    if (Dynamic)
        *Dynamic = Token && Thread->ImpersonationDynamic;
    KeReleaseSpinLock(&Thread->SecurityLock, Old);
    return Token;
}

TOKEN *SeReferenceEffectiveTokenEx(bool *Impersonating, SECURITY_IMPERSONATION_LEVEL *Level)
{
    ETHREAD *Thread = CurrentEThread();
    SECURITY_IMPERSONATION_LEVEL ThreadLevel;
    TOKEN *Token = Thread ? SeReferenceThreadTokenEx(Thread, &ThreadLevel, NULL) : NULL;
    if (Impersonating)
        *Impersonating = Token != NULL;
    if (Token) {
        if (Level)
            *Level = ThreadLevel;           // kept on the thread, not taken from the token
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

// The level, at most Level, at which the caller (its primary token) may
// impersonate Token.
static SECURITY_IMPERSONATION_LEVEL AllowedLevel(TOKEN *Token, SECURITY_IMPERSONATION_LEVEL Level,
                                                 KPROCESSOR_MODE Mode)
{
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
    SECURITY_IMPERSONATION_LEVEL Level = AllowedLevel(Token, Token->ImpersonationLevel, Mode);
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

// What a thread impersonates: the token (referenced), the level it acts
// at, and whether the token is a client's live one.
typedef struct {
    TOKEN *Token;
    SECURITY_IMPERSONATION_LEVEL Level;
    bool EffectiveOnly;
    bool Dynamic;
} SEP_THREAD_IMPERSONATION;

// Swaps Thread's impersonation state for *New (whose token reference it
// takes over); *New receives the previous state, its token still referenced.
static void SwapState(ETHREAD *Thread, SEP_THREAD_IMPERSONATION *New)
{
    SEP_THREAD_IMPERSONATION Previous;
    KIRQL Old;
    KeAcquireSpinLock(&Thread->SecurityLock, &Old);
    Previous.Token = Thread->ImpersonationToken;
    Previous.Level = Thread->ImpersonationLevel;
    Previous.EffectiveOnly = Thread->ImpersonationEffectiveOnly;
    Previous.Dynamic = Thread->ImpersonationDynamic;
    Thread->ImpersonationToken = New->Token;
    Thread->ImpersonationLevel = New->Token ? New->Level : SecurityAnonymous;
    Thread->ImpersonationEffectiveOnly = New->Token && New->EffectiveOnly;
    Thread->ImpersonationDynamic = New->Token && New->Dynamic;
    KeReleaseSpinLock(&Thread->SecurityLock, Old);
    *New = Previous;
}

// Swaps in a static token (its own level). Returns the previous token,
// still referenced, and its flag.
static TOKEN *SwapToken(ETHREAD *Thread, TOKEN *New, bool EffectiveOnly, bool *PreviousEffectiveOnly)
{
    SEP_THREAD_IMPERSONATION State = { New, New ? New->ImpersonationLevel : SecurityAnonymous, EffectiveOnly, false };
    SwapState(Thread, &State);
    if (PreviousEffectiveOnly)
        *PreviousEffectiveOnly = State.EffectiveOnly;
    return State.Token;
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
    SEP_THREAD_IMPERSONATION State = { New, New ? New->ImpersonationLevel : SecurityAnonymous, false, false };
    SwapState(Thread, &State);
    Scope->Thread = Thread;
    Scope->Previous = State.Token;
    Scope->PreviousEffectiveOnly = State.EffectiveOnly;
    Scope->PreviousLevel = State.Level;
    Scope->PreviousDynamic = State.Dynamic;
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
    SEP_THREAD_IMPERSONATION State = { Scope->Previous, Scope->PreviousLevel, Scope->PreviousEffectiveOnly,
                                       Scope->PreviousDynamic };
    SwapState(Scope->Thread, &State);
    Scope->Previous = NULL;
    if (State.Token)
        ObDereferenceObject(State.Token);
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

// --- Client security contexts ---------------------------------------------------------

// The token the client thread acts with now (referenced) and the highest
// level a server may get from it: the requested one, never above the
// level the client itself impersonates at.
static TOKEN *ClientEffectiveToken(ETHREAD *Client, SECURITY_IMPERSONATION_LEVEL *Level)
{
    SECURITY_IMPERSONATION_LEVEL ClientLevel;
    TOKEN *Token = SeReferenceThreadTokenEx(Client, &ClientLevel, NULL);
    if (Token) {
        if (ClientLevel < *Level)
            *Level = ClientLevel;
        return Token;
    }
    Token = Client->Process->Token;     // the thread references its process
    ObReferenceObject(Token);
    return Token;
}

NTSTATUS SeCreateClientSecurity(ETHREAD *ClientThread, const SECURITY_QUALITY_OF_SERVICE *Qos,
                                SE_CLIENT_CONTEXT *Context)
{
    memset(Context, 0, sizeof(*Context));
    if (Qos->ImpersonationLevel < SecurityAnonymous || Qos->ImpersonationLevel > SecurityDelegation ||
        Qos->ContextTrackingMode > SECURITY_DYNAMIC_TRACKING)
        return STATUS_BAD_IMPERSONATION_LEVEL;
    Context->Level = Qos->ImpersonationLevel;
    Context->EffectiveOnly = Qos->EffectiveOnly != 0;
    if (Context->Level == SecurityAnonymous) {
        // Nothing of the client's identity is passed on at all.
        Context->Token = SeReferenceAnonymousToken();
        return STATUS_SUCCESS;
    }
    if (Qos->ContextTrackingMode == SECURITY_DYNAMIC_TRACKING && !Context->EffectiveOnly) {
        ObReferenceObject(ClientThread);
        Context->ClientThread = ClientThread;
        Context->Dynamic = true;
        return STATUS_SUCCESS;
    }
    // Static: a copy now.
    SECURITY_IMPERSONATION_LEVEL Level = Context->Level;
    TOKEN *Source = ClientEffectiveToken(ClientThread, &Level), *Copy;
    NTSTATUS Status = SeDuplicateToken(Source, TokenImpersonation, Level, Context->EffectiveOnly, &Copy);
    if (NT_SUCCESS(Status)) {
        Status = ObAssignObjectSecurity(Copy, NULL, Source, KernelMode);
        if (NT_SUCCESS(Status))
            Context->Token = Copy;
        else
            ObDereferenceObject(Copy);
    }
    ObDereferenceObject(Source);
    return Status;
}

void SeDeleteClientSecurity(SE_CLIENT_CONTEXT *Context)
{
    if (Context->Token)
        ObDereferenceObject(Context->Token);
    if (Context->ClientThread)
        ObDereferenceObject(Context->ClientThread);
    memset(Context, 0, sizeof(*Context));
}

// The state a server thread takes on to impersonate the client now.
static NTSTATUS ClientState(SE_CLIENT_CONTEXT *Context, KPROCESSOR_MODE Mode, SEP_THREAD_IMPERSONATION *State)
{
    if (!Context->Dynamic) {
        if (!Context->Token)
            return STATUS_NO_TOKEN;
        State->Dynamic = false;
        State->EffectiveOnly = false;           // already a copy without what was disabled
        NTSTATUS Status = PrepareToken(Context->Token, false, Mode, &State->Token);
        if (NT_SUCCESS(Status))
            State->Level = State->Token->ImpersonationLevel;
        return Status;
    }
    SECURITY_IMPERSONATION_LEVEL Level = Context->Level;
    TOKEN *Live = ClientEffectiveToken(Context->ClientThread, &Level);
    State->Token = Live;                        // the client's own object, not a copy
    State->Level = AllowedLevel(Live, Level, Mode);
    State->EffectiveOnly = false;
    State->Dynamic = true;
    return STATUS_SUCCESS;
}

NTSTATUS SeImpersonateClientEx(SE_CLIENT_CONTEXT *Context, ETHREAD *Server, KPROCESSOR_MODE Mode)
{
    SEP_THREAD_IMPERSONATION State;
    NTSTATUS Status = ClientState(Context, Mode, &State);
    if (!NT_SUCCESS(Status))
        return Status;
    SwapState(Server, &State);
    if (State.Token)
        ObDereferenceObject(State.Token);
    return STATUS_SUCCESS;
}

NTSTATUS SepBeginClientImpersonationOn(SE_IMPERSONATION_SCOPE *Scope, ETHREAD *Thread, SE_CLIENT_CONTEXT *Context,
                                       KPROCESSOR_MODE Mode)
{
    memset(Scope, 0, sizeof(*Scope));
    if (!Thread)
        return STATUS_INVALID_PARAMETER;
    SEP_THREAD_IMPERSONATION State;
    NTSTATUS Status = ClientState(Context, Mode, &State);
    if (!NT_SUCCESS(Status))
        return Status;
    SwapState(Thread, &State);
    Scope->Thread = Thread;
    Scope->Previous = State.Token;
    Scope->PreviousEffectiveOnly = State.EffectiveOnly;
    Scope->PreviousLevel = State.Level;
    Scope->PreviousDynamic = State.Dynamic;
    Scope->Active = true;
    return STATUS_SUCCESS;
}

NTSTATUS SeBeginClientImpersonation(SE_IMPERSONATION_SCOPE *Scope, SE_CLIENT_CONTEXT *Context, KPROCESSOR_MODE Mode)
{
    return SepBeginClientImpersonationOn(Scope, CurrentEThread(), Context, Mode);
}
