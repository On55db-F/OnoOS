// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Logon sessions: every token belongs to one (its AuthenticationId). As
// described on Microsoft Learn ("LUID", "Logon Sessions", "Well-known
// logon session LUIDs"), the system, local service, network service and
// anonymous sessions always exist; a logon creates a session and the
// tokens made for it. NtCreateToken only accepts an existing session.
//
// A session made by SeCreateLogonSession lives until SeDeleteLogonSession
// has been called and its last token is gone. Nothing is recorded about
// who logged on or when (no auditing, no telemetry).

#include <onoos/se.h>

#define LOGON_TAG POOL_TAG('S', 'e', 'L', 'g')

typedef struct SEP_LOGON_SESSION {
    struct SEP_LOGON_SESSION *Next;
    LUID LogonId;
    uint32_t TokenCount;        // tokens that refer to the session
    bool Permanent;             // a well-known session
    bool Deleted;               // SeDeleteLogonSession was called
} SEP_LOGON_SESSION;

// At most this many sessions made by SeCreateLogonSession exist at once,
// so that a caller cannot exhaust pool by creating sessions it never ends.
#define SEP_MAX_LOGON_SESSIONS 4096

static KSPIN_LOCK SepLogonLock;
static SEP_LOGON_SESSION *SepLogonSessions;
static uint32_t SepCreatedSessions;
static SEP_LOGON_SESSION SepWellKnownSessions[4];

static bool SameLuid(LUID A, LUID B)
{
    return A.LowPart == B.LowPart && A.HighPart == B.HighPart;
}

// Lock held.
static SEP_LOGON_SESSION *Find(LUID LogonId)
{
    for (SEP_LOGON_SESSION *S = SepLogonSessions; S; S = S->Next)
        if (SameLuid(S->LogonId, LogonId) && !(S->Deleted && S->TokenCount == 0))
            return S;
    return NULL;
}

// Lock held. Removes and frees S.
static void Unlink(SEP_LOGON_SESSION *S)
{
    for (SEP_LOGON_SESSION **P = &SepLogonSessions; *P; P = &(*P)->Next) {
        if (*P == S) {
            *P = S->Next;
            SepCreatedSessions--;
            break;
        }
    }
}

void SepInitializeLogonSessions(void)
{
    static const LUID WellKnown[4] = { SYSTEM_LUID, ANONYMOUS_LOGON_LUID, LOCALSERVICE_LUID, NETWORKSERVICE_LUID };
    KeInitializeSpinLock(&SepLogonLock);
    for (int i = 0; i < 4; i++) {
        SepWellKnownSessions[i].LogonId = WellKnown[i];
        SepWellKnownSessions[i].Permanent = true;
        SepWellKnownSessions[i].Next = SepLogonSessions;
        SepLogonSessions = &SepWellKnownSessions[i];
    }
}

// A new token refers to the session: STATUS_NO_SUCH_LOGON_SESSION if it
// does not exist (or is being deleted).
NTSTATUS SepReferenceLogonSession(LUID LogonId, SEP_LOGON_SESSION **Session)
{
    KIRQL Old;
    KeAcquireSpinLock(&SepLogonLock, &Old);
    SEP_LOGON_SESSION *S = Find(LogonId);
    if (S && S->Deleted)
        S = NULL;                               // no new token once deleted
    if (S)
        S->TokenCount++;
    KeReleaseSpinLock(&SepLogonLock, Old);
    *Session = S;
    return S ? STATUS_SUCCESS : STATUS_NO_SUCH_LOGON_SESSION;
}

void SepDereferenceLogonSession(SEP_LOGON_SESSION *S)
{
    if (!S)
        return;
    bool Free = false;
    KIRQL Old;
    KeAcquireSpinLock(&SepLogonLock, &Old);
    if (S->TokenCount == 0)
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, (uint64_t)S, 20, 0, 0);
    if (--S->TokenCount == 0 && S->Deleted && !S->Permanent) {
        Unlink(S);
        Free = true;
    }
    KeReleaseSpinLock(&SepLogonLock, Old);
    if (Free)
        ExFreePoolWithTag(S, LOGON_TAG);
}

NTSTATUS SeCreateLogonSession(LUID *LogonId)
{
    SEP_LOGON_SESSION *S = ExAllocatePoolZero(sizeof(*S), LOGON_TAG);
    if (!S)
        return STATUS_INSUFFICIENT_RESOURCES;
    S->LogonId = SeAllocateLuid();
    KIRQL Old;
    KeAcquireSpinLock(&SepLogonLock, &Old);
    if (SepCreatedSessions >= SEP_MAX_LOGON_SESSIONS) {
        KeReleaseSpinLock(&SepLogonLock, Old);
        ExFreePoolWithTag(S, LOGON_TAG);
        return STATUS_QUOTA_EXCEEDED;
    }
    SepCreatedSessions++;
    S->Next = SepLogonSessions;
    SepLogonSessions = S;
    KeReleaseSpinLock(&SepLogonLock, Old);
    *LogonId = S->LogonId;
    return STATUS_SUCCESS;
}

NTSTATUS SeDeleteLogonSession(LUID LogonId)
{
    bool Free = false;
    NTSTATUS Status = STATUS_SUCCESS;
    KIRQL Old;
    KeAcquireSpinLock(&SepLogonLock, &Old);
    SEP_LOGON_SESSION *S = Find(LogonId);
    if (!S || S->Deleted) {
        Status = STATUS_NO_SUCH_LOGON_SESSION;
    } else if (S->Permanent) {
        Status = STATUS_ACCESS_DENIED;
    } else {
        S->Deleted = true;
        if (S->TokenCount == 0) {
            Unlink(S);
            Free = true;
        }
    }
    KeReleaseSpinLock(&SepLogonLock, Old);
    if (Free)
        ExFreePoolWithTag(S, LOGON_TAG);
    return Status;
}

bool SeLogonSessionExists(LUID LogonId)
{
    KIRQL Old;
    KeAcquireSpinLock(&SepLogonLock, &Old);
    SEP_LOGON_SESSION *S = Find(LogonId);
    bool Exists = S && !S->Deleted;
    KeReleaseSpinLock(&SepLogonLock, Old);
    return Exists;
}

uint32_t SeLogonSessionTokenCount(LUID LogonId)
{
    KIRQL Old;
    KeAcquireSpinLock(&SepLogonLock, &Old);
    SEP_LOGON_SESSION *S = Find(LogonId);
    uint32_t Count = S ? S->TokenCount : 0;
    KeReleaseSpinLock(&SepLogonLock, Old);
    return Count;
}
