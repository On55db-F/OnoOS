// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Impersonation services: NtSetInformationThread(ThreadImpersonationToken),
// NtImpersonateThread and NtImpersonateAnonymousToken, as documented on
// Microsoft Learn (ZwSetInformationThread, ImpersonateSelf/RevertToSelf,
// SetThreadToken, ImpersonateAnonymousToken, "Impersonation Levels").
// The rules about what a caller may impersonate are in impersonate.c.

#include "sep.h"

// A thread from a user handle.
static NTSTATUS ReferenceThread(HANDLE Handle, ACCESS_MASK Access, ETHREAD **Thread)
{
    return ObReferenceObjectByHandle(Handle, Access, PsThreadType, UserMode, (void **)Thread, NULL);
}

NTSTATUS NtSetInformationThread(HANDLE ThreadHandle, ULONG Class, void *Information, ULONG Length)
{
    if (Class != ThreadImpersonationToken)
        return STATUS_INVALID_INFO_CLASS;
    if (Length != sizeof(HANDLE))
        return STATUS_INFO_LENGTH_MISMATCH;
    HANDLE TokenHandle;
    NTSTATUS Status = MmCopyFromUser(&TokenHandle, Information, sizeof(TokenHandle));
    if (!NT_SUCCESS(Status))
        return Status;
    ETHREAD *Thread;
    if (!NT_SUCCESS(Status = ReferenceThread(ThreadHandle, THREAD_SET_THREAD_TOKEN, &Thread)))
        return Status;
    TOKEN *Token = NULL;
    if (TokenHandle && !NT_SUCCESS(Status = SepReferenceToken(TokenHandle, TOKEN_IMPERSONATE, &Token))) {
        ObDereferenceObject(Thread);
        return Status;
    }
    Status = SeImpersonateClient(Thread, Token, false, UserMode);     // NULL: stop impersonating
    if (Token)
        ObDereferenceObject(Token);
    ObDereferenceObject(Thread);
    return Status;
}

// The token a thread acts with: its impersonation token, else its
// process's primary token. Referenced.
static TOKEN *ReferenceThreadEffectiveToken(ETHREAD *Thread, bool *Impersonating)
{
    TOKEN *Token = SeReferenceThreadToken(Thread, NULL);
    *Impersonating = Token != NULL;
    if (!Token) {
        Token = Thread->Process->Token;
        ObReferenceObject(Token);
    }
    return Token;
}

NTSTATUS NtImpersonateThread(HANDLE ServerThreadHandle, HANDLE ClientThreadHandle,
                             SECURITY_QUALITY_OF_SERVICE *UserQos)
{
    SECURITY_QUALITY_OF_SERVICE Qos;
    NTSTATUS Status = MmCopyFromUser(&Qos, UserQos, sizeof(Qos));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Qos.ImpersonationLevel < SecurityAnonymous || Qos.ImpersonationLevel > SecurityDelegation)
        return STATUS_BAD_IMPERSONATION_LEVEL;
    ETHREAD *Server, *Client;
    if (!NT_SUCCESS(Status = ReferenceThread(ServerThreadHandle, THREAD_IMPERSONATE, &Server)))
        return Status;
    if (!NT_SUCCESS(Status = ReferenceThread(ClientThreadHandle, THREAD_DIRECT_IMPERSONATION, &Client))) {
        ObDereferenceObject(Server);
        return Status;
    }

    // The server gets a static copy of the client's token, never above the
    // level the client's own impersonation token allows.
    bool ClientImpersonates;
    TOKEN *Source = ReferenceThreadEffectiveToken(Client, &ClientImpersonates);
    SECURITY_IMPERSONATION_LEVEL Level = Qos.ImpersonationLevel;
    if (ClientImpersonates && Level > Source->ImpersonationLevel)
        Level = Source->ImpersonationLevel;
    TOKEN *Copy;
    Status = SeDuplicateToken(Source, TokenImpersonation, Level, Qos.EffectiveOnly != 0, &Copy);
    if (NT_SUCCESS(Status)) {
        Status = ObAssignObjectSecurity(Copy, NULL, Source, KernelMode);
        if (NT_SUCCESS(Status))
            Status = SeImpersonateClient(Server, Copy, false, UserMode);
        ObDereferenceObject(Copy);
    }
    ObDereferenceObject(Source);
    ObDereferenceObject(Client);
    ObDereferenceObject(Server);
    return Status;
}

NTSTATUS NtImpersonateAnonymousToken(HANDLE ThreadHandle)
{
    ETHREAD *Thread;
    NTSTATUS Status = ReferenceThread(ThreadHandle, THREAD_IMPERSONATE, &Thread);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN *Anonymous = SeReferenceAnonymousToken();
    Status = SeImpersonateClient(Thread, Anonymous, false, KernelMode);    // always allowed: it grants nothing
    ObDereferenceObject(Anonymous);
    ObDereferenceObject(Thread);
    return Status;
}
