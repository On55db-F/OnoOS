// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// LSA client (lsaclient.h): one synchronous request per call; a logon's
// token arrives as the reply's handle attribute.

#include "lsaclient.h"

static size_t Length(const char *S)
{
    size_t N = 0;
    while (S && S[N])
        N++;
    return N;
}

static void Wipe(void *P, size_t N)
{
    volatile uint8_t *B = P;
    while (N--)
        *B++ = 0;
}

NTSTATUS LsaConnect(HANDLE *Port)
{
    static SID System = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { SECURITY_LOCAL_SYSTEM_RID } };
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, LSA_PORT_NAME);
    LARGE_INTEGER Pause = { .QuadPart = -100 * 10000LL };     // 100 ms
    NTSTATUS Status = STATUS_UNSUCCESSFUL;
    for (int Try = 0; Try < 100; Try++) {
        Status = NtAlpcConnectPort(Port, &Name, NULL, NULL, 0, &System, NULL, NULL, NULL, NULL, NULL);
        if (Status != STATUS_OBJECT_NAME_NOT_FOUND)
            break;
        NtDelayExecution(false, &Pause);                     // the LSA is still starting
    }
    return Status;
}

// Sends M (Call and arguments filled in) and waits for the reply; Token
// (optional) receives a handle the LSA returned.
static NTSTATUS Call(HANDLE Port, LSA_API_MESSAGE *M, HANDLE *Token)
{
    M->Header.DataLength = LSA_API_DATA_LENGTH;
    M->Header.TotalLength = sizeof(LSA_API_MESSAGE);
    ALPC_MESSAGE_HANDLE_ATTRIBUTES In = { { ALPC_MESSAGE_HANDLE_ATTRIBUTE, 0 }, { 0 } };
    SIZE_T Size = sizeof(*M);
    NTSTATUS Status = NtAlpcSendWaitReceivePort(Port, ALPC_MSGFLG_SYNC_REQUEST, &M->Header, NULL, &M->Header, &Size,
                                                &In.Header, NULL);
    Wipe(M->Secret, sizeof(M->Secret));
    Wipe(M->NewSecret, sizeof(M->NewSecret));
    HANDLE Received = (In.Header.ValidAttributes & ALPC_MESSAGE_HANDLE_ATTRIBUTE) ? In.Handle.Handle : NULL;
    if (NT_SUCCESS(Status))
        Status = M->Status;
    if (Token && NT_SUCCESS(Status))
        *Token = Received;
    else if (Received)
        NtClose(Received);
    return Status;
}

static NTSTATUS SetAccount(LSA_API_MESSAGE *M, const char *Name)
{
    size_t N = Length(Name);
    if (!N || N > LSA_MAX_ACCOUNT_NAME)
        return STATUS_INVALID_PARAMETER;
    memcpy(M->Account, Name, N);
    return STATUS_SUCCESS;
}

static NTSTATUS SetSecret(uint8_t *Field, uint32_t *FieldLength, const void *Secret, size_t SecretLength)
{
    if (SecretLength > LSA_MAX_SECRET || (SecretLength && !Secret))
        return STATUS_INVALID_PARAMETER;
    memcpy(Field, Secret, SecretLength);
    *FieldLength = (uint32_t)SecretLength;
    return STATUS_SUCCESS;
}

NTSTATUS LsaAddAccount(HANDLE Port, const char *Name, uint32_t Rid, LSA_ACCOUNT_KIND Kind, const char *Password)
{
    LSA_API_MESSAGE M = { .Call = LsaCallAddAccount, .Kind = Kind, .Rid = Rid };
    NTSTATUS Status = SetAccount(&M, Name);
    if (NT_SUCCESS(Status))
        Status = SetSecret(M.Secret, &M.SecretLength, Password, Length(Password));
    if (NT_SUCCESS(Status))
        Status = Call(Port, &M, NULL);
    Wipe(&M, sizeof(M));
    return Status;
}

NTSTATUS LsaLogonUser(HANDLE Port, const char *Account, LSA_LOGON_TYPE Type, const void *Secret,
                      size_t SecretLength, LSA_LOGON_RESULT *Result)
{
    memset(Result, 0, sizeof(*Result));
    LSA_API_MESSAGE M = { .Call = LsaCallLogonUser, .Kind = Type };
    NTSTATUS Status = SetAccount(&M, Account);
    if (NT_SUCCESS(Status))
        Status = SetSecret(M.Secret, &M.SecretLength, Secret, SecretLength);
    HANDLE Token = NULL;
    if (NT_SUCCESS(Status))
        Status = Call(Port, &M, &Token);
    if (NT_SUCCESS(Status)) {
        if (!Token)
            return STATUS_UNSUCCESSFUL;
        Result->LogonId = M.LogonId;
        Result->Token = Token;
        Result->OwnsSession = M.Flags & LSA_LOGON_OWNS_SESSION;
    }
    Wipe(&M, sizeof(M));
    return Status;
}

NTSTATUS LsaLogoff(HANDLE Port, LSA_LOGON_RESULT *Result)
{
    if (!Result->Token)
        return STATUS_INVALID_PARAMETER;
    NtClose(Result->Token);
    Result->Token = NULL;
    if (!Result->OwnsSession)
        return STATUS_SUCCESS;
    Result->OwnsSession = false;
    LSA_API_MESSAGE M = { .Call = LsaCallLogoff, .LogonId = Result->LogonId };
    return Call(Port, &M, NULL);
}

NTSTATUS LsaSetPassword(HANDLE Port, const char *Account, const char *Current, const char *New)
{
    LSA_API_MESSAGE M = { .Call = LsaCallSetPassword };
    NTSTATUS Status = SetAccount(&M, Account);
    if (NT_SUCCESS(Status))
        Status = SetSecret(M.Secret, &M.SecretLength, Current, Length(Current));
    if (NT_SUCCESS(Status))
        Status = SetSecret(M.NewSecret, &M.NewSecretLength, New, Length(New));
    if (NT_SUCCESS(Status))
        Status = Call(Port, &M, NULL);
    Wipe(&M, sizeof(M));
    return Status;
}

NTSTATUS LsaInjectFault(HANDLE Port, int Step, LUID *AbandonedSession)
{
    LSA_API_MESSAGE M = { .Call = LsaCallInjectFault, .Flags = (uint32_t)Step };
    NTSTATUS Status = Call(Port, &M, NULL);
    if (AbandonedSession)
        *AbandonedSession = M.LogonId;
    return Status;
}

NTSTATUS LsaElevate(HANDLE Port, uint32_t TimeoutMs, uint32_t *How, uint32_t *Answer, HANDLE *Token)
{
    LSA_API_MESSAGE M = { .Call = LsaCallElevate, .Flags = TimeoutMs };
    *Token = NULL;
    NTSTATUS Status = Call(Port, &M, Token);
    *How = M.Kind;
    *Answer = M.Flags;
    return Status;
}
