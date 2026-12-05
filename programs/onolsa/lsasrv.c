// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// ONOLSA.EXE: the LSA's process. The kernel starts it before onoinit, as
// SYSTEM; it serves the port \RPC Control\OnoLsa (lsaproto.h) until the
// system stops it. Single-threaded: one call at a time.

#include <onoos/cr.h>

#include "credstore.h"
#include "lsa.h"

static HANDLE LsapPort;

static void Print(const char *Format, ...)
{
    char Text[256];
    WCHAR Wide[256];
    va_list Args;
    va_start(Args, Format);
    int Length = _vsnprintf(Text, sizeof(Text) - 1, Format, Args);
    va_end(Args);
    if (Length < 0)
        Length = sizeof(Text) - 1;
    for (int i = 0; i < Length; i++)
        Wide[i] = (uint8_t)Text[i];
    UNICODE_STRING String = { (USHORT)(Length * 2), (USHORT)(Length * 2), 0, Wide };
    NtDisplayString(&String);
}

// --- Connections ----------------------------------------------------------------------------

#define LSA_MAX_CLIENTS 64

typedef struct {
    HANDLE Port;                  // server end of the connection
} LSA_CLIENT;

static LSA_CLIENT LsapClients[LSA_MAX_CLIENTS];

static void Accept(PORT_MESSAGE *Request)
{
    LSA_CLIENT *Free = NULL;
    for (int i = 0; i < LSA_MAX_CLIENTS && !Free; i++)
        if (!LsapClients[i].Port)
            Free = &LsapClients[i];
    PORT_MESSAGE Reply = *Request;
    Reply.DataLength = 0;
    Reply.TotalLength = sizeof(PORT_MESSAGE);
    HANDLE Port = NULL;
    // The context names the slot: it comes back with LPC_PORT_CLOSED.
    void *Context = Free ? (void *)(uintptr_t)(Free - LsapClients + 1) : NULL;
    NTSTATUS Status = NtAlpcAcceptConnectPort(&Port, LsapPort, 0, NULL, NULL, Context, &Reply, NULL, Free != NULL);
    if (NT_SUCCESS(Status) && Free && Port)
        Free->Port = Port;
}

static void Closed(LSA_API_MESSAGE *Notice)
{
    uintptr_t Slot;
    if (Notice->Header.DataLength != sizeof(Slot))
        return;
    memcpy(&Slot, &Notice->Call, sizeof(Slot));
    if (Slot >= 1 && Slot <= LSA_MAX_CLIENTS && LsapClients[Slot - 1].Port) {
        NtClose(LsapClients[Slot - 1].Port);
        LsapClients[Slot - 1].Port = NULL;
    }
}

// --- Who is calling --------------------------------------------------------------------------

// The client's token, at identification level (enough to look at it).
static NTSTATUS CallerToken(PORT_MESSAGE *Request, HANDLE *Token)
{
    *Token = NULL;
    NTSTATUS Status = NtAlpcImpersonateClientOfPort(LsapPort, Request, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, true, Token);
    HANDLE None = NULL;
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    return Status;
}

// True if Token holds SeTcbPrivilege (enabled or not).
static bool HoldsTcb(HANDLE Token)
{
    uint64_t Buffer[64];
    ULONG Length;
    if (!Token || !NT_SUCCESS(NtQueryInformationToken(Token, TokenPrivileges, Buffer, sizeof(Buffer), &Length)))
        return false;
    TOKEN_PRIVILEGES *P = (TOKEN_PRIVILEGES *)Buffer;
    for (ULONG i = 0; i < P->PrivilegeCount; i++)
        if (P->Privileges[i].Luid.LowPart == SE_TCB_PRIVILEGE && !P->Privileges[i].Luid.HighPart &&
            !(P->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED))
            return true;
    return false;
}

static uint32_t QueryU32(HANDLE Token, TOKEN_INFORMATION_CLASS Class)
{
    uint32_t Value = 0;
    ULONG Length;
    if (!NT_SUCCESS(NtQueryInformationToken(Token, Class, &Value, sizeof(Value), &Length)))
        return UINT32_MAX;
    return Value;
}

// --- Elevation (User Account Control) ---------------------------------------------------------

// Only a full medium-integrity identity may be offered more: a restricted,
// AppContainer or low-integrity caller is a sandbox, which must never get
// an administrator's token, even if the person would agree.
static bool MayAskForElevation(HANDLE Caller)
{
    uint64_t Buffer[32];
    ULONG Length;
    if (QueryU32(Caller, TokenIsAppContainer) != 0)
        return false;
    if (!NT_SUCCESS(NtQueryInformationToken(Caller, TokenRestrictedSids, Buffer, sizeof(Buffer), &Length)) ||
        ((TOKEN_GROUPS *)Buffer)->GroupCount)
        return false;
    if (!NT_SUCCESS(NtQueryInformationToken(Caller, TokenIntegrityLevel, Buffer, sizeof(Buffer), &Length)))
        return false;
    SID *Label = ((TOKEN_MANDATORY_LABEL *)Buffer)->Label.Sid;
    return Label->SubAuthorityCount && Label->SubAuthority[Label->SubAuthorityCount - 1] >= SECURITY_MANDATORY_MEDIUM_RID;
}

static NTSTATUS Prompt(LSA_API_MESSAGE *M, ONO_SECURE_PROMPT *P, uint32_t Kind, uint32_t TimeoutMs,
                       const char *Reason)
{
    memset(P, 0, sizeof(*P));
    P->Kind = Kind;
    P->TimeoutMs = TimeoutMs;
    for (size_t i = 0; Reason[i] && i + 1 < sizeof(P->Reason); i++)
        P->Reason[i] = Reason[i];
    NTSTATUS Status = LsaSecurePrompt(LsapPort, &M->Header, P);
    M->Flags = NT_SUCCESS(Status) ? P->Answer : 0;
    if (!NT_SUCCESS(Status))
        return Status;
    return P->Answer == ONO_PROMPT_ALLOWED ? STATUS_SUCCESS : STATUS_CANCELLED;
}

static NTSTATUS Elevate(LSA_API_MESSAGE *M, HANDLE Caller, HANDLE *Token)
{
    uint32_t Timeout = M->Flags;
    M->Flags = 0;                                 // no prompt (yet)
    M->Kind = 0;
    if (!MayAskForElevation(Caller))
        return STATUS_ACCESS_DENIED;
    TOKEN_STATISTICS Stats;
    ULONG Length;
    NTSTATUS Status = NtQueryInformationToken(Caller, TokenStatistics, &Stats, sizeof(Stats), &Length);
    if (!NT_SUCCESS(Status))
        return Status;
    uint32_t Type = QueryU32(Caller, TokenElevationType);
    if (Type == TokenElevationTypeFull || QueryU32(Caller, TokenElevation) == 1)
        return STATUS_INVALID_PARAMETER;          // already elevated: nothing to ask

    ONO_SECURE_PROMPT P;
    if (Type == TokenElevationTypeLimited) {
        // An administrator working with the limited token: consent.
        M->Kind = LSA_ELEVATE_CONSENT;
        if (NT_SUCCESS(Status = Prompt(M, &P, ONO_PROMPT_CONSENT, Timeout,
                                         "Run as administrator (User Account Control)")))
            Status = LsaElevatedToken(Stats.AuthenticationId, Token);
    } else {
        // Anyone else: an administrator must type their name and password.
        // The full token is that administrator's, from a session of its own.
        M->Kind = LSA_ELEVATE_CREDENTIALS;
        if (NT_SUCCESS(Status = Prompt(M, &P, ONO_PROMPT_CREDENTIALS, Timeout,
                                         "Run as an administrator (User Account Control)"))) {
            LSA_LOGON_RESULT R;
            Status = LsaLogonUser(P.UserName, LsaLogonInteractive, P.Password, P.PasswordLength, &R);
            if (NT_SUCCESS(Status)) {
                Status = LsaElevatedToken(R.LogonId, Token);
                if (Status == STATUS_NO_SUCH_LOGON_SESSION)
                    Status = STATUS_LOGON_FAILURE;  // not an administrator: as a wrong password
                NtClose(R.Token);
                LsaLogoff(R.LogonId);               // the session ends with the last of its tokens
            }
        }
    }
    CrZeroize(&P, sizeof(P));
    return Status;
}

// --- Calls -----------------------------------------------------------------------------------

static bool ValidStrings(LSA_API_MESSAGE *M)
{
    M->Account[LSA_MAX_ACCOUNT_NAME] = 0;
    return M->SecretLength <= LSA_MAX_SECRET && M->NewSecretLength <= LSA_MAX_SECRET;
}

static NTSTATUS RunCall(LSA_API_MESSAGE *M, HANDLE Caller, bool Trusted, HANDLE *Token);

// Handles one call; *Token is a handle to pass back with the reply.
static NTSTATUS Dispatch(LSA_API_MESSAGE *M, HANDLE *Token)
{
    *Token = NULL;
    if (M->Header.DataLength != LSA_API_DATA_LENGTH || !ValidStrings(M))
        return STATUS_INVALID_PARAMETER;
    HANDLE Caller = NULL;
    if (!NT_SUCCESS(CallerToken(&M->Header, &Caller)))
        Caller = NULL;
    bool Trusted = HoldsTcb(Caller);
    NTSTATUS Status = RunCall(M, Caller, Trusted, Token);
    if (Caller)
        NtClose(Caller);
    return Status;
}

static NTSTATUS RunCall(LSA_API_MESSAGE *M, HANDLE Caller, bool Trusted, HANDLE *Token)
{
    switch (M->Call) {
    case LsaCallAddAccount:
        if (!Trusted)
            return STATUS_PRIVILEGE_NOT_HELD;
        return LsaAddAccount(M->Account, M->Rid, (LSA_ACCOUNT_KIND)M->Kind, M->Secret, M->SecretLength);
    case LsaCallLogonUser: {
        if (!Trusted)
            return STATUS_PRIVILEGE_NOT_HELD;
        LSA_LOGON_RESULT R;
        NTSTATUS Status = LsaLogonUser(M->Account, (LSA_LOGON_TYPE)M->Kind, M->Secret, M->SecretLength, &R);
        if (NT_SUCCESS(Status)) {
            M->LogonId = R.LogonId;
            M->Flags = R.OwnsSession ? LSA_LOGON_OWNS_SESSION : 0;
            *Token = R.Token;
        }
        return Status;
    }
    case LsaCallLogoff:
        if (!Trusted)
            return STATUS_PRIVILEGE_NOT_HELD;
        return LsaLogoff(M->LogonId);
    case LsaCallSetPassword:
        if (!M->SecretLength && !Trusted)
            return STATUS_PRIVILEGE_NOT_HELD;
        return LsaSetPassword(M->Account, M->SecretLength ? M->Secret : NULL, M->SecretLength, M->NewSecret,
                              M->NewSecretLength);
    case LsaCallInjectFault:
        if (!Trusted)
            return STATUS_PRIVILEGE_NOT_HELD;
        LsapInjectFault((int)M->Flags, &M->LogonId);
        return STATUS_SUCCESS;
    case LsaCallElevate:
        if (!Caller)
            return STATUS_ACCESS_DENIED;
        return Elevate(M, Caller, Token);
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

static void Reply(LSA_API_MESSAGE *M, NTSTATUS Status, HANDLE Token)
{
    // Secrets never go back.
    CrZeroize(M->Secret, sizeof(M->Secret));
    CrZeroize(M->NewSecret, sizeof(M->NewSecret));
    M->Status = Status;
    ALPC_MESSAGE_HANDLE_ATTRIBUTES Attributes = {
        { ALPC_MESSAGE_HANDLE_ATTRIBUTE, Token ? ALPC_MESSAGE_HANDLE_ATTRIBUTE : 0 },
        { ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS, 0, Token, 0, 0 },
    };
    NtAlpcSendWaitReceivePort(LsapPort, 0, &M->Header, &Attributes.Header, NULL, NULL, NULL, NULL);
    if (Token)
        NtClose(Token);           // the client has its own handle now
}

// --- The port --------------------------------------------------------------------------------

// Owner SYSTEM; SYSTEM has full control, everyone may connect.
static NTSTATUS CreatePort(void)
{
    static SID System = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { SECURITY_LOCAL_SYSTEM_RID } };
    static SID World = { SID_REVISION, 1, SECURITY_WORLD_SID_AUTHORITY, { SECURITY_WORLD_RID } };
    uint64_t Buffer[16];
    ACL *Dacl = (ACL *)Buffer;
    RtlCreateAcl(Dacl, sizeof(Buffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, PORT_ALL_ACCESS, &System);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, PORT_CONNECT, &World);
    SECURITY_DESCRIPTOR Sd;
    RtlCreateSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Sd, &System, false);
    RtlSetDaclSecurityDescriptor(&Sd, true, Dacl, false);
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, LSA_PORT_NAME);
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, 0, NULL, &Sd);
    ALPC_PORT_ATTRIBUTES Attributes = { 0 };
    Attributes.MaxMessageLength = sizeof(LSA_API_MESSAGE);
    return NtAlpcCreatePort(&LsapPort, &Oa, &Attributes);
}

NTSTATUS NtProcessStartup(ONOOS_PEB *Peb)
{
    (void)Peb;
    if (!LsaCredentialSelfTest()) {
        Print("onolsa: credential store self-test failed\n");
        return STATUS_UNSUCCESSFUL;
    }
    NTSTATUS Status = CreatePort();
    if (!NT_SUCCESS(Status)) {
        Print("onolsa: cannot create %s (0x%08X)\n", "\\RPC Control\\OnoLsa", (unsigned)Status);
        return Status;
    }
    Print("onolsa: credential store ready (Argon2id, AES-256-GCM), listening on \\RPC Control\\OnoLsa\n");
    static LSA_API_MESSAGE M;
    for (;;) {
        SIZE_T Length = sizeof(M);
        Status = NtAlpcSendWaitReceivePort(LsapPort, 0, NULL, NULL, &M.Header, &Length, NULL, NULL);
        if (!NT_SUCCESS(Status)) {
            if (Status == STATUS_BUFFER_TOO_SMALL)
                continue;         // nothing this big is valid: it stays queued until its sender gives up
            Print("onolsa: receive failed (0x%08X)\n", (unsigned)Status);
            return Status;
        }
        switch (M.Header.Type) {
        case LPC_CONNECTION_REQUEST:
            Accept(&M.Header);
            break;
        case LPC_PORT_CLOSED:
            Closed(&M);
            break;
        case LPC_REQUEST: {
            HANDLE Token;
            NTSTATUS Result = Dispatch(&M, &Token);
            Reply(&M, Result, Token);
            break;
        }
        default:
            break;                // datagrams: nothing to do
        }
        CrZeroize(&M, sizeof(M));
    }
}
