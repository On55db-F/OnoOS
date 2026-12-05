// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Minimal LSA: accounts, logon sessions and token issuance (see lsa.h).
//
// The privileges that this needs (SeTcbPrivilege for logon sessions,
// SeCreateTokenPrivilege for NtCreateToken and TokenLinkedToken) are turned
// on only around the calls that need them, by scope guards that put back
// the previous state on every path. A logon in progress is also a scope
// guard: unless it is committed, its handles are closed and the session it
// made is ended, whatever the step that failed.

#include "lsa.h"

#define LSA_SOURCE_NAME "OnoLsa"

// A SID with room for the sub-authorities used here (same layout as SID).
typedef struct {
    uint8_t Revision;
    uint8_t SubAuthorityCount;
    SID_IDENTIFIER_AUTHORITY IdentifierAuthority;
    uint32_t SubAuthority[5];
} LSA_SID;

typedef enum { LsaKindUser, LsaKindAdministrator, LsaKindService } LSA_KIND;

typedef struct {
    char Name[LSA_MAX_ACCOUNT_NAME + 1];
    LSA_KIND Kind;
    uint32_t Rid;                 // service: S-1-5-Rid; others: S-1-5-21-0-0-0-Rid
    LUID Session;                 // service: its well-known logon session
} LSA_ACCOUNT;

static LSA_ACCOUNT LsapAccounts[LSA_MAX_ACCOUNTS] = {
    { "LocalService", LsaKindService, SECURITY_LOCAL_SERVICE_RID, LOCALSERVICE_LUID },
    { "NetworkService", LsaKindService, SECURITY_NETWORK_SERVICE_RID, NETWORKSERVICE_LUID },
};
static uint32_t LsapAccountCount = 2;
static LSA_VERIFY_CREDENTIALS *LsapVerifier;

// Self-tests: make a logon fail after a given step, and remember the
// session it abandoned, to show that nothing is left behind.
static int LsapFaultStep;
static LUID LsapAbandonedSession;

void LsapInjectFault(int Step, LUID *AbandonedSession)
{
    LsapFaultStep = Step;
    if (AbandonedSession)
        *AbandonedSession = LsapAbandonedSession;
}

static NTSTATUS Fault(int Step)
{
    return LsapFaultStep == Step ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
}

// --- Helpers ----------------------------------------------------------------------

static char Lower(char C)
{
    return C >= 'A' && C <= 'Z' ? (char)(C - 'A' + 'a') : C;
}

// Length of a valid account name (1..LSA_MAX_ACCOUNT_NAME printable ASCII
// characters, no spaces), or 0.
static size_t NameLength(const char *Name)
{
    if (!Name)
        return 0;
    size_t Length = 0;
    while (Name[Length]) {
        char C = Name[Length];
        if (C <= ' ' || C > '~' || ++Length > LSA_MAX_ACCOUNT_NAME)
            return 0;
    }
    return Length;
}

static bool SameName(const char *A, const char *B)
{
    for (; *A && *B; A++, B++)
        if (Lower(*A) != Lower(*B))
            return false;
    return *A == *B;
}

static LSA_ACCOUNT *FindAccount(const char *Name)
{
    for (uint32_t i = 0; i < LsapAccountCount; i++)
        if (SameName(LsapAccounts[i].Name, Name))
            return &LsapAccounts[i];
    return NULL;
}

static PSID MakeSid(LSA_SID *Sid, uint8_t Authority, uint8_t Count, uint32_t S0, uint32_t S1, uint32_t S2,
                    uint32_t S3, uint32_t S4)
{
    memset(Sid, 0, sizeof(*Sid));
    Sid->Revision = SID_REVISION;
    Sid->SubAuthorityCount = Count;
    Sid->IdentifierAuthority.Value[5] = Authority;
    uint32_t Subs[5] = { S0, S1, S2, S3, S4 };
    for (uint8_t i = 0; i < Count; i++)
        Sid->SubAuthority[i] = Subs[i];
    return (PSID)Sid;
}

static void AccountSid(const LSA_ACCOUNT *Account, LSA_SID *Sid)
{
    if (Account->Kind == LsaKindService)
        MakeSid(Sid, 5, 1, Account->Rid, 0, 0, 0, 0);
    else
        MakeSid(Sid, 5, 5, 21, 0, 0, 0, Account->Rid);      // a fixed machine domain for now
}

// --- Privilege scope guard ------------------------------------------------------------

typedef struct {
    ULONG Privilege;
    BOOLEAN WasEnabled;
    bool Active;
} LSA_PRIVILEGE_SCOPE;

static LSA_PRIVILEGE_SCOPE BeginPrivilege(ULONG Privilege, NTSTATUS *Status)
{
    LSA_PRIVILEGE_SCOPE Scope = { Privilege, false, false };
    *Status = RtlAdjustPrivilege(Privilege, true, false, &Scope.WasEnabled);
    Scope.Active = NT_SUCCESS(*Status);
    return Scope;
}

static void EndPrivilege(LSA_PRIVILEGE_SCOPE *Scope)
{
    BOOLEAN Ignored;
    if (Scope->Active && !Scope->WasEnabled)
        RtlAdjustPrivilege(Scope->Privilege, false, false, &Ignored);
    Scope->Active = false;
}

// Privilege enabled from here to the end of the enclosing block.
#define LSA_SCOPED_PRIVILEGE(Name, Privilege, Status) \
    LSA_PRIVILEGE_SCOPE Name __attribute__((cleanup(EndPrivilege))) = BeginPrivilege(Privilege, Status)

// --- Logon scope guard ------------------------------------------------------------------

typedef struct {
    LUID Session;
    bool OwnsSession;
    HANDLE Full;                  // full token of an administrator (held by the limited one once linked)
    HANDLE Token;
    bool Committed;
} LSA_PENDING_LOGON;

static void AbandonLogon(LSA_PENDING_LOGON *Logon)
{
    if (Logon->Full)
        NtClose(Logon->Full);
    Logon->Full = NULL;
    if (Logon->Committed)
        return;
    if (Logon->Token)
        NtClose(Logon->Token);
    Logon->Token = NULL;
    if (Logon->OwnsSession) {
        NTSTATUS Status;
        LSA_SCOPED_PRIVILEGE(Tcb, SE_TCB_PRIVILEGE, &Status);
        if (NT_SUCCESS(Status))
            NtDeleteLogonSession(&Logon->Session);   // gone with its last token, already closed
        LsapAbandonedSession = Logon->Session;
    }
    Logon->OwnsSession = false;
}

// --- Token construction ---------------------------------------------------------------

typedef struct {
    LSA_SID User, World, Local, Kind, Logon, Authenticated, Members, Admins, Integrity, System;
    struct { TOKEN_GROUPS Header; SID_AND_ATTRIBUTES More[8]; } Groups;
    struct { TOKEN_PRIVILEGES Header; LUID_AND_ATTRIBUTES More[24]; } Privileges;
    uint64_t Acl[32];
} LSA_TOKEN_PARTS;

#define GROUP_ON (SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT)

static void AddGroup(LSA_TOKEN_PARTS *P, PSID Sid, uint32_t Attributes)
{
    SID_AND_ATTRIBUTES *G = &P->Groups.Header.Groups[P->Groups.Header.GroupCount++];
    G->Sid = Sid;
    G->Attributes = Attributes;
}

static void AddPrivileges(LSA_TOKEN_PARTS *P, const uint8_t *List, size_t Count, uint32_t Attributes)
{
    for (size_t i = 0; i < Count; i++) {
        LUID_AND_ATTRIBUTES *L = &P->Privileges.Header.Privileges[P->Privileges.Header.PrivilegeCount++];
        L->Luid.LowPart = List[i];
        L->Luid.HighPart = 0;
        L->Attributes = Attributes;
    }
}

// Privileges, per Microsoft Learn "Privilege Constants" and the default
// user rights assignment. Those of a standard user are the ones a limited
// token keeps. SeAuditPrivilege is never given: OnoOS keeps no audit log.
static const uint8_t UserPrivileges[] = {
    SE_SHUTDOWN_PRIVILEGE, SE_UNDOCK_PRIVILEGE, SE_INC_WORKING_SET_PRIVILEGE, SE_TIME_ZONE_PRIVILEGE,
};
static const uint8_t AdminPrivileges[] = {
    SE_INCREASE_QUOTA_PRIVILEGE, SE_SECURITY_PRIVILEGE, SE_TAKE_OWNERSHIP_PRIVILEGE, SE_LOAD_DRIVER_PRIVILEGE,
    SE_SYSTEM_PROFILE_PRIVILEGE, SE_SYSTEMTIME_PRIVILEGE, SE_PROF_SINGLE_PROCESS_PRIVILEGE,
    SE_INC_BASE_PRIORITY_PRIVILEGE, SE_CREATE_PAGEFILE_PRIVILEGE, SE_BACKUP_PRIVILEGE, SE_RESTORE_PRIVILEGE,
    SE_DEBUG_PRIVILEGE, SE_SYSTEM_ENVIRONMENT_PRIVILEGE, SE_REMOTE_SHUTDOWN_PRIVILEGE, SE_MANAGE_VOLUME_PRIVILEGE,
    SE_CREATE_SYMBOLIC_LINK_PRIVILEGE,
};
static const uint8_t ServicePrivileges[] = {
    SE_ASSIGNPRIMARYTOKEN_PRIVILEGE, SE_INCREASE_QUOTA_PRIVILEGE, SE_SYSTEMTIME_PRIVILEGE, SE_SHUTDOWN_PRIVILEGE,
    SE_UNDOCK_PRIVILEGE, SE_INC_WORKING_SET_PRIVILEGE, SE_TIME_ZONE_PRIVILEGE,
};
static const uint8_t EnabledPrivileges[] = { SE_CHANGE_NOTIFY_PRIVILEGE };
static const uint8_t EnabledServerPrivileges[] = { SE_IMPERSONATE_PRIVILEGE, SE_CREATE_GLOBAL_PRIVILEGE };

#define COUNT(A) (sizeof(A) / sizeof((A)[0]))

// Creates the primary token of Account for the session; LogonSid is the
// logon SID's LUID. For an administrator, this is the full token.
static NTSTATUS CreateToken(const LSA_ACCOUNT *Account, LUID Session, LUID LogonSid, HANDLE *Token)
{
    static LSA_TOKEN_PARTS P;     // single-threaded; too large for a small stack frame
    memset(&P, 0, sizeof(P));
    AccountSid(Account, &P.User);
    bool Service = Account->Kind == LsaKindService, Admin = Account->Kind == LsaKindAdministrator;

    AddGroup(&P, MakeSid(&P.World, 1, 1, SECURITY_WORLD_RID, 0, 0, 0, 0), GROUP_ON);
    AddGroup(&P, MakeSid(&P.Local, 2, 1, SECURITY_LOCAL_RID, 0, 0, 0, 0), GROUP_ON);
    AddGroup(&P, MakeSid(&P.Kind, 5, 1, Service ? SECURITY_SERVICE_RID : SECURITY_INTERACTIVE_RID, 0, 0, 0, 0),
             GROUP_ON);
    AddGroup(&P, MakeSid(&P.Authenticated, 5, 1, SECURITY_AUTHENTICATED_USER_RID, 0, 0, 0, 0), GROUP_ON);
    AddGroup(&P, MakeSid(&P.Members, 5, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0, 0, 0), GROUP_ON);
    if (Admin)
        AddGroup(&P, MakeSid(&P.Admins, 5, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0),
                 GROUP_ON | SE_GROUP_OWNER);
    AddGroup(&P, MakeSid(&P.Logon, 5, 3, SECURITY_LOGON_IDS_RID, (uint32_t)LogonSid.HighPart, LogonSid.LowPart, 0, 0),
             GROUP_ON | SE_GROUP_LOGON_ID);
    uint32_t Integrity = Service ? SECURITY_MANDATORY_SYSTEM_RID
                       : Admin   ? SECURITY_MANDATORY_HIGH_RID
                                 : SECURITY_MANDATORY_MEDIUM_RID;
    AddGroup(&P, MakeSid(&P.Integrity, 16, 1, Integrity, 0, 0, 0, 0), SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED);

    uint32_t On = SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT;
    AddPrivileges(&P, EnabledPrivileges, COUNT(EnabledPrivileges), On);
    if (Service) {
        AddPrivileges(&P, ServicePrivileges, COUNT(ServicePrivileges), 0);
        AddPrivileges(&P, EnabledServerPrivileges, COUNT(EnabledServerPrivileges), On);
    } else {
        AddPrivileges(&P, UserPrivileges, COUNT(UserPrivileges), 0);
        if (Admin) {
            AddPrivileges(&P, AdminPrivileges, COUNT(AdminPrivileges), 0);
            AddPrivileges(&P, EnabledServerPrivileges, COUNT(EnabledServerPrivileges), On);
        }
    }

    // Default DACL: the user and SYSTEM have full access, the logon session
    // read and execute (as described for the default DACL of a logon).
    ACL *Dacl = (ACL *)P.Acl;
    NTSTATUS Status = RtlCreateAcl(Dacl, sizeof(P.Acl), ACL_REVISION);
    if (NT_SUCCESS(Status))
        Status = RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, &P.User);
    if (NT_SUCCESS(Status))
        Status = RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL,
                                        MakeSid(&P.System, 5, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0));
    if (NT_SUCCESS(Status))
        Status = RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_READ | GENERIC_EXECUTE, &P.Logon);
    if (!NT_SUCCESS(Status))
        return Status;

    TOKEN_USER User = { { &P.User, 0 } };
    TOKEN_OWNER Owner = { &P.User };
    TOKEN_PRIMARY_GROUP Group = { &P.User };
    TOKEN_DEFAULT_DACL DefaultDacl = { Dacl };
    TOKEN_SOURCE Source = { LSA_SOURCE_NAME, LogonSid };
    LARGE_INTEGER Expiration = { .QuadPart = INT64_MAX };
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, NULL);
    return NtCreateToken(Token, TOKEN_ALL_ACCESS, &Oa, TokenPrimary, &Session, &Expiration, &User,
                         &P.Groups.Header, &P.Privileges.Header, &Owner, &Group, &DefaultDacl, &Source);
}

// --- Public interface ---------------------------------------------------------------

void LsaSetCredentialVerifier(LSA_VERIFY_CREDENTIALS *Verifier)
{
    LsapVerifier = Verifier;
}

NTSTATUS LsaAddAccount(const char *Name, uint32_t Rid, LSA_ACCOUNT_KIND Kind)
{
    size_t Length = NameLength(Name);
    if (!Length || Rid < 1000 || (Kind != LsaAccountUser && Kind != LsaAccountAdministrator))
        return STATUS_INVALID_PARAMETER;
    if (FindAccount(Name))
        return STATUS_USER_EXISTS;
    for (uint32_t i = 0; i < LsapAccountCount; i++)
        if (LsapAccounts[i].Kind != LsaKindService && LsapAccounts[i].Rid == Rid)
            return STATUS_USER_EXISTS;
    if (LsapAccountCount >= LSA_MAX_ACCOUNTS)
        return STATUS_QUOTA_EXCEEDED;
    LSA_ACCOUNT *A = &LsapAccounts[LsapAccountCount];
    memset(A, 0, sizeof(*A));
    memcpy(A->Name, Name, Length);
    A->Kind = Kind == LsaAccountAdministrator ? LsaKindAdministrator : LsaKindUser;
    A->Rid = Rid;
    LsapAccountCount++;
    return STATUS_SUCCESS;
}

NTSTATUS LsaLogonUser(const char *Account, LSA_LOGON_TYPE Type, const void *Secret, size_t SecretLength,
                      LSA_LOGON_RESULT *Result)
{
    if (!Result)
        return STATUS_INVALID_PARAMETER;
    memset(Result, 0, sizeof(*Result));
    if (!NameLength(Account) || SecretLength > LSA_MAX_SECRET || (SecretLength && !Secret) ||
        (Type != LsaLogonInteractive && Type != LsaLogonService))
        return STATUS_INVALID_PARAMETER;

    // Who is it?
    const LSA_ACCOUNT *A = FindAccount(Account);
    if (!A)
        return STATUS_LOGON_FAILURE;
    if (A->Kind == LsaKindService) {
        // Services are started by the system, never logged on with a secret.
        if (Type != LsaLogonService)
            return STATUS_LOGON_TYPE_NOT_GRANTED;
        if (SecretLength)
            return STATUS_LOGON_FAILURE;
    } else {
        if (Type != LsaLogonInteractive)
            return STATUS_LOGON_TYPE_NOT_GRANTED;
        if (!LsapVerifier || !NT_SUCCESS(LsapVerifier(A->Name, A->Rid, Secret, SecretLength)))
            return STATUS_LOGON_FAILURE;
    }

    // The logon itself: undone on every failure.
    LSA_PENDING_LOGON Logon __attribute__((cleanup(AbandonLogon))) = { 0 };
    NTSTATUS Status;
    {
        LSA_SCOPED_PRIVILEGE(Tcb, SE_TCB_PRIVILEGE, &Status);
        if (!NT_SUCCESS(Status))
            return Status;
        if (A->Kind == LsaKindService) {
            Logon.Session = A->Session;
        } else {
            if (!NT_SUCCESS(Status = NtCreateLogonSession(&Logon.Session)))
                return Status;
            Logon.OwnsSession = true;
        }
    }
    LUID LogonSid;
    if (!NT_SUCCESS(Status = Fault(1)) || !NT_SUCCESS(Status = NtAllocateLocallyUniqueId(&LogonSid)))
        return Status;
    {
        LSA_SCOPED_PRIVILEGE(CreateTokenPrivilege, SE_CREATE_TOKEN_PRIVILEGE, &Status);
        if (!NT_SUCCESS(Status))
            return Status;
        if (A->Kind != LsaKindAdministrator) {
            Status = CreateToken(A, Logon.Session, LogonSid, &Logon.Token);
        } else {
            // User Account Control: the session runs with a limited copy;
            // the limited token holds the full one, which only the system
            // may obtain (TokenLinkedToken).
            if (NT_SUCCESS(Status = CreateToken(A, Logon.Session, LogonSid, &Logon.Full)) &&
                NT_SUCCESS(Status = NtFilterToken(Logon.Full, LUA_TOKEN, NULL, NULL, NULL, &Logon.Token))) {
                TOKEN_LINKED_TOKEN Link = { Logon.Token };
                Status = NtSetInformationToken(Logon.Full, TokenLinkedToken, &Link, sizeof(Link));
            }
        }
        if (NT_SUCCESS(Status))
            Status = Fault(2);
    }
    if (!NT_SUCCESS(Status))
        return Status;                          // AbandonLogon undoes what was done

    Result->LogonId = Logon.Session;
    Result->Token = Logon.Token;
    Result->OwnsSession = Logon.OwnsSession;
    Logon.Committed = true;
    return STATUS_SUCCESS;
}

NTSTATUS LsaLogoff(LSA_LOGON_RESULT *Result)
{
    if (!Result || !Result->Token)
        return STATUS_INVALID_PARAMETER;
    NtClose(Result->Token);
    Result->Token = NULL;
    NTSTATUS Status = STATUS_SUCCESS;
    if (Result->OwnsSession) {
        LSA_SCOPED_PRIVILEGE(Tcb, SE_TCB_PRIVILEGE, &Status);
        if (NT_SUCCESS(Status))
            Status = NtDeleteLogonSession(&Result->LogonId);
        Result->OwnsSession = false;
    }
    return Status;
}
