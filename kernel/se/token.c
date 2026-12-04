// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Access tokens: well-known SIDs, the Token object type, token creation and
// duplication, the system token, and the start of the security reference
// monitor.
//
// Contents of a token follow the Microsoft Learn description of access
// tokens (user, groups with attributes, privileges, default owner, primary
// group, default DACL, integrity level, type and impersonation level,
// logon session, source). The system token is OnoOS's own choice: the
// local system account with every privilege, but the ones that change the
// system or bypass checks are disabled until a component enables them.

#include <onoos/se.h>
#include <onoos/ps.h>

#define TOKEN_TAG   POOL_TAG('S', 'e', 'T', 'k')
#define DACL_TAG    POOL_TAG('S', 'e', 'D', 'a')

OBJECT_TYPE *SeTokenObjectType;
TOKEN *SeSystemToken;

// --- Well-known SIDs --------------------------------------------------------

typedef struct {
    uint8_t Revision, Count;
    SID_IDENTIFIER_AUTHORITY Authority;
    uint32_t Sub[2];
} SEP_STATIC_SID;

#define SEP_SID1(Auth, A)    { SID_REVISION, 1, { { 0, 0, 0, 0, 0, Auth } }, { A, 0 } }
#define SEP_SID2(Auth, A, B) { SID_REVISION, 2, { { 0, 0, 0, 0, 0, Auth } }, { A, B } }

static SEP_STATIC_SID SepSids[] = {
    SEP_SID1(0, SECURITY_NULL_RID),                                     // S-1-0-0
    SEP_SID1(1, SECURITY_WORLD_RID),                                    // S-1-1-0
    SEP_SID1(2, SECURITY_LOCAL_RID),                                    // S-1-2-0
    SEP_SID1(3, SECURITY_CREATOR_OWNER_RID),                            // S-1-3-0
    SEP_SID1(3, SECURITY_CREATOR_GROUP_RID),                            // S-1-3-1
    SEP_SID1(3, SECURITY_CREATOR_OWNER_RIGHTS_RID),                     // S-1-3-4
    SEP_SID1(5, SECURITY_INTERACTIVE_RID),                              // S-1-5-4
    SEP_SID1(5, SECURITY_AUTHENTICATED_USER_RID),                       // S-1-5-11
    SEP_SID1(5, SECURITY_LOCAL_SYSTEM_RID),                             // S-1-5-18
    SEP_SID1(5, SECURITY_LOCAL_SERVICE_RID),                            // S-1-5-19
    SEP_SID1(5, SECURITY_NETWORK_SERVICE_RID),                          // S-1-5-20
    SEP_SID2(5, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS),  // S-1-5-32-544
    SEP_SID2(5, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS),   // S-1-5-32-545
    SEP_SID2(5, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_GUESTS),  // S-1-5-32-546
    SEP_SID1(16, SECURITY_MANDATORY_UNTRUSTED_RID),                     // S-1-16-0
    SEP_SID1(16, SECURITY_MANDATORY_LOW_RID),                           // S-1-16-4096
    SEP_SID1(16, SECURITY_MANDATORY_MEDIUM_RID),                        // S-1-16-8192
    SEP_SID1(16, SECURITY_MANDATORY_HIGH_RID),                          // S-1-16-12288
    SEP_SID1(16, SECURITY_MANDATORY_SYSTEM_RID),                        // S-1-16-16384
};

PSID SeNullSid = &SepSids[0], SeWorldSid = &SepSids[1], SeLocalSid = &SepSids[2];
PSID SeCreatorOwnerSid = &SepSids[3], SeCreatorGroupSid = &SepSids[4], SeOwnerRightsSid = &SepSids[5];
PSID SeInteractiveSid = &SepSids[6], SeAuthenticatedUsersSid = &SepSids[7], SeLocalSystemSid = &SepSids[8];
PSID SeLocalServiceSid = &SepSids[9], SeNetworkServiceSid = &SepSids[10];
PSID SeAliasAdminsSid = &SepSids[11], SeAliasUsersSid = &SepSids[12], SeAliasGuestsSid = &SepSids[13];
PSID SeUntrustedMandatorySid = &SepSids[14], SeLowMandatorySid = &SepSids[15];
PSID SeMediumMandatorySid = &SepSids[16], SeHighMandatorySid = &SepSids[17], SeSystemMandatorySid = &SepSids[18];

// --- LUIDs -------------------------------------------------------------------

// The first values are reserved for well-known logon sessions (0x3E4-0x3E7).
static volatile uint64_t SepNextLuid = 0x1000;

LUID SeAllocateLuid(void)
{
    uint64_t V = __atomic_fetch_add(&SepNextLuid, 1, __ATOMIC_RELAXED);
    LUID L = { (uint32_t)V, (int32_t)(V >> 32) };
    return L;
}

// --- Token objects ------------------------------------------------------------

static void TokenDelete(void *Object)
{
    TOKEN *Token = Object;
    if (Token->Storage)
        ExFreePoolWithTag(Token->Storage, TOKEN_TAG);
    if (Token->DefaultDacl)
        ExFreePoolWithTag(Token->DefaultDacl, DACL_TAG);
}

static bool IsIntegritySid(PSID Sid)
{
    static const SID_IDENTIFIER_AUTHORITY Mandatory = SECURITY_MANDATORY_LABEL_AUTHORITY;
    SID *S = Sid;
    return S->SubAuthorityCount == 1 && memcmp(&S->IdentifierAuthority, &Mandatory, sizeof(Mandatory)) == 0;
}

static NTSTATUS SetDefaultDacl(TOKEN *Token, const ACL *Dacl)
{
    ACL *Copy = NULL;
    if (Dacl) {
        if (!RtlValidAcl((ACL *)Dacl))
            return STATUS_INVALID_ACL;
        Copy = ExAllocatePoolWithTag(Dacl->AclSize, DACL_TAG);
        if (!Copy)
            return STATUS_INSUFFICIENT_RESOURCES;
        memcpy(Copy, Dacl, Dacl->AclSize);
    }
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    ACL *Previous = Token->DefaultDacl;
    Token->DefaultDacl = Copy;
    Token->ModifiedId = SeAllocateLuid();
    KeReleaseSpinLock(&Token->Lock, Old);
    if (Previous)
        ExFreePoolWithTag(Previous, DACL_TAG);
    return STATUS_SUCCESS;
}

NTSTATUS SepSetTokenDefaultDacl(TOKEN *Token, const ACL *Dacl)
{
    return SetDefaultDacl(Token, Dacl);
}

static int32_t FindSid(const SE_TOKEN_TEMPLATE *T, PSID Sid)
{
    if (RtlEqualSid(T->User, Sid))
        return 0;
    for (uint32_t i = 0; i < T->GroupCount; i++)
        if (RtlEqualSid(T->Groups[i].Sid, Sid))
            return (int32_t)i + 1;
    return -1;
}

NTSTATUS SepCreateToken(const SE_TOKEN_TEMPLATE *T, TOKEN **Result)
{
    if (!RtlValidSid(T->User) || T->GroupCount > 256 || T->PrivilegeCount > 256)
        return STATUS_INVALID_PARAMETER;
    uint32_t Count = 1 + T->GroupCount;
    uint32_t SidBytes = RtlLengthSid(T->User);
    uint32_t Integrity = UINT32_MAX;
    for (uint32_t i = 0; i < T->GroupCount; i++) {
        if (!RtlValidSid(T->Groups[i].Sid))
            return STATUS_INVALID_SID;
        if (T->Groups[i].Attributes & SE_GROUP_INTEGRITY) {
            if (!IsIntegritySid(T->Groups[i].Sid) || Integrity != UINT32_MAX)
                return STATUS_INVALID_PARAMETER;
            Integrity = i + 1;
        }
        SidBytes += (RtlLengthSid(T->Groups[i].Sid) + 3) & ~3u;
    }
    int32_t OwnerIndex = T->Owner ? FindSid(T, T->Owner) : 0;
    int32_t GroupIndex = T->PrimaryGroup ? FindSid(T, T->PrimaryGroup) : 0;
    if (OwnerIndex < 0)
        return STATUS_INVALID_OWNER;
    if (GroupIndex < 0)
        return STATUS_INVALID_PRIMARY_GROUP;

    TOKEN *Token;
    NTSTATUS Status = ObCreateObject(KernelMode, SeTokenObjectType, NULL, sizeof(TOKEN), (void **)&Token);
    if (!NT_SUCCESS(Status))
        return Status;
    memset(Token, 0, sizeof(*Token));

    size_t Size = Count * sizeof(SID_AND_ATTRIBUTES) + T->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES) + SidBytes + 8;
    uint8_t *Storage = ExAllocatePoolZero(Size, TOKEN_TAG);
    if (!Storage) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Token->Storage = Storage;
    Token->UserAndGroups = (SID_AND_ATTRIBUTES *)Storage;
    Token->Privileges = (LUID_AND_ATTRIBUTES *)(Storage + Count * sizeof(SID_AND_ATTRIBUTES));
    uint8_t *Sids = (uint8_t *)(Token->Privileges + T->PrivilegeCount);
    Sids = (uint8_t *)(((uintptr_t)Sids + 3) & ~(uintptr_t)3);

    for (uint32_t i = 0; i < Count; i++) {
        PSID Sid = i == 0 ? T->User : T->Groups[i - 1].Sid;
        uint32_t L = RtlLengthSid(Sid);
        memcpy(Sids, Sid, L);
        Token->UserAndGroups[i].Sid = Sids;
        Token->UserAndGroups[i].Attributes = i == 0 ? T->UserAttributes : T->Groups[i - 1].Attributes;
        Sids += (L + 3) & ~3u;
    }
    for (uint32_t i = 0; i < T->PrivilegeCount; i++)
        Token->Privileges[i] = T->Privileges[i];

    Token->UserAndGroupCount = Count;
    Token->PrivilegeCount = T->PrivilegeCount;
    Token->DefaultOwnerIndex = (uint32_t)OwnerIndex;
    Token->PrimaryGroupIndex = (uint32_t)GroupIndex;
    Token->IntegrityLevelIndex = Integrity;
    Token->TokenType = T->TokenType;
    Token->ImpersonationLevel = T->TokenType == TokenImpersonation ? T->ImpersonationLevel : SecurityAnonymous;
    Token->AuthenticationId = T->AuthenticationId;
    Token->SessionId = T->SessionId;
    Token->MandatoryPolicy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP | TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN;
    Token->ElevationType = TokenElevationTypeDefault;
    Token->TokenId = SeAllocateLuid();
    Token->ModifiedId = SeAllocateLuid();
    Token->Source.SourceIdentifier = SeAllocateLuid();
    for (int i = 0; i < TOKEN_SOURCE_LENGTH && T->SourceName && T->SourceName[i]; i++)
        Token->Source.SourceName[i] = T->SourceName[i];

    if (T->DefaultDacl && !NT_SUCCESS(Status = SetDefaultDacl(Token, T->DefaultDacl))) {
        ObDereferenceObject(Token);
        return Status;
    }
    *Result = Token;
    return STATUS_SUCCESS;
}

NTSTATUS SeDuplicateToken(TOKEN *Source, TOKEN_TYPE Type, SECURITY_IMPERSONATION_LEVEL Level, bool EffectiveOnly,
                          TOKEN **NewToken)
{
    // The group and privilege arrays never change size after creation, so
    // the snapshot buffer can be sized before taking the lock; the default
    // DACL can change, so its copy is retried until it fits.
    uint32_t Count = Source->UserAndGroupCount, PrivilegeCount = Source->PrivilegeCount;
    size_t Size = Count * (sizeof(SID_AND_ATTRIBUTES) + SECURITY_MAX_SID_SIZE) +
                  PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES);
    uint8_t *Snapshot = ExAllocatePoolZero(Size, TOKEN_TAG);
    if (!Snapshot)
        return STATUS_INSUFFICIENT_RESOURCES;
    SID_AND_ATTRIBUTES *Groups = (SID_AND_ATTRIBUTES *)Snapshot;
    uint8_t (*Sids)[SECURITY_MAX_SID_SIZE] = (void *)(Groups + Count);
    LUID_AND_ATTRIBUTES *Privileges = (LUID_AND_ATTRIBUTES *)(Sids + Count);
    ACL *Dacl = NULL;
    uint32_t DaclCapacity = 0;

    KIRQL Old;
    for (;;) {
        KeAcquireSpinLock(&Source->Lock, &Old);
        uint32_t Needed = Source->DefaultDacl ? Source->DefaultDacl->AclSize : 0;
        if (Needed <= DaclCapacity)
            break;
        KeReleaseSpinLock(&Source->Lock, Old);
        if (Dacl)
            ExFreePoolWithTag(Dacl, DACL_TAG);
        Dacl = ExAllocatePoolWithTag(Needed, DACL_TAG);
        if (!Dacl) {
            ExFreePoolWithTag(Snapshot, TOKEN_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        DaclCapacity = Needed;
    }

    SE_TOKEN_TEMPLATE T = { 0 };
    RtlCopySid(SECURITY_MAX_SID_SIZE, Sids[0], Source->UserAndGroups[0].Sid);
    T.User = Sids[0];
    T.UserAttributes = Source->UserAndGroups[0].Attributes;
    uint32_t G = 0;
    for (uint32_t i = 1; i < Count; i++) {
        uint32_t A = Source->UserAndGroups[i].Attributes;
        if (EffectiveOnly && !(A & (SE_GROUP_ENABLED | SE_GROUP_INTEGRITY | SE_GROUP_USE_FOR_DENY_ONLY)))
            continue;
        RtlCopySid(SECURITY_MAX_SID_SIZE, Sids[1 + G], Source->UserAndGroups[i].Sid);
        Groups[G].Sid = Sids[1 + G];
        Groups[G].Attributes = A;
        if (i == Source->DefaultOwnerIndex)
            T.Owner = Groups[G].Sid;
        if (i == Source->PrimaryGroupIndex)
            T.PrimaryGroup = Groups[G].Sid;
        G++;
    }
    T.GroupCount = G;
    T.Groups = Groups;
    for (uint32_t i = 0; i < PrivilegeCount; i++) {
        uint32_t A = Source->Privileges[i].Attributes;
        if ((A & SE_PRIVILEGE_REMOVED) || (EffectiveOnly && !(A & SE_PRIVILEGE_ENABLED)))
            continue;
        Privileges[T.PrivilegeCount++] = Source->Privileges[i];
    }
    T.Privileges = Privileges;
    if (Source->DefaultDacl) {
        memcpy(Dacl, Source->DefaultDacl, Source->DefaultDacl->AclSize);
        T.DefaultDacl = Dacl;
    }
    T.TokenType = Type;
    T.ImpersonationLevel = Level;
    T.AuthenticationId = Source->AuthenticationId;
    T.SessionId = Source->SessionId;
    char Name[TOKEN_SOURCE_LENGTH + 1] = { 0 };
    memcpy(Name, Source->Source.SourceName, TOKEN_SOURCE_LENGTH);
    T.SourceName = Name;
    uint32_t Policy = Source->MandatoryPolicy;
    TOKEN_ELEVATION_TYPE Elevation = Source->ElevationType;
    KeReleaseSpinLock(&Source->Lock, Old);

    // An owner or primary group that was dropped falls back to the user.
    TOKEN *Token;
    NTSTATUS Status = SepCreateToken(&T, &Token);
    ExFreePoolWithTag(Snapshot, TOKEN_TAG);
    if (Dacl)
        ExFreePoolWithTag(Dacl, DACL_TAG);
    if (!NT_SUCCESS(Status))
        return Status;
    Token->MandatoryPolicy = Policy;
    Token->ElevationType = Elevation;
    *NewToken = Token;
    return STATUS_SUCCESS;
}

bool SeTokenIsAdmin(TOKEN *Token)
{
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    bool Admin = false;
    for (uint32_t i = 1; i < Token->UserAndGroupCount && !Admin; i++)
        Admin = (Token->UserAndGroups[i].Attributes & SE_GROUP_ENABLED) &&
                RtlEqualSid(Token->UserAndGroups[i].Sid, SeAliasAdminsSid);
    KeReleaseSpinLock(&Token->Lock, Old);
    return Admin;
}

TOKEN *SeGetCurrentToken(void)
{
    KTHREAD *Thread = KeGetCurrentThread();
    KPROCESS *Process = Thread->Process;
    if (Process && Process != &KiSystemProcess && PsProcessType && ObGetObjectType(Process) == PsProcessType) {
        TOKEN *Token = ((EPROCESS *)Process)->Token;
        if (Token)
            return Token;
    }
    return SeSystemToken;
}

// --- The system token ----------------------------------------------------------

// Privileges that change the machine, read anything or bypass checks start
// disabled, even for the system account: a component enables what it needs
// (NtAdjustTokenPrivileges, RtlAdjustPrivilege) for the time it needs it.
static bool DisabledByDefault(uint32_t Privilege)
{
    switch (Privilege) {
    case SE_CREATE_TOKEN_PRIVILEGE:
    case SE_MACHINE_ACCOUNT_PRIVILEGE:
    case SE_SECURITY_PRIVILEGE:
    case SE_TAKE_OWNERSHIP_PRIVILEGE:
    case SE_LOAD_DRIVER_PRIVILEGE:
    case SE_SYSTEMTIME_PRIVILEGE:
    case SE_BACKUP_PRIVILEGE:
    case SE_RESTORE_PRIVILEGE:
    case SE_SHUTDOWN_PRIVILEGE:
    case SE_DEBUG_PRIVILEGE:
    case SE_SYSTEM_ENVIRONMENT_PRIVILEGE:
    case SE_REMOTE_SHUTDOWN_PRIVILEGE:
    case SE_UNDOCK_PRIVILEGE:
    case SE_SYNC_AGENT_PRIVILEGE:
    case SE_ENABLE_DELEGATION_PRIVILEGE:
    case SE_MANAGE_VOLUME_PRIVILEGE:
    case SE_TRUSTED_CREDMAN_ACCESS_PRIVILEGE:
    case SE_RELABEL_PRIVILEGE:
    case SE_TIME_ZONE_PRIVILEGE:
        return true;
    default:
        return false;
    }
}

static void CreateSystemToken(void)
{
    static const SID_AND_ATTRIBUTES Template[] = {
        { NULL, SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_OWNER },      // Administrators
        { NULL, SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },  // Everyone
        { NULL, SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },  // Authenticated Users
        { NULL, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED },                      // System integrity
    };
    SID_AND_ATTRIBUTES Groups[4];
    memcpy(Groups, Template, sizeof(Groups));
    Groups[0].Sid = SeAliasAdminsSid;
    Groups[1].Sid = SeWorldSid;
    Groups[2].Sid = SeAuthenticatedUsersSid;
    Groups[3].Sid = SeSystemMandatorySid;

    LUID_AND_ATTRIBUTES Privileges[SE_MAX_WELL_KNOWN_PRIVILEGE - SE_MIN_WELL_KNOWN_PRIVILEGE + 1];
    uint32_t N = 0;
    for (uint32_t p = SE_MIN_WELL_KNOWN_PRIVILEGE; p <= SE_MAX_WELL_KNOWN_PRIVILEGE; p++) {
        Privileges[N].Luid = SeLuid(p);
        Privileges[N].Attributes = DisabledByDefault(p) ? 0 : SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT;
        N++;
    }

    // Default DACL: SYSTEM full control, Administrators read and execute.
    uint8_t DaclBuffer[128];
    ACL *Dacl = (ACL *)DaclBuffer;
    RtlCreateAcl(Dacl, sizeof(DaclBuffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, SeLocalSystemSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_READ | GENERIC_EXECUTE | READ_CONTROL, SeAliasAdminsSid);

    SE_TOKEN_TEMPLATE T = { 0 };
    T.User = SeLocalSystemSid;
    T.GroupCount = 4;
    T.Groups = Groups;
    T.PrivilegeCount = N;
    T.Privileges = Privileges;
    T.Owner = SeAliasAdminsSid;
    T.PrimaryGroup = SeLocalSystemSid;
    T.DefaultDacl = Dacl;
    T.TokenType = TokenPrimary;
    T.AuthenticationId = (LUID)SYSTEM_LUID;
    T.SourceName = "*SYSTEM*";
    if (!NT_SUCCESS(SepCreateToken(&T, &SeSystemToken)))
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, 0, 10, 0, 0);
}

void ObpSecureNamespace(void);

void SeInitSystem(void)
{
    OBJECT_TYPE_INITIALIZER Init = { 0 };
    Init.GenericMapping = (GENERIC_MAPPING){ TOKEN_READ, TOKEN_WRITE, TOKEN_EXECUTE, TOKEN_ALL_ACCESS };
    Init.ValidAccessMask = TOKEN_ALL_ACCESS;
    Init.PoolTag = TOKEN_TAG;
    Init.WaitObjectOffset = -1;
    Init.SecurityRequired = true;
    Init.DeleteProcedure = TokenDelete;
    if (!NT_SUCCESS(ObCreateObjectType(u"Token", &Init, &SeTokenObjectType)))
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, 0, 11, 0, 0);

    CreateSystemToken();
    // The system token protects itself with its own default DACL.
    if (!NT_SUCCESS(ObAssignObjectSecurity(SeSystemToken, NULL, SeSystemToken, KernelMode)))
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, 0, 12, 0, 0);

    ObpSecureNamespace();
    KdPrint("se: security reference monitor ready (system token, %u privileges, integrity system)\n",
            SeSystemToken->PrivilegeCount);
}
