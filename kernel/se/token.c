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
#include "sep.h"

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
    SEP_SID1(5, SECURITY_PRINCIPAL_SELF_RID),                           // S-1-5-10
    SEP_SID1(5, SECURITY_ANONYMOUS_LOGON_RID),                          // S-1-5-7
    SEP_SID1(5, SECURITY_RESTRICTED_CODE_RID),                          // S-1-5-12
    SEP_SID2(15, SECURITY_APP_PACKAGE_BASE_RID, SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE),            // S-1-15-2-1
    SEP_SID2(15, SECURITY_APP_PACKAGE_BASE_RID, SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE), // S-1-15-2-2
};

PSID SeNullSid = &SepSids[0], SeWorldSid = &SepSids[1], SeLocalSid = &SepSids[2];
PSID SeCreatorOwnerSid = &SepSids[3], SeCreatorGroupSid = &SepSids[4], SeOwnerRightsSid = &SepSids[5];
PSID SeInteractiveSid = &SepSids[6], SeAuthenticatedUsersSid = &SepSids[7], SeLocalSystemSid = &SepSids[8];
PSID SeLocalServiceSid = &SepSids[9], SeNetworkServiceSid = &SepSids[10];
PSID SeAliasAdminsSid = &SepSids[11], SeAliasUsersSid = &SepSids[12], SeAliasGuestsSid = &SepSids[13];
PSID SeUntrustedMandatorySid = &SepSids[14], SeLowMandatorySid = &SepSids[15];
PSID SeMediumMandatorySid = &SepSids[16], SeHighMandatorySid = &SepSids[17], SeSystemMandatorySid = &SepSids[18];
PSID SePrincipalSelfSid = &SepSids[19], SeAnonymousLogonSid = &SepSids[20], SeRestrictedCodeSid = &SepSids[21];
PSID SeAllAppPackagesSid = &SepSids[22], SeAllRestrictedAppPackagesSid = &SepSids[23];
static TOKEN *SepAnonymousToken;

// Guards the LinkedToken fields of every token.
static KSPIN_LOCK SepLinkLock;

typedef struct SEP_LOGON_SESSION SEP_LOGON_SESSION;
NTSTATUS SepReferenceLogonSession(LUID LogonId, SEP_LOGON_SESSION **Session);
void SepDereferenceLogonSession(SEP_LOGON_SESSION *Session);
void SepInitializeLogonSessions(void);
void SepInitializeAppContainers(void);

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
    // Break the link: a limited token releases its full token; a full token
    // being deleted has no limited token left that holds it, but a weak
    // pointer to it may remain in a token linked later.
    KIRQL Old;
    KeAcquireSpinLock(&SepLinkLock, &Old);
    TOKEN *Linked = Token->LinkedToken;
    bool Held = Token->LinkHeld;
    if (Linked && Linked->LinkedToken == Token) {
        Linked->LinkedToken = NULL;
        Linked->LinkHeld = false;
    }
    Token->LinkedToken = NULL;
    KeReleaseSpinLock(&SepLinkLock, Old);
    if (Linked && Held)
        ObDereferenceObject(Linked);
    SepDereferenceLogonSession(Token->LogonSession);
    SepReleaseClaims(Token->Claims);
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
    if (!RtlValidSid(T->User) || T->GroupCount > 256 || T->PrivilegeCount > 256 || T->RestrictedSidCount > 256)
        return STATUS_INVALID_PARAMETER;
    if (T->TokenType != TokenPrimary && T->TokenType != TokenImpersonation)
        return STATUS_BAD_TOKEN_TYPE;
    if (T->TokenType == TokenImpersonation &&
        (T->ImpersonationLevel < SecurityAnonymous || T->ImpersonationLevel > SecurityDelegation))
        return STATUS_BAD_IMPERSONATION_LEVEL;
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
    for (uint32_t i = 0; i < T->RestrictedSidCount; i++) {
        if (!RtlValidSid(T->RestrictedSids[i].Sid))
            return STATUS_INVALID_SID;
        SidBytes += (RtlLengthSid(T->RestrictedSids[i].Sid) + 3) & ~3u;
    }
    if (T->AppContainerSid) {
        if (!SeIsAppContainerSid(T->AppContainerSid) || T->CapabilityCount > SE_MAX_CAPABILITIES)
            return STATUS_INVALID_PARAMETER;
        SidBytes += (RtlLengthSid(T->AppContainerSid) + 3) & ~3u;
        for (uint32_t i = 0; i < T->CapabilityCount; i++) {
            if (!SeIsCapabilitySid(T->Capabilities[i].Sid))
                return STATUS_INVALID_SID;
            SidBytes += (RtlLengthSid(T->Capabilities[i].Sid) + 3) & ~3u;
        }
    } else if (T->CapabilityCount) {
        return STATUS_INVALID_PARAMETER;        // capabilities only make sense in an AppContainer
    }
    int32_t OwnerIndex = T->Owner ? FindSid(T, T->Owner) : 0;
    int32_t GroupIndex = T->PrimaryGroup ? FindSid(T, T->PrimaryGroup) : 0;
    if (OwnerIndex < 0)
        return STATUS_INVALID_OWNER;
    if (GroupIndex < 0)
        return STATUS_INVALID_PRIMARY_GROUP;

    SEP_LOGON_SESSION *Session;
    NTSTATUS Status = SepReferenceLogonSession(T->AuthenticationId, &Session);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN *Token;
    Status = ObCreateObject(KernelMode, SeTokenObjectType, NULL, sizeof(TOKEN), (void **)&Token);
    if (!NT_SUCCESS(Status)) {
        SepDereferenceLogonSession(Session);
        return Status;
    }
    memset(Token, 0, sizeof(*Token));
    Token->LogonSession = Session;              // released by TokenDelete from now on

    uint32_t Restricted = T->RestrictedSidCount;
    uint32_t Capabilities = T->AppContainerSid ? T->CapabilityCount : 0;
    size_t Size = (Count + Restricted + Capabilities) * sizeof(SID_AND_ATTRIBUTES) +
                  T->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES) + SidBytes + 8;
    uint8_t *Storage = ExAllocatePoolZero(Size, TOKEN_TAG);
    if (!Storage) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Token->Storage = Storage;
    Token->UserAndGroups = (SID_AND_ATTRIBUTES *)Storage;
    Token->RestrictedSids = Token->UserAndGroups + Count;
    Token->Capabilities = Token->RestrictedSids + Restricted;
    Token->Privileges = (LUID_AND_ATTRIBUTES *)(Token->Capabilities + Capabilities);
    uint8_t *Sids = (uint8_t *)(Token->Privileges + T->PrivilegeCount);
    Sids = (uint8_t *)(((uintptr_t)Sids + 3) & ~(uintptr_t)3);
    for (uint32_t i = 0; i < Restricted; i++) {
        uint32_t L = RtlLengthSid(T->RestrictedSids[i].Sid);
        memcpy(Sids, T->RestrictedSids[i].Sid, L);
        Token->RestrictedSids[i].Sid = Sids;
        Token->RestrictedSids[i].Attributes = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
        Sids += (L + 3) & ~3u;
    }
    Token->RestrictedSidCount = Restricted;
    if (T->AppContainerSid) {
        uint32_t L = RtlLengthSid(T->AppContainerSid);
        memcpy(Sids, T->AppContainerSid, L);
        Token->AppContainerSid = Sids;
        Sids += (L + 3) & ~3u;
        for (uint32_t i = 0; i < Capabilities; i++) {
            L = RtlLengthSid(T->Capabilities[i].Sid);
            memcpy(Sids, T->Capabilities[i].Sid, L);
            Token->Capabilities[i].Sid = Sids;
            Token->Capabilities[i].Attributes = SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
            Sids += (L + 3) & ~3u;
        }
        Token->CapabilityCount = Capabilities;
        Token->AppContainerNumber = T->AppContainerNumber;
    }
    Token->TokenFlags = T->TokenFlags;
    Token->OriginatingLogonSession = T->OriginatingLogonSession;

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
    if (T->HaveSource) {
        Token->Source = T->Source;
    } else {
        Token->Source.SourceIdentifier = SeAllocateLuid();
        for (int i = 0; i < TOKEN_SOURCE_LENGTH && T->SourceName && T->SourceName[i]; i++)
            Token->Source.SourceName[i] = T->SourceName[i];
    }

    if (T->DefaultDacl && !NT_SUCCESS(Status = SetDefaultDacl(Token, T->DefaultDacl))) {
        ObDereferenceObject(Token);
        return Status;
    }
    *Result = Token;
    return STATUS_SUCCESS;
}

// What NtFilterToken changes in a copy (SepCopyToken).
typedef struct {
    uint32_t Flags;                             // DISABLE_MAX_PRIVILEGE, SANDBOX_INERT, LUA_TOKEN, WRITE_RESTRICTED
    uint32_t DisableCount;
    const SID_AND_ATTRIBUTES *SidsToDisable;
    uint32_t DeleteCount;
    const LUID_AND_ATTRIBUTES *PrivilegesToDelete;
    uint32_t RestrictCount;
    const SID_AND_ATTRIBUTES *RestrictingSids;
    // SeCreateLowBoxToken: the AppContainer the copy runs in (NULL: none).
    PSID Package;
    uint32_t PackageNumber;
    uint32_t CapabilityCount;
    const SID_AND_ATTRIBUTES *Capabilities;
} SEP_FILTER;

static bool SidListed(const SID_AND_ATTRIBUTES *List, uint32_t Count, PSID Sid)
{
    for (uint32_t i = 0; i < Count; i++)
        if (RtlEqualSid(List[i].Sid, Sid))
            return true;
    return false;
}

// Privileges a LUA (limited administrator) token keeps: the ones a standard
// user holds (Microsoft Learn, "User Account Control" / "Privilege Constants").
static bool LuaPrivilege(uint32_t Value)
{
    return Value == SE_CHANGE_NOTIFY_PRIVILEGE || Value == SE_SHUTDOWN_PRIVILEGE || Value == SE_UNDOCK_PRIVILEGE ||
           Value == SE_INC_WORKING_SET_PRIVILEGE || Value == SE_TIME_ZONE_PRIVILEGE;
}

static bool KeepPrivilege(const SEP_FILTER *F, LUID_AND_ATTRIBUTES P)
{
    if (!F)
        return true;
    if ((F->Flags & DISABLE_MAX_PRIVILEGE) && !(P.Luid.HighPart == 0 && P.Luid.LowPart == SE_CHANGE_NOTIFY_PRIVILEGE))
        return false;
    if (((F->Flags & LUA_TOKEN) || F->Package) && !(P.Luid.HighPart == 0 && LuaPrivilege(P.Luid.LowPart)))
        return false;
    for (uint32_t i = 0; i < F->DeleteCount; i++)
        if (F->PrivilegesToDelete[i].Luid.LowPart == P.Luid.LowPart &&
            F->PrivilegesToDelete[i].Luid.HighPart == P.Luid.HighPart)
            return false;
    return true;
}

// A group made deny-only keeps only the attributes that describe it.
static uint32_t DenyOnly(uint32_t Attributes)
{
    return (Attributes & ~(SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_OWNER)) |
           SE_GROUP_USE_FOR_DENY_ONLY;
}

// Copies Source into a new token. EffectiveOnly drops disabled groups and
// privileges; Filter (may be NULL) applies NtFilterToken's changes.
static NTSTATUS SepCopyToken(TOKEN *Source, TOKEN_TYPE Type, SECURITY_IMPERSONATION_LEVEL Level, bool EffectiveOnly,
                             const SEP_FILTER *Filter, TOKEN **NewToken)
{
    // The group, restricted SID and privilege arrays never change size after
    // creation, so the snapshot buffer can be sized before taking the lock;
    // the default DACL can change, so its copy is retried until it fits.
    uint32_t Count = Source->UserAndGroupCount, PrivilegeCount = Source->PrivilegeCount;
    uint32_t SourceRestricted = Source->RestrictedSidCount;
    uint32_t MaxRestricted = SourceRestricted + (Filter ? Filter->RestrictCount : 0);
    uint32_t CapabilityCount = Source->CapabilityCount;     // fixed at creation, like the arrays above
    size_t Size = (Count + MaxRestricted + CapabilityCount + 1) * (sizeof(SID_AND_ATTRIBUTES) + SECURITY_MAX_SID_SIZE) +
                  PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES) + 8;
    uint8_t *Snapshot = ExAllocatePoolZero(Size, TOKEN_TAG);
    if (!Snapshot)
        return STATUS_INSUFFICIENT_RESOURCES;
    SID_AND_ATTRIBUTES *Groups = (SID_AND_ATTRIBUTES *)Snapshot;
    SID_AND_ATTRIBUTES *Restricted = Groups + Count;
    SID_AND_ATTRIBUTES *Caps = Restricted + MaxRestricted;
    uint8_t (*Sids)[SECURITY_MAX_SID_SIZE] = (void *)(Caps + CapabilityCount + 1);
    uint8_t (*RestrictedSids)[SECURITY_MAX_SID_SIZE] = Sids + Count;
    uint8_t (*CapSids)[SECURITY_MAX_SID_SIZE] = RestrictedSids + MaxRestricted;     // + 1: the package SID
    LUID_AND_ATTRIBUTES *Privileges = (LUID_AND_ATTRIBUTES *)(CapSids + CapabilityCount + 1);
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
    if (Filter && SidListed(Filter->SidsToDisable, Filter->DisableCount, T.User))
        T.UserAttributes |= SE_GROUP_USE_FOR_DENY_ONLY;
    uint32_t G = 0;
    for (uint32_t i = 1; i < Count; i++) {
        uint32_t A = Source->UserAndGroups[i].Attributes;
        if (EffectiveOnly && !(A & (SE_GROUP_ENABLED | SE_GROUP_INTEGRITY | SE_GROUP_USE_FOR_DENY_ONLY)))
            continue;
        PSID Sid = Source->UserAndGroups[i].Sid;
        if (Filter && (A & SE_GROUP_INTEGRITY) && Filter->Package) {
            // An AppContainer token never runs above low integrity.
            SID *Label = Sid;
            if (Label->SubAuthority[0] > SECURITY_MANDATORY_LOW_RID)
                Sid = SeLowMandatorySid;
        } else if (Filter && (A & SE_GROUP_INTEGRITY) && (Filter->Flags & LUA_TOKEN)) {
            // A limited token never runs above medium integrity.
            SID *Label = Sid;
            if (Label->SubAuthority[0] > SECURITY_MANDATORY_MEDIUM_RID)
                Sid = SeMediumMandatorySid;
        } else if (Filter && !(A & SE_GROUP_INTEGRITY)) {
            if (SidListed(Filter->SidsToDisable, Filter->DisableCount, Sid) ||
                ((Filter->Flags & LUA_TOKEN) && RtlEqualSid(Sid, SeAliasAdminsSid)))
                A = DenyOnly(A);
        }
        RtlCopySid(SECURITY_MAX_SID_SIZE, Sids[1 + G], Sid);
        Groups[G].Sid = Sids[1 + G];
        Groups[G].Attributes = A;
        if (i == Source->DefaultOwnerIndex && !(A & SE_GROUP_USE_FOR_DENY_ONLY))
            T.Owner = Groups[G].Sid;
        if (i == Source->PrimaryGroupIndex)
            T.PrimaryGroup = Groups[G].Sid;
        G++;
    }
    T.GroupCount = G;
    T.Groups = Groups;

    // Restricting SIDs: the source's; a filter adds its own, or, when the
    // source is already restricted, keeps only those in both lists.
    uint32_t R = 0;
    if (!Filter || !Filter->RestrictCount) {
        for (uint32_t i = 0; i < SourceRestricted; i++) {
            RtlCopySid(SECURITY_MAX_SID_SIZE, RestrictedSids[R], Source->RestrictedSids[i].Sid);
            Restricted[R].Sid = RestrictedSids[R];
            Restricted[R++].Attributes = Source->RestrictedSids[i].Attributes;
        }
    } else {
        for (uint32_t i = 0; i < Filter->RestrictCount; i++) {
            PSID Sid = Filter->RestrictingSids[i].Sid;
            if (SourceRestricted && !SidListed(Source->RestrictedSids, SourceRestricted, Sid))
                continue;
            if (SidListed(Restricted, R, Sid))
                continue;
            RtlCopySid(SECURITY_MAX_SID_SIZE, RestrictedSids[R], Sid);
            Restricted[R].Sid = RestrictedSids[R];
            Restricted[R++].Attributes = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
        }
        if (!R && SourceRestricted) {
            // Nothing in common: a restricted token that matches nothing.
            RtlCopySid(SECURITY_MAX_SID_SIZE, RestrictedSids[0], SeNullSid);
            Restricted[0].Sid = RestrictedSids[0];
            Restricted[R++].Attributes = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
        }
    }
    T.RestrictedSidCount = R;
    T.RestrictedSids = Restricted;

    for (uint32_t i = 0; i < PrivilegeCount; i++) {
        LUID_AND_ATTRIBUTES P = Source->Privileges[i];
        if ((P.Attributes & SE_PRIVILEGE_REMOVED) || (EffectiveOnly && !(P.Attributes & SE_PRIVILEGE_ENABLED)) ||
            !KeepPrivilege(Filter, P))
            continue;
        Privileges[T.PrivilegeCount++] = P;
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
    T.HaveSource = true;
    T.Source = Source->Source;
    T.OriginatingLogonSession = Source->OriginatingLogonSession;
    T.TokenFlags = Source->TokenFlags;
    if (Filter) {
        T.TokenFlags |= SEP_TOKEN_FILTERED;
        if (Filter->Flags & WRITE_RESTRICTED)
            T.TokenFlags |= SEP_TOKEN_WRITE_RESTRICTED;
        if (Filter->Flags & SANDBOX_INERT)
            T.TokenFlags |= SEP_TOKEN_SANDBOX_INERT;
        if (Filter->Flags & LUA_TOKEN)
            T.TokenFlags |= SEP_TOKEN_LUA;
    }
    if (Filter && Filter->Package) {
        T.AppContainerSid = Filter->Package;
        T.AppContainerNumber = Filter->PackageNumber;
        T.CapabilityCount = Filter->CapabilityCount;
        T.Capabilities = Filter->Capabilities;
        T.TokenFlags |= SEP_TOKEN_LOWBOX;
    } else if (Source->AppContainerSid) {
        // An AppContainer token stays in its container, whatever is copied.
        RtlCopySid(SECURITY_MAX_SID_SIZE, CapSids[CapabilityCount], Source->AppContainerSid);
        T.AppContainerSid = CapSids[CapabilityCount];
        T.AppContainerNumber = Source->AppContainerNumber;
        for (uint32_t i = 0; i < CapabilityCount; i++) {
            RtlCopySid(SECURITY_MAX_SID_SIZE, CapSids[i], Source->Capabilities[i].Sid);
            Caps[i].Sid = CapSids[i];
            Caps[i].Attributes = Source->Capabilities[i].Attributes;
        }
        T.CapabilityCount = CapabilityCount;
        T.Capabilities = Caps;
    }
    uint32_t Policy = Source->MandatoryPolicy;
    TOKEN_ELEVATION_TYPE Elevation = Source->ElevationType;
    SEP_CLAIMS *Claims = Source->Claims;            // shared, immutable
    SepReferenceClaims(Claims);
    KeReleaseSpinLock(&Source->Lock, Old);

    // An owner or primary group that was dropped falls back to the user.
    TOKEN *Token;
    NTSTATUS Status = SepCreateToken(&T, &Token);
    ExFreePoolWithTag(Snapshot, TOKEN_TAG);
    if (Dacl)
        ExFreePoolWithTag(Dacl, DACL_TAG);
    if (!NT_SUCCESS(Status)) {
        SepReleaseClaims(Claims);
        return Status;
    }
    Token->Claims = Claims;
    Token->MandatoryPolicy = Policy;
    Token->ElevationType = (Filter && (Filter->Flags & LUA_TOKEN)) ? TokenElevationTypeLimited : Elevation;
    *NewToken = Token;
    return STATUS_SUCCESS;
}

NTSTATUS SeDuplicateToken(TOKEN *Source, TOKEN_TYPE Type, SECURITY_IMPERSONATION_LEVEL Level, bool EffectiveOnly,
                          TOKEN **NewToken)
{
    return SepCopyToken(Source, Type, Level, EffectiveOnly, NULL, NewToken);
}

NTSTATUS SeFilterToken(TOKEN *Source, uint32_t Flags, uint32_t DisableCount, const SID_AND_ATTRIBUTES *SidsToDisable,
                       uint32_t DeleteCount, const LUID_AND_ATTRIBUTES *PrivilegesToDelete, uint32_t RestrictCount,
                       const SID_AND_ATTRIBUTES *RestrictingSids, TOKEN **NewToken)
{
    if (Flags & ~(DISABLE_MAX_PRIVILEGE | SANDBOX_INERT | LUA_TOKEN | WRITE_RESTRICTED))
        return STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0; i < DisableCount; i++)
        if (!RtlValidSid(SidsToDisable[i].Sid))
            return STATUS_INVALID_SID;
    for (uint32_t i = 0; i < RestrictCount; i++)
        if (!RtlValidSid(RestrictingSids[i].Sid))
            return STATUS_INVALID_SID;
    SEP_FILTER F = { .Flags = Flags, .DisableCount = DisableCount, .SidsToDisable = SidsToDisable,
                     .DeleteCount = DeleteCount, .PrivilegesToDelete = PrivilegesToDelete,
                     .RestrictCount = RestrictCount, .RestrictingSids = RestrictingSids };
    SECURITY_IMPERSONATION_LEVEL Level = Source->ImpersonationLevel;
    return SepCopyToken(Source, Source->TokenType, Level, false, &F, NewToken);
}

// SeCreateLowBoxToken's copy (se/appcontainer.c): arguments validated there.
NTSTATUS SepCopyLowBoxToken(TOKEN *Source, PSID Package, uint32_t Number, uint32_t CapabilityCount,
                            const SID_AND_ATTRIBUTES *Capabilities, TOKEN **NewToken)
{
    SEP_FILTER F = { 0 };
    F.Package = Package;
    F.PackageNumber = Number;
    F.CapabilityCount = CapabilityCount;
    F.Capabilities = Capabilities;
    return SepCopyToken(Source, Source->TokenType, Source->ImpersonationLevel, false, &F, NewToken);
}

bool SeTokenIsRestricted(TOKEN *Token)
{
    return Token->RestrictedSidCount != 0;
}

// Link lock held. Breaks T's link in both directions; the references to
// drop (outside the lock) are added to Drop.
static void UnlinkLocked(TOKEN *T, TOKEN **Drop, int *N)
{
    TOKEN *L = T->LinkedToken;
    if (!L)
        return;
    if (T->LinkHeld)
        Drop[(*N)++] = L;
    if (L->LinkedToken == T) {
        if (L->LinkHeld)
            Drop[(*N)++] = T;
        L->LinkedToken = NULL;
        L->LinkHeld = false;
    }
    T->LinkedToken = NULL;
    T->LinkHeld = false;
}

// Both token locks held.
static bool HasSid(const SID_AND_ATTRIBUTES *List, uint32_t Count, PSID Sid, bool SkipIntegrity)
{
    for (uint32_t i = 0; i < Count; i++)
        if (!(SkipIntegrity && (List[i].Attributes & SE_GROUP_INTEGRITY)) && RtlEqualSid(List[i].Sid, Sid))
            return true;
    return false;
}

static bool SubsetLocked(TOKEN *Small, TOKEN *Large)
{
    if (!RtlEqualSid(Small->UserAndGroups[0].Sid, Large->UserAndGroups[0].Sid))
        return false;
    // Groups: whatever Small can use (enabled, or able to be enabled) must
    // exist in Large; deny-only groups only take rights away.
    for (uint32_t i = 1; i < Small->UserAndGroupCount; i++) {
        uint32_t A = Small->UserAndGroups[i].Attributes;
        if ((A & SE_GROUP_INTEGRITY) || (A & SE_GROUP_USE_FOR_DENY_ONLY))
            continue;
        if (!HasSid(Large->UserAndGroups + 1, Large->UserAndGroupCount - 1, Small->UserAndGroups[i].Sid, true))
            return false;
    }
    for (uint32_t i = 0; i < Small->PrivilegeCount; i++) {
        if (Small->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED)
            continue;
        bool Found = false;
        for (uint32_t j = 0; j < Large->PrivilegeCount && !Found; j++)
            Found = !(Large->Privileges[j].Attributes & SE_PRIVILEGE_REMOVED) &&
                    Large->Privileges[j].Luid.LowPart == Small->Privileges[i].Luid.LowPart &&
                    Large->Privileges[j].Luid.HighPart == Small->Privileges[i].Luid.HighPart;
        if (!Found)
            return false;
    }
    uint32_t SmallRid = Small->IntegrityLevelIndex == UINT32_MAX
                            ? 0
                            : ((SID *)Small->UserAndGroups[Small->IntegrityLevelIndex].Sid)->SubAuthority[0];
    uint32_t LargeRid = Large->IntegrityLevelIndex == UINT32_MAX
                            ? 0
                            : ((SID *)Large->UserAndGroups[Large->IntegrityLevelIndex].Sid)->SubAuthority[0];
    if (SmallRid > LargeRid)
        return false;
    if (Large->AppContainerSid) {
        // Large is confined to a container: so must Small be, to the same
        // one, with no capability Large lacks.
        if (!Small->AppContainerSid || !RtlEqualSid(Small->AppContainerSid, Large->AppContainerSid))
            return false;
        for (uint32_t i = 0; i < Small->CapabilityCount; i++)
            if (!HasSid(Large->Capabilities, Large->CapabilityCount, Small->Capabilities[i].Sid, false))
                return false;
    }
    if (Large->RestrictedSidCount) {
        if (!Small->RestrictedSidCount)
            return false;
        for (uint32_t i = 0; i < Small->RestrictedSidCount; i++)
            if (!HasSid(Large->RestrictedSids, Large->RestrictedSidCount, Small->RestrictedSids[i].Sid, false))
                return false;
    }
    return true;
}

bool SeTokenIsSubset(TOKEN *Small, TOKEN *Large)
{
    if (Small == Large)
        return true;
    // Two token locks: always in address order.
    TOKEN *First = Small < Large ? Small : Large, *Second = Small < Large ? Large : Small;
    KIRQL Old1, Old2;
    KeAcquireSpinLock(&First->Lock, &Old1);
    KeAcquireSpinLock(&Second->Lock, &Old2);
    bool Subset = SubsetLocked(Small, Large);
    KeReleaseSpinLock(&Second->Lock, Old2);
    KeReleaseSpinLock(&First->Lock, Old1);
    return Subset;
}

NTSTATUS SeLinkTokens(TOKEN *Full, TOKEN *Limited)
{
    // Only a reduction of Full may be linked to it: otherwise a caller
    // could make TokenLinkedToken hand out a stronger token than the one it
    // was given. The reference goes one way only (limited -> full), so no
    // cycle can keep both alive.
    if (Full == Limited || !SeTokenIsSubset(Limited, Full))
        return STATUS_INVALID_PARAMETER;
    TOKEN *Drop[4];
    int N = 0;
    ObReferenceObject(Full);                    // held by the limited token
    KIRQL Old;
    KeAcquireSpinLock(&SepLinkLock, &Old);
    UnlinkLocked(Limited, Drop, &N);
    UnlinkLocked(Full, Drop, &N);
    Limited->LinkedToken = Full;
    Limited->LinkHeld = true;
    Full->LinkedToken = Limited;
    Full->LinkHeld = false;
    KeReleaseSpinLock(&SepLinkLock, Old);
    for (int i = 0; i < N; i++)
        ObDereferenceObject(Drop[i]);

    KeAcquireSpinLock(&Full->Lock, &Old);
    Full->ElevationType = TokenElevationTypeFull;
    KeReleaseSpinLock(&Full->Lock, Old);
    KeAcquireSpinLock(&Limited->Lock, &Old);
    Limited->ElevationType = TokenElevationTypeLimited;
    KeReleaseSpinLock(&Limited->Lock, Old);
    return STATUS_SUCCESS;
}

// True if Token is the limited half of a pair (its link points up).
bool SepTokenLinkPointsUp(TOKEN *Token)
{
    KIRQL Old;
    KeAcquireSpinLock(&SepLinkLock, &Old);
    bool Up = Token->LinkedToken && Token->LinkHeld;
    KeReleaseSpinLock(&SepLinkLock, Old);
    return Up;
}

TOKEN *SeReferenceLinkedToken(TOKEN *Token)
{
    KIRQL Old;
    KeAcquireSpinLock(&SepLinkLock, &Old);
    TOKEN *Linked = Token->LinkedToken;
    if (Linked && !ObReferenceObjectSafe(Linked))
        Linked = NULL;                          // being deleted
    KeReleaseSpinLock(&SepLinkLock, Old);
    return Linked;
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

TOKEN *SeReferencePrimaryToken(void)
{
    // A process's primary token never changes while the process lives, and
    // the current thread keeps its process alive.
    KTHREAD *Thread = KeGetCurrentThread();
    KPROCESS *Process = Thread->Process;
    TOKEN *Token = SeSystemToken;
    if (Process && Process != &KiSystemProcess && PsProcessType && ObGetObjectType(Process) == PsProcessType &&
        ((EPROCESS *)Process)->Token)
        Token = ((EPROCESS *)Process)->Token;
    ObReferenceObject(Token);
    return Token;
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

// The token of anonymous clients (NtImpersonateAnonymousToken): the
// ANONYMOUS LOGON user, Everyone as a deny-only group (OnoOS does not let
// anonymous clients in through Everyone ACEs), untrusted integrity, no
// privileges.
static void CreateAnonymousToken(void)
{
    SID_AND_ATTRIBUTES Groups[2] = {
        { SeWorldSid, SE_GROUP_USE_FOR_DENY_ONLY },
        { SeUntrustedMandatorySid, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED },
    };
    SE_TOKEN_TEMPLATE T = { 0 };
    T.User = SeAnonymousLogonSid;
    T.GroupCount = 2;
    T.Groups = Groups;
    T.TokenType = TokenImpersonation;
    T.ImpersonationLevel = SecurityImpersonation;
    T.AuthenticationId = (LUID)ANONYMOUS_LOGON_LUID;
    T.SourceName = "*ANON*";
    if (!NT_SUCCESS(SepCreateToken(&T, &SepAnonymousToken)) ||
        !NT_SUCCESS(ObAssignObjectSecurity(SepAnonymousToken, NULL, SeSystemToken, KernelMode)))
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, 0, 13, 0, 0);
}

TOKEN *SeReferenceAnonymousToken(void)
{
    ObReferenceObject(SepAnonymousToken);
    return SepAnonymousToken;
}

void SeInitSystem(void)
{
    KeInitializeSpinLock(&SepLinkLock);
    SepInitializeLogonSessions();
    SepInitializeAppContainers();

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

    CreateAnonymousToken();
    ObpSecureNamespace();
    KdPrint("se: security reference monitor ready (system token, %u privileges, integrity system)\n",
            SeSystemToken->PrivilegeCount);
}
