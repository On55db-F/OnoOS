// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot self-tests for the security reference monitor: SIDs, privileges,
// the access check (allow, deny, order, owner rights, NULL and empty DACLs,
// MAXIMUM_ALLOWED, generic mapping, integrity levels), inheritance, token
// duplication, and access checks wired into the object manager.

#include <onoos/se.h>
#include <onoos/ex.h>

void KiSelfTestCheck(bool Ok, const char *What);
#define Check KiSelfTestCheck

static const GENERIC_MAPPING EventMapping = {
    STANDARD_RIGHTS_READ | EVENT_QUERY_STATE, STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE,
    STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE, EVENT_ALL_ACCESS,
};

// S-1-5-21-1-2-3-1001: a local user for the tests.
static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[5]; } TestUser = {
    SID_REVISION, 5, SECURITY_NT_AUTHORITY, { 21, 1, 2, 3, 1001 }
};

static TOKEN *MakeUserToken(PSID Integrity)
{
    SID_AND_ATTRIBUTES Groups[] = {
        { SeAliasUsersSid, SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },
        { SeWorldSid, SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },
        { SeAliasGuestsSid, SE_GROUP_USE_FOR_DENY_ONLY },
        { Integrity, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED },
    };
    LUID_AND_ATTRIBUTES Privileges[] = {
        { { SE_CHANGE_NOTIFY_PRIVILEGE, 0 }, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT },
        { { SE_SHUTDOWN_PRIVILEGE, 0 }, 0 },
    };
    uint8_t DaclBuffer[64];
    ACL *Dacl = (ACL *)DaclBuffer;
    RtlCreateAcl(Dacl, sizeof(DaclBuffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, &TestUser);
    SE_TOKEN_TEMPLATE T = { 0 };
    T.User = &TestUser;
    T.GroupCount = 4;
    T.Groups = Groups;
    T.PrivilegeCount = 2;
    T.Privileges = Privileges;
    T.DefaultDacl = Dacl;
    T.TokenType = TokenPrimary;
    T.AuthenticationId = SeAllocateLuid();
    T.SourceName = "OnoTest";
    TOKEN *Token = NULL;
    Check(NT_SUCCESS(SepCreateToken(&T, &Token)), "se: create a user token");
    return Token;
}

// A counted descriptor from parts. Dacl == (ACL *)-1: no DACL at all.
static PSECURITY_DESCRIPTOR MakeSd(PSID Owner, ACL *Dacl, ACL *Sacl)
{
    SECURITY_DESCRIPTOR Abs;
    RtlCreateSecurityDescriptor(&Abs, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Abs, Owner, false);
    RtlSetGroupSecurityDescriptor(&Abs, SeLocalSystemSid, false);
    if (Dacl != (ACL *)-1)
        RtlSetDaclSecurityDescriptor(&Abs, true, Dacl, false);
    if (Sacl)
        RtlSetSaclSecurityDescriptor(&Abs, true, Sacl, false);
    PSECURITY_DESCRIPTOR Sd = NULL;
    if (!NT_SUCCESS(SepMakeCountedDescriptor(&Abs, &Sd)))
        Check(false, "se: build a security descriptor");
    return Sd;
}

static ACCESS_MASK Granted;
static NTSTATUS Result;

static bool Allowed(PSECURITY_DESCRIPTOR Sd, TOKEN *Token, ACCESS_MASK Desired)
{
    return SeAccessCheck(Sd, Token, Desired, 0, &EventMapping, UserMode, &Granted, &Result, NULL);
}

static ACL *NewAcl(uint8_t *Buffer, uint32_t Size)
{
    RtlCreateAcl((ACL *)Buffer, Size, ACL_REVISION);
    return (ACL *)Buffer;
}

static void TestAccessCheck(TOKEN *User, TOKEN *Low)
{
    uint8_t B1[128], B2[128];

    // Users may read, Administrators everything.
    ACL *Dacl = NewAcl(B1, sizeof(B1));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_READ | SYNCHRONIZE, SeAliasUsersSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, SeAliasAdminsSid);
    Check(RtlValidAcl(Dacl) && Dacl->AceCount == 2, "se: build an ACL with two allow ACEs");
    PSECURITY_DESCRIPTOR Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    Check(RtlValidRelativeSecurityDescriptor(Sd, RtlLengthSecurityDescriptor(Sd), OWNER_SECURITY_INFORMATION),
          "se: self-relative descriptor is valid");
    Check(Allowed(Sd, User, EVENT_QUERY_STATE) && Granted == EVENT_QUERY_STATE, "se: allow ACE grants a right");
    Check(!Allowed(Sd, User, EVENT_MODIFY_STATE) && Result == STATUS_ACCESS_DENIED,
          "se: right not in any allow ACE is denied");
    Check(!Allowed(Sd, User, EVENT_QUERY_STATE | EVENT_MODIFY_STATE), "se: partly allowed request is denied");
    Check(Allowed(Sd, User, GENERIC_READ) && Granted == (READ_CONTROL | EVENT_QUERY_STATE),
          "se: generic read mapped through the type's mapping");
    Check(Allowed(Sd, User, MAXIMUM_ALLOWED) && Granted == (READ_CONTROL | EVENT_QUERY_STATE | SYNCHRONIZE),
          "se: MAXIMUM_ALLOWED gives exactly what the DACL allows");
    Check(Allowed(Sd, SeSystemToken, EVENT_ALL_ACCESS), "se: system (Administrators) gets full access");
    Check(SeAccessCheck(Sd, User, EVENT_MODIFY_STATE, 0, &EventMapping, KernelMode, &Granted, &Result, NULL),
          "se: kernel-mode requests are not checked");
    SeReleaseSecurityDescriptor(Sd);

    // A deny ACE before an allow ACE wins; deny-only groups match deny ACEs.
    Dacl = NewAcl(B1, sizeof(B1));
    RtlAddAccessDeniedAce(Dacl, ACL_REVISION, EVENT_QUERY_STATE, SeAliasGuestsSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, SeWorldSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    Check(!Allowed(Sd, User, EVENT_QUERY_STATE), "se: deny ACE (deny-only group) wins over a later allow");
    Check(Allowed(Sd, User, SYNCHRONIZE | EVENT_MODIFY_STATE), "se: rights not denied are still allowed");
    Check(Allowed(Sd, User, MAXIMUM_ALLOWED) && Granted == (EVENT_ALL_ACCESS & ~EVENT_QUERY_STATE),
          "se: MAXIMUM_ALLOWED leaves out denied rights");
    SeReleaseSecurityDescriptor(Sd);

    // Deny-only groups never match allow ACEs.
    Dacl = NewAcl(B1, sizeof(B1));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, SeAliasGuestsSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    Check(!Allowed(Sd, User, SYNCHRONIZE), "se: deny-only group does not match an allow ACE");
    SeReleaseSecurityDescriptor(Sd);

    // NULL DACL: everything. Empty DACL: nothing, except the owner's implicit rights.
    Sd = MakeSd(SeAliasAdminsSid, NULL, NULL);
    Check(Allowed(Sd, User, EVENT_ALL_ACCESS), "se: NULL DACL grants everything");
    SeReleaseSecurityDescriptor(Sd);
    Sd = MakeSd(SeAliasAdminsSid, (ACL *)-1, NULL);
    Check(Allowed(Sd, User, EVENT_ALL_ACCESS), "se: no DACL grants everything");
    SeReleaseSecurityDescriptor(Sd);
    Dacl = NewAcl(B1, sizeof(B1));
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    Check(!Allowed(Sd, User, SYNCHRONIZE), "se: empty DACL denies everything");
    SeReleaseSecurityDescriptor(Sd);
    Sd = MakeSd(&TestUser, Dacl, NULL);
    Check(Allowed(Sd, User, READ_CONTROL | WRITE_DAC) && !Allowed(Sd, User, SYNCHRONIZE),
          "se: owner keeps READ_CONTROL and WRITE_DAC with an empty DACL");
    SeReleaseSecurityDescriptor(Sd);

    // OWNER RIGHTS replaces the owner's implicit rights.
    Dacl = NewAcl(B1, sizeof(B1));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, READ_CONTROL, SeOwnerRightsSid);
    Sd = MakeSd(&TestUser, Dacl, NULL);
    Check(Allowed(Sd, User, READ_CONTROL) && !Allowed(Sd, User, WRITE_DAC),
          "se: OWNER RIGHTS ACE limits the owner");
    SeReleaseSecurityDescriptor(Sd);

    // Integrity: a high label forbids writing up; reading stays allowed.
    ACL *Sacl = NewAcl(B2, sizeof(B2));
    RtlAddMandatoryAce(Sacl, ACL_REVISION, 0, SeHighMandatorySid, SYSTEM_MANDATORY_LABEL_ACE_TYPE,
                       SYSTEM_MANDATORY_LABEL_NO_WRITE_UP);
    Sd = MakeSd(SeAliasAdminsSid, NULL, Sacl);
    Check(!Allowed(Sd, User, EVENT_MODIFY_STATE) && Allowed(Sd, User, EVENT_QUERY_STATE | SYNCHRONIZE),
          "se: integrity no-write-up (medium token, high object)");
    Check(Allowed(Sd, User, MAXIMUM_ALLOWED) && !(Granted & (EVENT_MODIFY_STATE | WRITE_DAC | DELETE)),
          "se: MAXIMUM_ALLOWED never includes rights forbidden by integrity");
    Check(Allowed(Sd, SeSystemToken, EVENT_MODIFY_STATE), "se: system integrity may write to a high object");
    SeReleaseSecurityDescriptor(Sd);

    Sacl = NewAcl(B2, sizeof(B2));
    RtlAddMandatoryAce(Sacl, ACL_REVISION, 0, SeMediumMandatorySid, SYSTEM_MANDATORY_LABEL_ACE_TYPE,
                       SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP);
    Sd = MakeSd(SeAliasAdminsSid, NULL, Sacl);
    Check(!Allowed(Sd, Low, EVENT_QUERY_STATE) && Allowed(Sd, Low, SYNCHRONIZE) && Allowed(Sd, User, EVENT_ALL_ACCESS),
          "se: integrity no-read-up (low token, medium object)");
    SeReleaseSecurityDescriptor(Sd);
    Sd = MakeSd(SeAliasAdminsSid, NULL, NULL);
    Check(!Allowed(Sd, Low, EVENT_MODIFY_STATE) && Allowed(Sd, Low, EVENT_QUERY_STATE),
          "se: unlabelled object counts as medium integrity");

    // ACCESS_SYSTEM_SECURITY needs SeSecurityPrivilege (disabled by default).
    Check(!Allowed(Sd, User, ACCESS_SYSTEM_SECURITY) && Result == STATUS_PRIVILEGE_NOT_HELD,
          "se: ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege");
    Check(!Allowed(Sd, SeSystemToken, ACCESS_SYSTEM_SECURITY), "se: SeSecurityPrivilege is off until enabled");
    SeReleaseSecurityDescriptor(Sd);
}

static uint32_t AceCount(PSECURITY_DESCRIPTOR Sd, bool Sacl)
{
    BOOLEAN Present = false, Defaulted;
    ACL *Acl = NULL;
    if (Sacl)
        RtlGetSaclSecurityDescriptor(Sd, &Present, &Acl, &Defaulted);
    else
        RtlGetDaclSecurityDescriptor(Sd, &Present, &Acl, &Defaulted);
    return Present && Acl ? Acl->AceCount : 0;
}

static void TestAssignment(TOKEN *User, TOKEN *Low)
{
    uint8_t B[192];
    // Parent: CREATOR OWNER full control (inherit-only), Everyone read (objects).
    ACL *Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAceEx(Dacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE,
                             GENERIC_ALL, SeCreatorOwnerSid);
    RtlAddAccessAllowedAceEx(Dacl, ACL_REVISION, OBJECT_INHERIT_ACE, GENERIC_READ, SeWorldSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, SeLocalSystemSid);
    PSECURITY_DESCRIPTOR Parent = MakeSd(SeAliasAdminsSid, Dacl, NULL), Sd = NULL;

    NTSTATUS S = SeAssignSecurity(Parent, NULL, &Sd, false, User, &EventMapping, UserMode);
    PSID Owner = NULL;
    BOOLEAN Defaulted;
    if (NT_SUCCESS(S))
        RtlGetOwnerSecurityDescriptor(Sd, &Owner, &Defaulted);
    Check(NT_SUCCESS(S) && Owner && RtlEqualSid(Owner, &TestUser) && AceCount(Sd, false) == 2,
          "se: object inherits two ACEs, owner is the creator");
    Check(Allowed(Sd, User, EVENT_ALL_ACCESS), "se: CREATOR OWNER became the creator, generic rights mapped");
    Check(Allowed(Sd, SeSystemToken, EVENT_QUERY_STATE) && !Allowed(Sd, SeSystemToken, EVENT_MODIFY_STATE),
          "se: non-inheritable ACE of the parent is not inherited");
    SeReleaseSecurityDescriptor(Sd);

    S = SeAssignSecurity(Parent, NULL, &Sd, true, User, &EventMapping, UserMode);
    Check(NT_SUCCESS(S) && AceCount(Sd, false) == 3,
          "se: container keeps inherit-only copies for its own children");
    SeReleaseSecurityDescriptor(Sd);
    SeReleaseSecurityDescriptor(Parent);

    // No inheritable ACE: the token's default DACL (only the user).
    S = SeAssignSecurity(NULL, NULL, &Sd, false, User, &EventMapping, UserMode);
    Check(NT_SUCCESS(S) && AceCount(Sd, false) == 1 && Allowed(Sd, User, EVENT_ALL_ACCESS) &&
              !Allowed(Sd, SeSystemToken, SYNCHRONIZE),
          "se: default DACL from the creator's token");
    SeReleaseSecurityDescriptor(Sd);

    // A low-integrity creator labels what it creates.
    S = SeAssignSecurity(NULL, NULL, &Sd, false, Low, &EventMapping, UserMode);
    Check(NT_SUCCESS(S) && AceCount(Sd, true) == 1 && Allowed(Sd, Low, EVENT_MODIFY_STATE),
          "se: low-integrity creator gets a low label on its object");
    SeReleaseSecurityDescriptor(Sd);

    // An explicit owner must be the caller (or a group it may assign).
    SECURITY_DESCRIPTOR Explicit;
    RtlCreateSecurityDescriptor(&Explicit, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Explicit, SeLocalSystemSid, false);
    Check(SeAssignSecurity(NULL, &Explicit, &Sd, false, User, &EventMapping, UserMode) == STATUS_INVALID_OWNER,
          "se: user cannot make another account the owner");

    // Query and set.
    Sd = MakeSd(&TestUser, NULL, NULL);
    PSECURITY_DESCRIPTOR Part = NULL, New = NULL;
    S = SeQuerySecurityDescriptorInfo(Sd, OWNER_SECURITY_INFORMATION, &Part);
    PSID Group = NULL;
    if (NT_SUCCESS(S))
        RtlGetGroupSecurityDescriptor(Part, &Group, &Defaulted);
    Check(NT_SUCCESS(S) && !Group && AceCount(Part, false) == 0, "se: query returns only the asked parts");
    SeReleaseSecurityDescriptor(Part);
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, SYNCHRONIZE, SeWorldSid);
    PSECURITY_DESCRIPTOR Mod = MakeSd(NULL, Dacl, NULL);
    S = SeSetSecurityDescriptorInfo(Sd, DACL_SECURITY_INFORMATION, Mod, User, &EventMapping, UserMode, &New);
    Check(NT_SUCCESS(S) && Allowed(New, User, SYNCHRONIZE) && !Allowed(New, User, EVENT_QUERY_STATE),
          "se: set a new DACL");
    SeReleaseSecurityDescriptor(New);
    SeReleaseSecurityDescriptor(Mod);
    SeReleaseSecurityDescriptor(Sd);
}

static void TestTokens(TOKEN *User)
{
    Check(RtlValidSid(SeWorldSid) && RtlLengthSid(SeAliasAdminsSid) == 16 && !RtlEqualSid(SeWorldSid, SeLocalSystemSid),
          "se: well-known SIDs");
    Check(SePrivilegeEnabled(User, SeLuid(SE_CHANGE_NOTIFY_PRIVILEGE), UserMode) &&
              !SePrivilegeEnabled(User, SeLuid(SE_SHUTDOWN_PRIVILEGE), UserMode) &&
              !SePrivilegeEnabled(User, SeLuid(SE_DEBUG_PRIVILEGE), UserMode),
          "se: enabled, disabled and missing privileges");
    Check(SePrivilegeEnabled(User, SeLuid(SE_DEBUG_PRIVILEGE), KernelMode), "se: kernel mode holds every privilege");
    Check(SeSinglePrivilegeCheck(SeLuid(SE_CHANGE_NOTIFY_PRIVILEGE), UserMode) &&
              !SeSinglePrivilegeCheck(SeLuid(SE_DEBUG_PRIVILEGE), UserMode),
          "se: SeSinglePrivilegeCheck on the system token (SeDebugPrivilege off by default)");
    Check(SeTokenIntegrityLevel(SeSystemToken) == SECURITY_MANDATORY_SYSTEM_RID &&
              SeTokenIntegrityLevel(User) == SECURITY_MANDATORY_MEDIUM_RID && SeTokenIsAdmin(SeSystemToken) &&
              !SeTokenIsAdmin(User),
          "se: integrity levels and administrators");

    struct {
        PRIVILEGE_SET Set;
        LUID_AND_ATTRIBUTES More;
    } Set = { { 2, PRIVILEGE_SET_ALL_NECESSARY, { { { SE_CHANGE_NOTIFY_PRIVILEGE, 0 }, 0 } } },
              { { SE_SHUTDOWN_PRIVILEGE, 0 }, 0 } };
    bool All = SePrivilegeCheck(&Set.Set, User, UserMode);
    Set.Set.Control = 0;
    bool Any = SePrivilegeCheck(&Set.Set, User, UserMode);
    Check(!All && Any && (Set.Set.Privilege[0].Attributes & SE_PRIVILEGE_USED_FOR_ACCESS) &&
              !(Set.More.Attributes & SE_PRIVILEGE_USED_FOR_ACCESS),
          "se: SePrivilegeCheck (all necessary / any)");

    TOKEN *Copy = NULL;
    NTSTATUS S = SeDuplicateToken(User, TokenImpersonation, SecurityImpersonation, true, &Copy);
    Check(NT_SUCCESS(S) && Copy->TokenType == TokenImpersonation && Copy->PrivilegeCount == 1 &&
              Copy->UserAndGroupCount == User->UserAndGroupCount &&
              SeTokenIntegrityLevel(Copy) == SECURITY_MANDATORY_MEDIUM_RID,
          "se: effective-only duplicate drops disabled privileges");
    if (Copy)
        ObDereferenceObject(Copy);
}

static void TestObjects(TOKEN *User)
{
    // A named event that everyone may wait on and query, nothing more.
    uint8_t B[64];
    ACL *Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, SYNCHRONIZE | EVENT_QUERY_STATE, SeWorldSid);
    SECURITY_DESCRIPTOR Explicit;
    RtlCreateSecurityDescriptor(&Explicit, SECURITY_DESCRIPTOR_REVISION);
    RtlSetDaclSecurityDescriptor(&Explicit, true, Dacl, false);

    UNICODE_STRING Name = RTL_CONSTANT_STRING(u"\\BaseNamedObjects\\OnoSecurityTest");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &Explicit);
    void *Event;
    HANDLE H = NULL, H2 = NULL;
    NTSTATUS S = ObCreateObject(KernelMode, ExEventObjectType, &Oa, sizeof(KEVENT), &Event);
    if (NT_SUCCESS(S)) {
        KeInitializeEvent(Event, NotificationEvent, false);
        S = ObInsertObject(Event, EVENT_ALL_ACCESS, KernelMode, &H);
    }
    Check(NT_SUCCESS(S), "se: create a named event with an explicit security descriptor");
    if (!NT_SUCCESS(S))
        return;
    ObReferenceObjectByHandle(H, 0, NULL, KernelMode, &Event, NULL);

    PSECURITY_DESCRIPTOR Sd = ObGetObjectSecurity(Event);
    PSID Owner = NULL;
    BOOLEAN Defaulted;
    if (Sd)
        RtlGetOwnerSecurityDescriptor(Sd, &Owner, &Defaulted);
    Check(Sd && Owner && RtlEqualSid(Owner, SeAliasAdminsSid), "ob: inserted object has a descriptor (owner from token)");
    SeReleaseSecurityDescriptor(Sd);

    ACCESS_MASK G;
    Check(ObCheckObjectAccess(Event, SYNCHRONIZE, UserMode, User, &G) == STATUS_SUCCESS && G == SYNCHRONIZE,
          "ob: user may open the event for SYNCHRONIZE");
    Check(ObCheckObjectAccess(Event, EVENT_MODIFY_STATE, UserMode, User, &G) == STATUS_ACCESS_DENIED,
          "ob: user may not open the event to change it");
    Check(ObCheckObjectAccess(Event, EVENT_MODIFY_STATE, KernelMode, User, &G) == STATUS_SUCCESS,
          "ob: kernel-mode open is trusted");

    // Through the namespace, with OBJ_FORCE_ACCESS_CHECK (system token).
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK, NULL,
                               NULL);
    Check(ObOpenObjectByName(&Oa, ExEventObjectType, KernelMode, EVENT_MODIFY_STATE, NULL, &H2) ==
              STATUS_ACCESS_DENIED,
          "ob: open by name checks the DACL (OBJ_FORCE_ACCESS_CHECK)");
    S = ObOpenObjectByName(&Oa, ExEventObjectType, KernelMode, SYNCHRONIZE | EVENT_QUERY_STATE, NULL, &H2);
    Check(NT_SUCCESS(S), "ob: open by name with allowed rights");
    if (NT_SUCCESS(S))
        ObCloseHandle(H2, KernelMode);

    // The namespace: only BaseNamedObjects takes new objects from users.
    UNICODE_STRING BnoName = RTL_CONSTANT_STRING(u"\\BaseNamedObjects");
    void *Bno;
    S = ObReferenceObjectByName(&BnoName, OBJ_CASE_INSENSITIVE, 0, NULL, KernelMode, NULL, &Bno);
    Check(NT_SUCCESS(S) && ObCheckObjectAccess(Bno, DIRECTORY_CREATE_OBJECT, UserMode, User, &G) == STATUS_SUCCESS &&
              ObCheckObjectAccess(ObpRootDirectoryObject, DIRECTORY_CREATE_OBJECT, UserMode, User, &G) ==
                  STATUS_ACCESS_DENIED &&
              ObCheckObjectAccess(ObpRootDirectoryObject, DIRECTORY_TRAVERSE, UserMode, User, &G) == STATUS_SUCCESS,
          "ob: namespace security (\\ read-only, \\BaseNamedObjects open to all)");
    if (NT_SUCCESS(S))
        ObDereferenceObject(Bno);

    ObDereferenceObject(Event);
    ObCloseHandle(H, KernelMode);
}

void SeRunSelfTests(void)
{
    TOKEN *User = MakeUserToken(SeMediumMandatorySid);
    TOKEN *Low = MakeUserToken(SeLowMandatorySid);
    if (!User || !Low)
        return;
    TestTokens(User);
    TestAccessCheck(User, Low);
    TestAssignment(User, Low);
    TestObjects(User);
    ObDereferenceObject(Low);
    ObDereferenceObject(User);
}
