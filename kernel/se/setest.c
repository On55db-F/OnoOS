// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot self-tests for the security reference monitor: SIDs, privileges,
// the access check (allow, deny, order, owner rights, NULL and empty DACLs,
// MAXIMUM_ALLOWED, generic mapping, integrity levels), inheritance, token
// duplication, logon sessions, restricted, filtered and linked tokens,
// object ACEs and object type trees, and access checks wired into the
// object manager. Impersonation needs a user thread: onoinit tests it.

#include <onoos/se.h>
#include <onoos/ex.h>
#include <onoos/ps.h>
#include "sep.h"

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

static LUID TestLogon;

static TOKEN *MakeUserToken(PSID Integrity, const char *What)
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
    T.AuthenticationId = TestLogon;
    T.SourceName = "OnoTest";
    TOKEN *Token = NULL;
    Check(NT_SUCCESS(SepCreateToken(&T, &Token)), What);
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

// --- Logon sessions ------------------------------------------------------------

static void TestLogonSessions(TOKEN *User)
{
    Check(SeLogonSessionExists((LUID)SYSTEM_LUID) && SeLogonSessionExists((LUID)ANONYMOUS_LOGON_LUID),
          "se: well-known logon sessions exist");
    Check(SeLogonSessionTokenCount(TestLogon) >= 2, "se: tokens count in their logon session");
    Check(SeDeleteLogonSession((LUID)SYSTEM_LUID) == STATUS_ACCESS_DENIED, "se: well-known sessions cannot end");

    SE_TOKEN_TEMPLATE T = { 0 };
    T.User = SeLocalServiceSid;
    T.TokenType = TokenPrimary;
    T.AuthenticationId = SeAllocateLuid();          // no such session
    TOKEN *Token = NULL;
    Check(SepCreateToken(&T, &Token) == STATUS_NO_SUCH_LOGON_SESSION,
          "se: a token needs an existing logon session");

    LUID Session;
    Check(NT_SUCCESS(SeCreateLogonSession(&Session)) && SeLogonSessionExists(Session), "se: create a logon session");
    T.AuthenticationId = Session;
    Check(NT_SUCCESS(SepCreateToken(&T, &Token)) && SeLogonSessionTokenCount(Session) == 1,
          "se: token in a new logon session");
    TOKEN *Copy = NULL;
    Check(NT_SUCCESS(SeDuplicateToken(Token, TokenPrimary, SecurityAnonymous, false, &Copy)) &&
              SeLogonSessionTokenCount(Session) == 2,
          "se: a duplicate stays in the same logon session");
    Check(NT_SUCCESS(SeDeleteLogonSession(Session)) && !SeLogonSessionExists(Session) &&
              SepCreateToken(&T, &(TOKEN *){ NULL }) == STATUS_NO_SUCH_LOGON_SESSION,
          "se: an ended logon session takes no new tokens");
    if (Copy)
        ObDereferenceObject(Copy);
    if (Token)
        ObDereferenceObject(Token);
    Check(SeLogonSessionTokenCount(Session) == 0, "se: logon session goes away with its last token");
    (void)User;
}

// --- Restricted, filtered and linked tokens -------------------------------------------

static void TestRestricted(TOKEN *User)
{
    uint8_t B[128];
    // Everyone: everything; Users: query only.
    ACL *Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, SeWorldSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_QUERY_STATE, SeAliasUsersSid);
    PSECURITY_DESCRIPTOR Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);

    SID_AND_ATTRIBUTES Users = { SeAliasUsersSid, 0 };
    TOKEN *R = NULL, *W = NULL, *D = NULL, *M = NULL;
    Check(NT_SUCCESS(SeFilterToken(User, 0, 0, NULL, 0, NULL, 1, &Users, &R)) && SeTokenIsRestricted(R) &&
              (R->TokenFlags & SEP_TOKEN_FILTERED),
          "se: NtFilterToken makes a restricted token");
    if (R) {
        Check(Allowed(Sd, User, EVENT_MODIFY_STATE) && !Allowed(Sd, R, EVENT_MODIFY_STATE),
              "se: restricting SIDs must also grant the access");
        Check(Allowed(Sd, R, EVENT_QUERY_STATE), "se: restricted token keeps what both checks grant");
        Check(Allowed(Sd, R, MAXIMUM_ALLOWED) && Granted == EVENT_QUERY_STATE,
              "se: MAXIMUM_ALLOWED for a restricted token is the intersection");
        ObDereferenceObject(R);
    }
    Check(NT_SUCCESS(SeFilterToken(User, WRITE_RESTRICTED, 0, NULL, 0, NULL, 1, &Users, &W)), "se: write-restricted token");
    if (W) {
        Check(Allowed(Sd, W, SYNCHRONIZE | EVENT_QUERY_STATE) && !Allowed(Sd, W, EVENT_MODIFY_STATE),
              "se: write-restricted token: reads unrestricted, writes restricted");
        ObDereferenceObject(W);
    }
    SeReleaseSecurityDescriptor(Sd);

    // Disabled SIDs become deny-only.
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_QUERY_STATE, SeAliasUsersSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    Check(NT_SUCCESS(SeFilterToken(User, DISABLE_MAX_PRIVILEGE, 1, &Users, 0, NULL, 0, NULL, &D)) &&
              D->PrivilegeCount == 1 && D->Privileges[0].Luid.LowPart == SE_CHANGE_NOTIFY_PRIVILEGE,
          "se: DISABLE_MAX_PRIVILEGE keeps only SeChangeNotifyPrivilege");
    if (D) {
        Check(Allowed(Sd, User, EVENT_QUERY_STATE) && !Allowed(Sd, D, EVENT_QUERY_STATE),
              "se: a disabled SID no longer matches allow ACEs");
        ObDereferenceObject(D);
    }
    SeReleaseSecurityDescriptor(Sd);

    // LUA: the limited token of an administrator.
    Check(NT_SUCCESS(SeFilterToken(SeSystemToken, LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &M)) && !SeTokenIsAdmin(M) &&
              SeTokenIntegrityLevel(M) == SECURITY_MANDATORY_MEDIUM_RID && M->ElevationType == TokenElevationTypeLimited &&
              !SePrivilegeEnabled(M, SeLuid(SE_TCB_PRIVILEGE), UserMode),
          "se: LUA token: Administrators deny-only, medium integrity, few privileges");

    // Link an elevated copy and its limited token.
    TOKEN *Full = NULL;
    if (M && NT_SUCCESS(SeDuplicateToken(SeSystemToken, TokenPrimary, SecurityAnonymous, false, &Full))) {
        Check(SeLinkTokens(M, Full) == STATUS_INVALID_PARAMETER,
              "se: a token cannot be linked as the limited half of a weaker one");
        int64_t Before = ObpHeader(Full)->PointerCount;
        Check(NT_SUCCESS(SeLinkTokens(Full, M)) && ObpHeader(Full)->PointerCount == Before + 1,
              "se: link a full token and its limited token (one reference, limited -> full)");
        TOKEN *A = SeReferenceLinkedToken(M), *Bk = SeReferenceLinkedToken(Full);
        Check(A == Full && Bk == M && Full->ElevationType == TokenElevationTypeFull,
              "se: linked tokens point at each other");
        if (A)
            ObDereferenceObject(A);
        if (Bk)
            ObDereferenceObject(Bk);
        ObDereferenceObject(M);                     // the limited token goes away
        M = NULL;
        Check(ObpHeader(Full)->PointerCount == Before, "se: deleting the limited token releases the full token");
        TOKEN *Gone = SeReferenceLinkedToken(Full);
        Check(!Gone, "se: link is cut when the limited token is deleted");
        if (Gone)
            ObDereferenceObject(Gone);
        ObDereferenceObject(Full);
    }
    if (M)
        ObDereferenceObject(M);
}

// --- Object ACEs and object type trees -----------------------------------------------

static const SE_GUID GuidRoot = { 0x11111111, 1, 1, { 1 } }, GuidSet = { 0x22222222, 2, 2, { 2 } };
static const SE_GUID GuidPropA = { 0x33333333, 3, 3, { 3 } }, GuidPropB = { 0x44444444, 4, 4, { 4 } };
static const SE_GUID GuidOther = { 0x55555555, 5, 5, { 5 } };

static void TestObjectAces(TOKEN *User)
{
    // Tree: Root { Set { PropA, PropB }, Other }.
    SE_OBJECT_TYPE_NODE Tree[] = { { 0, GuidRoot }, { 1, GuidSet }, { 2, GuidPropA }, { 2, GuidPropB },
                                   { 1, GuidOther } };
    ACCESS_MASK G[5];
    NTSTATUS St[5];
    uint8_t B[256];
    ACL *Dacl = NewAcl(B, sizeof(B));
    Check(NT_SUCCESS(RtlAddAccessAllowedObjectAce(Dacl, ACL_REVISION_DS, 0, EVENT_QUERY_STATE, &GuidSet, NULL,
                                                  SeAliasUsersSid)) &&
              Dacl->AclRevision == ACL_REVISION_DS && RtlValidAcl(Dacl),
          "se: build an ACL with an object ACE");
    PSECURITY_DESCRIPTOR Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    SeAccessCheckByType(Sd, NULL, User, EVENT_QUERY_STATE, 0, Tree, 5, &EventMapping, UserMode, true, G, St, NULL);
    Check(St[1] == STATUS_SUCCESS && St[2] == STATUS_SUCCESS && St[3] == STATUS_SUCCESS &&
              St[4] == STATUS_ACCESS_DENIED && St[0] == STATUS_ACCESS_DENIED,
          "se: object allow ACE grants its node and the nodes below, not its parent");
    Check(!Allowed(Sd, User, EVENT_QUERY_STATE), "se: object ACE with a type is skipped without a type tree");
    SeReleaseSecurityDescriptor(Sd);

    // Both children granted: the root is granted too.
    RtlAddAccessAllowedObjectAce(Dacl, ACL_REVISION_DS, 0, EVENT_QUERY_STATE, &GuidOther, NULL, SeWorldSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    SeAccessCheckByType(Sd, NULL, User, EVENT_QUERY_STATE, 0, Tree, 5, &EventMapping, UserMode, false, G, St, NULL);
    Check(St[0] == STATUS_SUCCESS && G[0] == EVENT_QUERY_STATE, "se: a node whose children are all granted is granted");
    SeReleaseSecurityDescriptor(Sd);

    // A deny on a property denies it, the nodes above it, not its sibling.
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessDeniedObjectAce(Dacl, ACL_REVISION_DS, 0, EVENT_MODIFY_STATE, &GuidPropB, NULL, SeWorldSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION_DS, EVENT_ALL_ACCESS, SeWorldSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    SeAccessCheckByType(Sd, NULL, User, EVENT_MODIFY_STATE, 0, Tree, 5, &EventMapping, UserMode, true, G, St, NULL);
    Check(St[3] == STATUS_ACCESS_DENIED && St[1] == STATUS_ACCESS_DENIED && St[0] == STATUS_ACCESS_DENIED &&
              St[2] == STATUS_SUCCESS && St[4] == STATUS_SUCCESS,
          "se: object deny ACE denies its node and the nodes above it");
    SeAccessCheckByType(Sd, NULL, User, MAXIMUM_ALLOWED, 0, Tree, 5, &EventMapping, UserMode, true, G, St, NULL);
    Check(G[3] == (EVENT_ALL_ACCESS & ~EVENT_MODIFY_STATE) && G[2] == EVENT_ALL_ACCESS,
          "se: MAXIMUM_ALLOWED per node of the tree");
    SeReleaseSecurityDescriptor(Sd);

    // An object ACE without an object type is an ordinary ACE.
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedObjectAce(Dacl, ACL_REVISION_DS, 0, EVENT_QUERY_STATE, NULL, NULL, SeWorldSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    Check(Allowed(Sd, User, EVENT_QUERY_STATE), "se: object ACE without a type applies to the whole object");
    SeReleaseSecurityDescriptor(Sd);

    // PRINCIPAL SELF stands for the SID the caller names.
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_QUERY_STATE, SePrincipalSelfSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, NULL);
    SeAccessCheckByType(Sd, &TestUser, User, EVENT_QUERY_STATE, 0, NULL, 0, &EventMapping, UserMode, false, G, St,
                        NULL);
    NTSTATUS WithSelf = St[0];
    SeAccessCheckByType(Sd, NULL, User, EVENT_QUERY_STATE, 0, NULL, 0, &EventMapping, UserMode, false, G, St, NULL);
    Check(WithSelf == STATUS_SUCCESS && St[0] == STATUS_ACCESS_DENIED, "se: PRINCIPAL SELF matches the named SID only");
    SeReleaseSecurityDescriptor(Sd);

    // Malformed trees are refused.
    SE_OBJECT_TYPE_NODE Bad[] = { { 0, GuidRoot }, { 2, GuidSet } };
    SE_OBJECT_TYPE_NODE Twice[] = { { 0, GuidRoot }, { 1, GuidRoot } };
    Check(SeAccessCheckByType(Sd, NULL, User, 0, 0, Bad, 2, &EventMapping, UserMode, false, G, St, NULL) ==
                  STATUS_INVALID_PARAMETER &&
              !SepValidObjectTypeList(Twice, 2),
          "se: malformed object type trees are refused");

    // Inheritance keeps the object type; an ACE for children of one type
    // does not apply to an object created without a type.
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedObjectAce(Dacl, ACL_REVISION_DS, OBJECT_INHERIT_ACE, EVENT_QUERY_STATE, &GuidSet, NULL,
                                 SeWorldSid);
    RtlAddAccessAllowedObjectAce(Dacl, ACL_REVISION_DS, OBJECT_INHERIT_ACE, EVENT_ALL_ACCESS, NULL, &GuidOther,
                                 SeWorldSid);
    PSECURITY_DESCRIPTOR Parent = MakeSd(SeAliasAdminsSid, Dacl, NULL), Child = NULL;
    NTSTATUS S = SeAssignSecurity(Parent, NULL, &Child, false, User, &EventMapping, KernelMode);
    BOOLEAN Present = false, Defaulted;
    ACL *Inherited = NULL;
    if (NT_SUCCESS(S))
        RtlGetDaclSecurityDescriptor(Child, &Present, &Inherited, &Defaulted);
    void *Ace = NULL;
    Check(Present && Inherited && Inherited->AceCount == 1 && Inherited->AclRevision == ACL_REVISION_DS &&
              NT_SUCCESS(RtlGetAce(Inherited, 0, &Ace)) && RtlAceObjectType(Ace) &&
              memcmp(RtlAceObjectType(Ace), &GuidSet, sizeof(SE_GUID)) == 0 &&
              (((ACE_HEADER *)Ace)->AceFlags & INHERITED_ACE),
          "se: object ACEs are inherited with their object type");
    SeReleaseSecurityDescriptor(Child);
    SeReleaseSecurityDescriptor(Parent);
}

// --- Scoped impersonation ----------------------------------------------------------

NTSTATUS SepBeginImpersonationOn(SE_IMPERSONATION_SCOPE *Scope, ETHREAD *Thread, TOKEN *Client,
                                 KPROCESSOR_MODE Mode);
static ETHREAD TestThread;                      // only its security fields are used

// Leaves through an error path in the middle of the scope.
static NTSTATUS WorkAsClient(TOKEN *Client, bool Fail, TOKEN **Seen)
{
    SE_SCOPED_IMPERSONATION(Scope);
    NTSTATUS Status = SepBeginImpersonationOn(&Scope, &TestThread, Client, KernelMode);
    if (!NT_SUCCESS(Status))
        return Status;
    *Seen = TestThread.ImpersonationToken;
    if (Fail)
        return STATUS_UNSUCCESSFUL;             // the scope still reverts
    return STATUS_SUCCESS;
}

static void TestImpersonationScope(TOKEN *User)
{
    TOKEN *Client = NULL, *Other = NULL, *Seen = NULL;
    if (!NT_SUCCESS(SeDuplicateToken(User, TokenImpersonation, SecurityImpersonation, false, &Client)) ||
        !NT_SUCCESS(SeDuplicateToken(SeSystemToken, TokenImpersonation, SecurityImpersonation, false, &Other))) {
        Check(false, "se: impersonation tokens for the scope tests");
        return;
    }
    KeInitializeSpinLock(&TestThread.SecurityLock);
    int64_t Before = ObpHeader(Client)->PointerCount;
    Check(WorkAsClient(Client, true, &Seen) == STATUS_UNSUCCESSFUL && Seen == Client &&
              !TestThread.ImpersonationToken && ObpHeader(Client)->PointerCount == Before,
          "se: an error path out of an impersonation scope reverts and leaks nothing");

    // A scope inside a thread that already impersonates gives its token back.
    SeImpersonateClient(&TestThread, Other, false, KernelMode);
    Check(NT_SUCCESS(WorkAsClient(Client, false, &Seen)) && Seen == Client && TestThread.ImpersonationToken == Other,
          "se: a scope restores the token the thread had before");
    {
        SE_SCOPED_IMPERSONATION(Outer);
        SepBeginImpersonationOn(&Outer, &TestThread, Client, KernelMode);
        SeEndImpersonation(&Outer);
        SeEndImpersonation(&Outer);             // twice: harmless
        Check(TestThread.ImpersonationToken == Other, "se: ending a scope twice is harmless");
    }
    Check(WorkAsClient(SeSystemToken, false, &Seen) == STATUS_BAD_TOKEN_TYPE && TestThread.ImpersonationToken == Other,
          "se: a primary token cannot be impersonated; the thread keeps its token");
    SeRevertThreadImpersonation(&TestThread);
    Check(!TestThread.ImpersonationToken, "se: revert at thread exit drops the client's token");
    ObDereferenceObject(Other);
    ObDereferenceObject(Client);
}

// --- Client security contexts (static and dynamic tracking) ---------------------------

NTSTATUS SepBeginClientImpersonationOn(SE_IMPERSONATION_SCOPE *Scope, ETHREAD *Thread, SE_CLIENT_CONTEXT *Context,
                                       KPROCESSOR_MODE Mode);
static ETHREAD TestClient;                      // security fields and Process only
static EPROCESS TestClientProcess;              // Token only

static void TestClientContexts(TOKEN *User)
{
    TOKEN *Primary = NULL, *Ident = NULL;
    if (!NT_SUCCESS(SeDuplicateToken(User, TokenPrimary, SecurityAnonymous, false, &Primary)) ||
        !NT_SUCCESS(SeDuplicateToken(SeSystemToken, TokenImpersonation, SecurityIdentification, false, &Ident))) {
        Check(false, "se: tokens for the client context tests");
        return;
    }
    KeInitializeSpinLock(&TestClient.SecurityLock);
    KeInitializeSpinLock(&TestThread.SecurityLock);
    TestClientProcess.Token = Primary;
    TestClient.Process = &TestClientProcess;

    SECURITY_QUALITY_OF_SERVICE Qos = { .Length = sizeof(Qos), .ImpersonationLevel = SecurityImpersonation };
    SE_CLIENT_CONTEXT Static;
    NTSTATUS S = SeCreateClientSecurity(&TestClient, &Qos, &Static);
    Check(NT_SUCCESS(S) && !Static.Dynamic && Static.Token && Static.Token != Primary &&
              Static.Token->TokenType == TokenImpersonation && Static.Token->ImpersonationLevel == SecurityImpersonation,
          "se: static tracking captures a copy of the client's token");
    if (!NT_SUCCESS(S))
        goto Out;

    // Dynamic tracking (filled in by hand: the fake client thread is not an
    // object SeCreateClientSecurity could reference).
    SE_CLIENT_CONTEXT Dynamic = { SecurityImpersonation, true, false, &TestClient, NULL };
    {
        SE_SCOPED_IMPERSONATION(Scope);
        S = SepBeginClientImpersonationOn(&Scope, &TestThread, &Dynamic, KernelMode);
        Check(NT_SUCCESS(S) && TestThread.ImpersonationToken == Primary && TestThread.ImpersonationDynamic &&
                  TestThread.ImpersonationLevel == SecurityImpersonation,
              "se: dynamic tracking acts with the client's live token");
    }
    Check(!TestThread.ImpersonationToken && !TestThread.ImpersonationDynamic,
          "se: the end of a client scope reverts the server thread");

    // The client now impersonates someone else, at identification level.
    SeImpersonateClient(&TestClient, Ident, false, KernelMode);
    {
        SE_SCOPED_IMPERSONATION(Scope);
        S = SepBeginClientImpersonationOn(&Scope, &TestThread, &Dynamic, KernelMode);
        Check(NT_SUCCESS(S) && TestThread.ImpersonationToken == Ident &&
                  TestThread.ImpersonationLevel == SecurityIdentification,
              "se: dynamic tracking follows the client, never above the client's own level");
    }
    {
        SE_SCOPED_IMPERSONATION(Scope);
        S = SepBeginClientImpersonationOn(&Scope, &TestThread, &Static, KernelMode);
        Check(NT_SUCCESS(S) && TestThread.ImpersonationToken == Static.Token && !TestThread.ImpersonationDynamic,
              "se: static tracking does not see the client's later changes");
    }
    SE_CLIENT_CONTEXT Later;
    S = SeCreateClientSecurity(&TestClient, &Qos, &Later);
    Check(NT_SUCCESS(S) && Later.Token && Later.Token->ImpersonationLevel == SecurityIdentification,
          "se: a static capture is never above the client's own level");
    if (NT_SUCCESS(S))
        SeDeleteClientSecurity(&Later);
    SeRevertThreadImpersonation(&TestClient);

    // EffectiveOnly needs a copy; anonymous passes on no identity.
    Qos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    Qos.EffectiveOnly = true;
    S = SeCreateClientSecurity(&TestClient, &Qos, &Later);
    Check(NT_SUCCESS(S) && !Later.Dynamic && Later.Token, "se: EffectiveOnly always tracks statically");
    if (NT_SUCCESS(S))
        SeDeleteClientSecurity(&Later);
    Qos.ImpersonationLevel = SecurityAnonymous;
    S = SeCreateClientSecurity(&TestClient, &Qos, &Later);
    TOKEN *Anonymous = SeReferenceAnonymousToken();
    Check(NT_SUCCESS(S) && Later.Token == Anonymous, "se: an anonymous client context holds the anonymous token");
    ObDereferenceObject(Anonymous);
    if (NT_SUCCESS(S))
        SeDeleteClientSecurity(&Later);
    Qos.ContextTrackingMode = 7;
    Check(SeCreateClientSecurity(&TestClient, &Qos, &Later) == STATUS_BAD_IMPERSONATION_LEVEL,
          "se: an unknown tracking mode is refused");
    SeDeleteClientSecurity(&Static);
Out:
    TestClientProcess.Token = NULL;
    ObDereferenceObject(Ident);
    ObDereferenceObject(Primary);
}

// --- Restricted tokens never climb ----------------------------------------------------

static void TestNoClimb(TOKEN *User)
{
    SID_AND_ATTRIBUTES Users = { SeAliasUsersSid, 0 };
    TOKEN *R = NULL, *Copy = NULL, *R2 = NULL;
    if (!NT_SUCCESS(SeFilterToken(User, 0, 1, &Users, 0, NULL, 1, &Users, &R)))
        return Check(false, "se: filtered token for the climb tests");
    Check(SeTokenIsSubset(R, User) && !SeTokenIsSubset(User, R), "se: a filtered token is a subset of its source");
    Check(NT_SUCCESS(SeDuplicateToken(R, TokenPrimary, SecurityAnonymous, false, &Copy)) && Copy->RestrictedSidCount == 1 &&
              !Copy->LinkedToken,
          "se: a duplicate of a restricted token stays restricted and unlinked");
    // Filtering again can only narrow the restricting SIDs.
    SID_AND_ATTRIBUTES World = { SeWorldSid, 0 };
    Check(NT_SUCCESS(SeFilterToken(R, 0, 0, NULL, 0, NULL, 1, &World, &R2)) && R2->RestrictedSidCount == 1 &&
              !RtlEqualSid(R2->RestrictedSids[0].Sid, SeWorldSid),
          "se: filtering a restricted token cannot add restricting SIDs");
    Check(SeLinkTokens(R, User) == STATUS_INVALID_PARAMETER, "se: a restricted token cannot be the full half of a link");
    if (R2)
        ObDereferenceObject(R2);
    if (Copy)
        ObDereferenceObject(Copy);
    ObDereferenceObject(R);
}

// --- AppContainers -------------------------------------------------------------------

static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[8]; } TestPackage = {
    SID_REVISION, 8, SECURITY_APP_PACKAGE_AUTHORITY, { 2, 11, 22, 33, 44, 55, 66, 77 }
}, OtherPackage = {
    SID_REVISION, 8, SECURITY_APP_PACKAGE_AUTHORITY, { 2, 99, 22, 33, 44, 55, 66, 77 }
};
static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[2]; } TestCapability = {
    SID_REVISION, 2, SECURITY_APP_PACKAGE_AUTHORITY, { 3, SECURITY_CAPABILITY_INTERNET_CLIENT }
}, OtherCapability = {
    SID_REVISION, 2, SECURITY_APP_PACKAGE_AUTHORITY, { 3, SECURITY_CAPABILITY_DOCUMENTS_LIBRARY }
};

static void TestAppContainer(TOKEN *User)
{
    SID_AND_ATTRIBUTES Cap = { &TestCapability, SE_GROUP_ENABLED };
    SID_AND_ATTRIBUTES Other = { &OtherCapability, SE_GROUP_ENABLED };
    TOKEN *Box = NULL, *Box2 = NULL, *Wider = NULL, *Copy = NULL;
    Check(!SeIsAppContainerSid(SeAllAppPackagesSid) && SeIsAppContainerSid(&TestPackage) &&
              SeIsCapabilitySid(&TestCapability) && !SeIsCapabilitySid(&TestPackage),
          "se: package and capability SIDs are recognised");
    Check(SeCreateLowBoxToken(User, SeAllAppPackagesSid, 0, NULL, &Box) == STATUS_INVALID_PARAMETER,
          "se: ALL APPLICATION PACKAGES is not a package");
    if (!NT_SUCCESS(SeCreateLowBoxToken(User, &TestPackage, 1, &Cap, &Box)))
        return Check(false, "se: create an AppContainer token");
    uint8_t Sid[SECURITY_MAX_SID_SIZE];
    Check(SeTokenIsAppContainer(Box) && SeQueryAppContainerSid(Box, Sid) && RtlEqualSid(Sid, &TestPackage) &&
              SeQueryAppContainerNumber(Box) != 0 && !SeTokenIsAppContainer(User),
          "se: AppContainer token carries its package");
    Check(SeTokenIntegrityLevel(Box) == SECURITY_MANDATORY_LOW_RID &&
              !SePrivilegeEnabled(Box, SeLuid(SE_SHUTDOWN_PRIVILEGE), UserMode) && Box->PrivilegeCount <= 2,
          "se: AppContainer token: low integrity, sandbox privileges only");
    Check(NT_SUCCESS(SeCreateLowBoxToken(User, &TestPackage, 0, NULL, &Box2)) &&
              SeQueryAppContainerNumber(Box2) == SeQueryAppContainerNumber(Box),
          "se: one number per package");
    Check(SeCreateLowBoxToken(Box, &OtherPackage, 0, NULL, &Wider) == STATUS_ACCESS_DENIED &&
              SeCreateLowBoxToken(Box, &TestPackage, 1, &Other, &Wider) == STATUS_ACCESS_DENIED,
          "se: an AppContainer cannot widen its container");
    Check(NT_SUCCESS(SeDuplicateToken(Box, TokenImpersonation, SecurityImpersonation, false, &Copy)) &&
              SeTokenIsAppContainer(Copy) && Copy->CapabilityCount == 1 && SeTokenIsSubset(Copy, Box) &&
              !SeTokenIsSubset(User, Box) && SeTokenIsSubset(Box2, Box) && !SeTokenIsSubset(Box, Box2),
          "se: copies stay in the container; subset rule covers capabilities");

    // Low-labelled objects (a container cannot write above low).
    uint8_t SaclBuffer[64];
    ACL *Sacl = NewAcl(SaclBuffer, sizeof(SaclBuffer));
    RtlAddMandatoryAce(Sacl, ACL_REVISION, 0, SeLowMandatorySid, SYSTEM_MANDATORY_LABEL_ACE_TYPE,
                       SYSTEM_MANDATORY_LABEL_NO_WRITE_UP);
    uint8_t B[256];
    // The user only: the container gets nothing.
    ACL *Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, &TestUser);
    PSECURITY_DESCRIPTOR Sd = MakeSd(SeAliasAdminsSid, Dacl, Sacl);
    Check(Allowed(Sd, User, EVENT_MODIFY_STATE) && !Allowed(Sd, Box, EVENT_QUERY_STATE),
          "se: a user ACE alone does not open an object to an AppContainer");
    SeReleaseSecurityDescriptor(Sd);
    // User + package: allowed; user + ALL APPLICATION PACKAGES: allowed.
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, &TestUser);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_QUERY_STATE, &TestPackage);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, SYNCHRONIZE, SeAllAppPackagesSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_MODIFY_STATE, &OtherCapability);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, Sacl);
    Check(Allowed(Sd, Box, EVENT_QUERY_STATE | SYNCHRONIZE) && !Allowed(Sd, Box, EVENT_MODIFY_STATE),
          "se: the AppContainer pass needs the package, all packages or a held capability");
    Check(Allowed(Sd, Box, MAXIMUM_ALLOWED) && Granted == (EVENT_QUERY_STATE | SYNCHRONIZE),
          "se: MAXIMUM_ALLOWED for an AppContainer is the intersection of both passes");
    SeReleaseSecurityDescriptor(Sd);
    // A capability ACE, but not the user: still denied (both passes needed).
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, &TestCapability);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, Sacl);
    Check(!Allowed(Sd, Box, EVENT_QUERY_STATE), "se: a capability alone does not stand for the user");
    SeReleaseSecurityDescriptor(Sd);
    // A deny ACE on the package wins over the user's allow.
    Dacl = NewAcl(B, sizeof(B));
    RtlAddAccessDeniedAce(Dacl, ACL_REVISION, EVENT_QUERY_STATE, &TestPackage);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, SeWorldSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, SeAllAppPackagesSid);
    Sd = MakeSd(SeAliasAdminsSid, Dacl, Sacl);
    Check(!Allowed(Sd, Box, EVENT_QUERY_STATE) && Allowed(Sd, Box2, SYNCHRONIZE),
          "se: a deny ACE for the package applies");
    SeReleaseSecurityDescriptor(Sd);
    // NULL DACL: open to the user, closed to the container.
    Sd = MakeSd(SeAliasAdminsSid, NULL, Sacl);
    Check(Allowed(Sd, User, EVENT_QUERY_STATE) && !Allowed(Sd, Box, EVENT_QUERY_STATE),
          "se: a NULL DACL grants nothing to an AppContainer");
    SeReleaseSecurityDescriptor(Sd);
    // The default DACL lets the container reach what it creates.
    PSECURITY_DESCRIPTOR Mine = NULL;
    Check(NT_SUCCESS(SeAssignSecurity(NULL, NULL, &Mine, false, Box, &EventMapping, UserMode)) &&
              Allowed(Mine, Box, EVENT_ALL_ACCESS),
          "se: an AppContainer reaches the objects it creates");
    SeReleaseSecurityDescriptor(Mine);

    ObDereferenceObject(Copy);
    ObDereferenceObject(Box2);
    ObDereferenceObject(Box);
}

// --- Conditional ACEs ------------------------------------------------------------------

typedef struct {
    uint8_t Data[256];
    uint32_t Length;
} EXPR;

static void Put(EXPR *E, const void *P, uint32_t N)
{
    if (E->Length + N <= sizeof(E->Data)) {
        memcpy(E->Data + E->Length, P, N);
        E->Length += N;
    }
}

static void PutU32(EXPR *E, uint32_t V)
{
    Put(E, &V, 4);
}

static void Begin(EXPR *E)
{
    E->Length = 0;
    PutU32(E, CONDITIONAL_ACE_SIGNATURE);
}

static void Op(EXPR *E, uint8_t T)
{
    Put(E, &T, 1);
}

static void Text(EXPR *E, uint8_t Token, const char *S)
{
    uint32_t N = (uint32_t)strlen(S);
    Op(E, Token);
    PutU32(E, 2 * N);
    for (uint32_t i = 0; i < N; i++) {
        uint8_t W[2] = { (uint8_t)S[i], 0 };
        Put(E, W, 2);
    }
}

static void Int(EXPR *E, int64_t V)
{
    Op(E, CONDITIONAL_TOKEN_INT64);
    Put(E, &V, 8);
    uint8_t SignBase[2] = { V < 0 ? 2 : 3, 2 };
    if (V < 0) {
        int64_t M = -V;
        E->Length -= 8;
        Put(E, &M, 8);
    }
    Put(E, SignBase, 2);
}

static void SidLiteral(EXPR *E, PSID Sid)
{
    Op(E, CONDITIONAL_TOKEN_SID);
    PutU32(E, RtlLengthSid(Sid));
    Put(E, Sid, RtlLengthSid(Sid));
}

// Appends a callback ACE (Type) with Data after the SID.
static void AddCallbackAce(ACL *Acl, uint8_t Type, uint8_t Flags, ACCESS_MASK Mask, PSID Sid, const void *Data,
                           uint32_t Length)
{
    uint32_t End = sizeof(ACL);
    for (uint16_t i = 0; i < Acl->AceCount; i++)
        End += ((ACE_HEADER *)((uint8_t *)Acl + End))->AceSize;
    uint32_t Size = (8 + RtlLengthSid(Sid) + Length + 3) & ~3u;
    if (End + Size > Acl->AclSize)
        return Check(false, "se: test ACL too small");
    ACCESS_ALLOWED_ACE *Ace = (ACCESS_ALLOWED_ACE *)((uint8_t *)Acl + End);
    memset(Ace, 0, Size);
    Ace->Header.AceType = Type;
    Ace->Header.AceFlags = Flags;
    Ace->Header.AceSize = (uint16_t)Size;
    Ace->Mask = Mask;
    memcpy(&Ace->SidStart, Sid, RtlLengthSid(Sid));
    memcpy((uint8_t *)&Ace->SidStart + RtlLengthSid(Sid), Data, Length);
    Acl->AceCount++;
}

static bool CondAllowed(const EXPR *E, bool Deny, TOKEN *Token, ACL *Sacl)
{
    uint8_t B[512];
    ACL *Dacl = NewAcl(B, sizeof(B));
    if (Deny) {
        AddCallbackAce(Dacl, ACCESS_DENIED_CALLBACK_ACE_TYPE, 0, EVENT_QUERY_STATE, SeWorldSid, E->Data, E->Length);
        RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, SeWorldSid);
    } else {
        AddCallbackAce(Dacl, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, 0, EVENT_QUERY_STATE, SeWorldSid, E->Data, E->Length);
    }
    PSECURITY_DESCRIPTOR Sd = MakeSd(SeAliasAdminsSid, Dacl, Sacl);
    bool Ok = Allowed(Sd, Token, EVENT_QUERY_STATE);
    SeReleaseSecurityDescriptor(Sd);
    return Ok;
}

static const WCHAR NameProject[] = u"Project", NameClearance[] = u"Clearance", NameHidden[] = u"Hidden",
                   NameDenyFlag[] = u"DenyFlag", ValueAlpha[] = u"Alpha", ValueBeta[] = u"Beta";

static void TestConditionalAces(TOKEN *User)
{
    // Claims: Project = {Alpha, Beta}, Clearance = 3, Hidden (disabled),
    // DenyFlag (deny only).
    WCHAR *Strings[2] = { (WCHAR *)ValueAlpha, (WCHAR *)ValueBeta };
    int64_t Three = 3, One = 1;
    CLAIM_SECURITY_ATTRIBUTE_V1 A[4] = { 0 };
    A[0].Name = (WCHAR *)NameProject;
    A[0].ValueType = CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING;
    A[0].ValueCount = 2;
    A[0].Values.ppString = Strings;
    A[1].Name = (WCHAR *)NameClearance;
    A[1].ValueType = CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64;
    A[1].ValueCount = 1;
    A[1].Values.pInt64 = &Three;
    A[2] = A[1];
    A[2].Name = (WCHAR *)NameHidden;
    A[2].Flags = CLAIM_SECURITY_ATTRIBUTE_DISABLED;
    A[2].Values.pInt64 = &One;
    A[3] = A[2];
    A[3].Name = (WCHAR *)NameDenyFlag;
    A[3].Flags = CLAIM_SECURITY_ATTRIBUTE_USE_FOR_DENY_ONLY;
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION Info = { CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1, 0, 4, A };
    TOKEN *Claimed = NULL;
    SEP_CLAIMS *Claims = NULL;
    if (!NT_SUCCESS(SeDuplicateToken(User, TokenPrimary, SecurityAnonymous, false, &Claimed)) ||
        !NT_SUCCESS(SepCaptureClaims(&Info, KernelMode, &Claims)) || !Claims)
        return Check(false, "se: token with security attributes");
    SepSetTokenClaims(Claimed, Claims);
    CLAIM_SECURITY_ATTRIBUTE_V1 Dup[2] = { A[1], A[1] };
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION Bad = { CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1, 0, 2, Dup };
    SEP_CLAIMS *Refused = NULL;
    Check(SepCaptureClaims(&Bad, KernelMode, &Refused) == STATUS_INVALID_PARAMETER && !Refused,
          "se: security attribute names are unique");

    EXPR E;
    // @User.Clearance >= 2
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "clearance");
    Int(&E, 2);
    Op(&E, CONDITIONAL_TOKEN_GREATER_EQUAL);
    Check(CondAllowed(&E, false, Claimed, NULL) && !CondAllowed(&E, false, User, NULL),
          "se: conditional allow ACE: TRUE applies, a missing attribute (UNKNOWN) does not");
    // @User.Project Contains "alpha"; Any_of {"Gamma", "Beta"}; == {"Alpha"}
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "Project");
    Text(&E, CONDITIONAL_TOKEN_UNICODE_STRING, "alpha");
    Op(&E, CONDITIONAL_TOKEN_CONTAINS);
    Check(CondAllowed(&E, false, Claimed, NULL), "se: Contains, strings compared without case");
    EXPR Set;
    Set.Length = 0;
    Text(&Set, CONDITIONAL_TOKEN_UNICODE_STRING, "Gamma");
    Text(&Set, CONDITIONAL_TOKEN_UNICODE_STRING, "Beta");
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "Project");
    Op(&E, CONDITIONAL_TOKEN_COMPOSITE);
    PutU32(&E, Set.Length);
    Put(&E, Set.Data, Set.Length);
    Op(&E, CONDITIONAL_TOKEN_ANY_OF);
    Check(CondAllowed(&E, false, Claimed, NULL), "se: Any_of a composite");
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "Project");
    Text(&E, CONDITIONAL_TOKEN_UNICODE_STRING, "Alpha");
    Op(&E, CONDITIONAL_TOKEN_EQUALS);
    Check(!CondAllowed(&E, false, Claimed, NULL), "se: a two-value set is not equal to one value");
    // Deny if (@User.Missing == 1): UNKNOWN, so the deny applies.
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "Missing");
    Int(&E, 1);
    Op(&E, CONDITIONAL_TOKEN_EQUALS);
    Check(!CondAllowed(&E, true, Claimed, NULL), "se: conditional deny ACE: UNKNOWN denies");
    // Deny if Not_Exists @User.Clearance: FALSE, the deny does not apply.
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "Clearance");
    Op(&E, CONDITIONAL_TOKEN_NOT_EXISTS);
    Check(CondAllowed(&E, true, Claimed, NULL) && !CondAllowed(&E, true, User, NULL),
          "se: conditional deny ACE: FALSE does not deny");
    // Member_of {Users} && !(Member_of_Any {Guests}) (Guests is deny-only).
    Begin(&E);
    SidLiteral(&E, SeAliasUsersSid);
    Op(&E, CONDITIONAL_TOKEN_MEMBER_OF);
    SidLiteral(&E, SeAliasGuestsSid);
    Op(&E, CONDITIONAL_TOKEN_MEMBER_OF_ANY);
    Op(&E, CONDITIONAL_TOKEN_NOT);
    Op(&E, CONDITIONAL_TOKEN_AND);
    Check(CondAllowed(&E, false, User, NULL), "se: Member_of and logical operators");
    // Disabled and deny-only attributes.
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_LOCAL_ATTRIBUTE, "Hidden");
    Op(&E, CONDITIONAL_TOKEN_EXISTS);
    Check(!CondAllowed(&E, false, Claimed, NULL), "se: a disabled attribute does not exist");
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_LOCAL_ATTRIBUTE, "DenyFlag");
    Op(&E, CONDITIONAL_TOKEN_EXISTS);
    Check(!CondAllowed(&E, false, Claimed, NULL) && !CondAllowed(&E, true, Claimed, NULL),
          "se: a deny-only attribute is seen by deny ACEs only");
    // Device attributes do not exist: never TRUE.
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_DEVICE_ATTRIBUTE, "Managed");
    Op(&E, CONDITIONAL_TOKEN_EXISTS);
    Check(!CondAllowed(&E, false, Claimed, NULL), "se: no device attributes");

    // Resource attributes: SACL "Secrecy" = 5 (relative form).
    uint8_t Rel[64] = { 0 };
    // Name at 24, value at 48: Name, Type, Reserved, Flags, Count, Values[1].
    uint32_t Header[5] = { 24, CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64, 0, 1, 48 };
    memcpy(Rel, &Header[0], 4);
    uint16_t Type = CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64;
    memcpy(Rel + 4, &Type, 2);
    memcpy(Rel + 12, &Header[3], 4);
    memcpy(Rel + 16, &Header[4], 4);
    const char *Secrecy = "Secrecy";
    for (int i = 0; Secrecy[i]; i++)
        Rel[24 + 2 * i] = (uint8_t)Secrecy[i];
    int64_t Five = 5;
    memcpy(Rel + 48, &Five, 8);
    uint8_t SaclBuffer[160];
    ACL *Sacl = NewAcl(SaclBuffer, sizeof(SaclBuffer));
    AddCallbackAce(Sacl, SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE, 0, 0, SeWorldSid, Rel, 56);
    Check(RtlValidAcl(Sacl), "se: resource attribute ACE is valid");
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_RESOURCE_ATTRIBUTE, "Secrecy");
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "Clearance");
    Op(&E, CONDITIONAL_TOKEN_LESS_EQUAL);
    Check(!CondAllowed(&E, false, Claimed, Sacl), "se: resource attribute above the user's clearance");
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_RESOURCE_ATTRIBUTE, "Secrecy");
    Int(&E, 5);
    Op(&E, CONDITIONAL_TOKEN_EQUALS);
    Check(CondAllowed(&E, false, Claimed, Sacl), "se: resource attribute compared to a literal");

    // Opaque callback data and malformed expressions fail closed.
    static const uint8_t Opaque[4] = { 'o', 'n', 'o', '!' };
    EXPR O;
    O.Length = 4;
    memcpy(O.Data, Opaque, 4);
    Check(!CondAllowed(&O, false, Claimed, NULL) && !CondAllowed(&O, true, Claimed, NULL),
          "se: opaque callback ACEs: allow never applies, deny always does");
    Begin(&E);
    Int(&E, 1);
    Int(&E, 2);
    Check(!CondAllowed(&E, false, Claimed, NULL) && !CondAllowed(&E, true, Claimed, NULL),
          "se: a malformed expression is UNKNOWN");

    // Copies keep the attributes; inheritance keeps the expression.
    TOKEN *Copy = NULL;
    Begin(&E);
    Text(&E, CONDITIONAL_TOKEN_USER_ATTRIBUTE, "Clearance");
    Int(&E, 3);
    Op(&E, CONDITIONAL_TOKEN_EQUALS);
    Check(NT_SUCCESS(SeDuplicateToken(Claimed, TokenImpersonation, SecurityImpersonation, false, &Copy)) &&
              Copy->Claims == Claimed->Claims && CondAllowed(&E, false, Copy, NULL),
          "se: duplicated tokens share their security attributes");
    uint8_t B[512];
    ACL *Parent = NewAcl(B, sizeof(B));
    AddCallbackAce(Parent, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                   GENERIC_READ, SeWorldSid, E.Data, E.Length);
    PSECURITY_DESCRIPTOR ParentSd = MakeSd(SeAliasAdminsSid, Parent, NULL), Child = NULL;
    Check(NT_SUCCESS(SeAssignSecurity(ParentSd, NULL, &Child, false, Claimed, &EventMapping, UserMode)) &&
              Allowed(Child, Claimed, EVENT_QUERY_STATE) && !Allowed(Child, User, EVENT_QUERY_STATE),
          "se: an inherited conditional ACE keeps its expression");
    SeReleaseSecurityDescriptor(Child);
    SeReleaseSecurityDescriptor(ParentSd);
    if (Copy)
        ObDereferenceObject(Copy);
    ObDereferenceObject(Claimed);
}

// --- Auto-inheritance -------------------------------------------------------------

// A named object under Parent (a directory body or NULL), referenced; its
// handle is closed by the caller. Explicit may be NULL.
static void *NamedObject(const WCHAR *Path, OBJECT_TYPE *Type, uint32_t Size, SECURITY_DESCRIPTOR *Explicit,
                         HANDLE *Handle)
{
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, Path);
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, Explicit);
    void *Object;
    *Handle = NULL;
    if (!NT_SUCCESS(ObCreateObject(KernelMode, Type, &Oa, Size, &Object)))
        return NULL;
    if (Type == ExEventObjectType)
        KeInitializeEvent(Object, NotificationEvent, false);
    if (!NT_SUCCESS(ObInsertObject(Object, 0, KernelMode, Handle)))
        return NULL;
    ObReferenceObjectByHandle(*Handle, 0, NULL, KernelMode, &Object, NULL);
    return Object;
}

// True if the object's DACL has an ACE for Sid (with INHERITED_ACE when
// Inherited, without it otherwise).
static bool HasAce(void *Object, PSID Sid, bool Inherited)
{
    PSECURITY_DESCRIPTOR Sd = ObGetObjectSecurity(Object);
    BOOLEAN Present = false, Defaulted;
    ACL *Dacl = NULL;
    bool Found = false;
    if (Sd)
        RtlGetDaclSecurityDescriptor(Sd, &Present, &Dacl, &Defaulted);
    for (uint32_t i = 0; Present && Dacl && i < Dacl->AceCount; i++) {
        ACE_HEADER *H;
        RtlGetAce(Dacl, i, (void **)&H);
        if (H->AceType == ACCESS_ALLOWED_ACE_TYPE && RtlEqualSid(RtlAceSid(H), Sid) &&
            !!(H->AceFlags & INHERITED_ACE) == Inherited)
            Found = true;
    }
    SeReleaseSecurityDescriptor(Sd);
    return Found;
}

static bool CanModify(void *Event, TOKEN *User)
{
    ACCESS_MASK G;
    return ObCheckObjectAccess(Event, EVENT_MODIFY_STATE, UserMode, User, &G) == STATUS_SUCCESS;
}

static void TestAutoInheritance(TOKEN *User)
{
    PSID UserSid = &TestUser;
    // \BaseNamedObjects\OnoInheritTest: everyone may read, and passes that
    // on to objects and subdirectories.
    uint8_t B1[96];
    ACL *Dacl = NewAcl(B1, sizeof(B1));
    RtlAddAccessAllowedAceEx(Dacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_READ,
                             SeWorldSid);
    RtlAddAccessAllowedAceEx(Dacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_ALL,
                             SeLocalSystemSid);
    SECURITY_DESCRIPTOR DirSd;
    RtlCreateSecurityDescriptor(&DirSd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetDaclSecurityDescriptor(&DirSd, true, Dacl, false);
    HANDLE Hd, Hs, H1, H2, H3, H4, H5 = NULL;
    void *Dir = NamedObject(u"\\BaseNamedObjects\\OnoInheritTest", ObpDirectoryObjectType, sizeof(OBJECT_DIRECTORY),
                            &DirSd, &Hd);
    Check(Dir != NULL, "se: create a directory for the auto-inheritance test");
    if (!Dir)
        return;
    void *Sub = NamedObject(u"\\BaseNamedObjects\\OnoInheritTest\\Sub", ObpDirectoryObjectType,
                            sizeof(OBJECT_DIRECTORY), NULL, &Hs);
    void *E1 = NamedObject(u"\\BaseNamedObjects\\OnoInheritTest\\E1", ExEventObjectType, sizeof(KEVENT), NULL, &H1);
    void *E2 = NamedObject(u"\\BaseNamedObjects\\OnoInheritTest\\Sub\\E2", ExEventObjectType, sizeof(KEVENT), NULL,
                           &H2);
    // E3: protected DACL. E4: its own ACE plus inheritance (AUTO_INHERIT_REQ).
    uint8_t B2[64], B3[64];
    ACL *Own3 = NewAcl(B2, sizeof(B2)), *Own4 = NewAcl(B3, sizeof(B3));
    RtlAddAccessAllowedAce(Own3, ACL_REVISION, SYNCHRONIZE, SeWorldSid);
    RtlAddAccessAllowedAce(Own4, ACL_REVISION, SYNCHRONIZE, SeAliasAdminsSid);
    SECURITY_DESCRIPTOR Sd3, Sd4;
    RtlCreateSecurityDescriptor(&Sd3, SECURITY_DESCRIPTOR_REVISION);
    RtlSetDaclSecurityDescriptor(&Sd3, true, Own3, false);
    Sd3.Control |= SE_DACL_PROTECTED;
    RtlCreateSecurityDescriptor(&Sd4, SECURITY_DESCRIPTOR_REVISION);
    RtlSetDaclSecurityDescriptor(&Sd4, true, Own4, false);
    Sd4.Control |= SE_DACL_AUTO_INHERIT_REQ;
    void *E3 = NamedObject(u"\\BaseNamedObjects\\OnoInheritTest\\E3", ExEventObjectType, sizeof(KEVENT), &Sd3, &H3);
    void *E4 = NamedObject(u"\\BaseNamedObjects\\OnoInheritTest\\E4", ExEventObjectType, sizeof(KEVENT), &Sd4, &H4);
    bool Made = Sub && E1 && E2 && E3 && E4;
    Check(Made, "se: create the auto-inheritance test tree");
    if (!Made)
        goto Close;
    Check(HasAce(E1, SeWorldSid, true) && HasAce(E2, SeWorldSid, true) && HasAce(E4, SeWorldSid, true) &&
              HasAce(E4, SeAliasAdminsSid, false) && !HasAce(E3, SeWorldSid, true) && !CanModify(E1, User),
          "se: children inherit, AUTO_INHERIT_REQ merges own and inherited ACEs");

    // The directory now gives the test user everything instead.
    uint8_t B4[96];
    ACL *NewDacl = NewAcl(B4, sizeof(B4));
    RtlAddAccessAllowedAceEx(NewDacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_ALL, UserSid);
    RtlAddAccessAllowedAceEx(NewDacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_ALL,
                             SeLocalSystemSid);
    PSECURITY_DESCRIPTOR Mod = MakeSd(SeAliasAdminsSid, NewDacl, NULL);
    NTSTATUS S = ObSetSecurityObjectEx(Dir, DACL_SECURITY_INFORMATION, Mod, SeSystemToken, KernelMode);
    SeReleaseSecurityDescriptor(Mod);
    Check(NT_SUCCESS(S), "se: change the directory's DACL");
    Check(CanModify(E1, User) && !HasAce(E1, SeWorldSid, true), "se: a parent's DACL change reaches its children");
    Check(CanModify(E2, User) && HasAce(Sub, UserSid, true) && !HasAce(E2, SeWorldSid, true),
          "se: ... and the children of its subdirectories");
    Check(!CanModify(E3, User) && HasAce(E3, SeWorldSid, false), "se: a protected DACL is left alone");
    Check(CanModify(E4, User) && HasAce(E4, SeAliasAdminsSid, false) && !HasAce(E4, SeWorldSid, true),
          "se: own ACEs are kept, inherited ones replaced");
    void *E5 = NamedObject(u"\\BaseNamedObjects\\OnoInheritTest\\Sub\\E5", ExEventObjectType, sizeof(KEVENT), NULL,
                           &H5);
    Check(E5 && CanModify(E5, User), "se: a new child inherits the new DACL");
    if (E5)
        ObDereferenceObject(E5);

    // Setting a child's DACL re-merges it with the parent: an ACE passed
    // back marked inherited cannot outlive the parent's DACL.
    uint8_t B5[96];
    ACL *Stale = NewAcl(B5, sizeof(B5));
    RtlAddAccessAllowedAce(Stale, ACL_REVISION, SYNCHRONIZE, SeAliasAdminsSid);
    RtlAddAccessAllowedAceEx(Stale, ACL_REVISION, INHERITED_ACE, EVENT_ALL_ACCESS, SeWorldSid);
    Mod = MakeSd(SeAliasAdminsSid, Stale, NULL);
    S = ObSetSecurityObjectEx(E1, DACL_SECURITY_INFORMATION, Mod, SeSystemToken, KernelMode);
    SeReleaseSecurityDescriptor(Mod);
    Check(NT_SUCCESS(S) && !HasAce(E1, SeWorldSid, true) && HasAce(E1, SeAliasAdminsSid, false) &&
              HasAce(E1, UserSid, true),
          "se: setting an auto-inherited DACL re-merges it with the parent");

    // Protecting a subdirectory stops what comes from above.
    uint8_t B6[64];
    ACL *Own = NewAcl(B6, sizeof(B6));
    RtlAddAccessAllowedAceEx(Own, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_ALL,
                             SeLocalSystemSid);
    Mod = MakeSd(SeAliasAdminsSid, Own, NULL);
    S = ObSetSecurityObjectEx(Sub, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, Mod,
                              SeSystemToken, KernelMode);
    SeReleaseSecurityDescriptor(Mod);
    Check(NT_SUCCESS(S) && !CanModify(E2, User) && !HasAce(Sub, UserSid, true),
          "se: a protected subdirectory passes on only its own ACEs");

Close:
    if (H5)
        ObCloseHandle(H5, KernelMode);
    void *Objects[] = { E4, E3, E2, E1, Sub, Dir };
    HANDLE Handles[] = { H4, H3, H2, H1, Hs, Hd };
    for (unsigned i = 0; i < 6; i++) {
        if (Objects[i])
            ObDereferenceObject(Objects[i]);
        if (Handles[i])
            ObCloseHandle(Handles[i], KernelMode);
    }
}

void SeRunSelfTests(void)
{
    if (!NT_SUCCESS(SeCreateLogonSession(&TestLogon))) {
        Check(false, "se: create the test logon session");
        return;
    }
    TOKEN *User = MakeUserToken(SeMediumMandatorySid, "se: create a medium-integrity user token");
    TOKEN *Low = MakeUserToken(SeLowMandatorySid, "se: create a low-integrity user token");
    if (!User || !Low)
        return;
    TestTokens(User);
    TestAccessCheck(User, Low);
    TestAssignment(User, Low);
    TestObjects(User);
    TestLogonSessions(User);
    TestRestricted(User);
    TestObjectAces(User);
    TestImpersonationScope(User);
    TestClientContexts(User);
    TestNoClimb(User);
    TestAppContainer(User);
    TestConditionalAces(User);
    TestAutoInheritance(User);
    ObDereferenceObject(Low);
    ObDereferenceObject(User);
    SeDeleteLogonSession(TestLogon);
    Check(SeLogonSessionTokenCount(TestLogon) == 0, "se: test logon session ends with its tokens");
}

