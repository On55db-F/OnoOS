// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// End-to-end tests of the security services added after the first round
// (onoinit.c has the earlier ones): AppContainer tokens and derived SIDs.

#include "onoinit.h"

static const GENERIC_MAPPING EventMapping = {
    STANDARD_RIGHTS_READ | EVENT_QUERY_STATE, STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE,
    STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE, EVENT_ALL_ACCESS,
};

static bool QueryU32(HANDLE Token, TOKEN_INFORMATION_CLASS Class, ULONG *Value)
{
    ULONG Length = 0;
    return NT_SUCCESS(NtQueryInformationToken(Token, Class, Value, sizeof(*Value), &Length));
}

// --- AppContainers -----------------------------------------------------------------

bool CheckAppContainers(void)
{
    uint8_t Package[SECURITY_MAX_SID_SIZE], Package2[SECURITY_MAX_SID_SIZE], Cap[SECURITY_MAX_SID_SIZE];
    if (!NT_SUCCESS(RtlDeriveAppContainerSidFromName(u"Ono.TestApp", Package)) ||
        !NT_SUCCESS(RtlDeriveAppContainerSidFromName(u"ono.testapp", Package2)) || !RtlEqualSid(Package, Package2) ||
        *RtlSubAuthorityCountSid(Package) != SECURITY_APP_PACKAGE_RID_COUNT ||
        *RtlSubAuthoritySid(Package, 0) != SECURITY_APP_PACKAGE_BASE_RID)
        TEST_FAIL("RtlDeriveAppContainerSidFromName");
    if (!NT_SUCCESS(RtlDeriveAppContainerSidFromName(u"Ono.OtherApp", Package2)) || RtlEqualSid(Package, Package2))
        TEST_FAIL("different names give different packages");
    if (!NT_SUCCESS(RtlDeriveCapabilitySidFromName(u"internetClient", Cap)) ||
        *RtlSubAuthorityCountSid(Cap) != SECURITY_CAPABILITY_RID_COUNT + 1 ||
        *RtlSubAuthoritySid(Cap, 1) != SECURITY_CAPABILITY_APP_RID)
        TEST_FAIL("RtlDeriveCapabilitySidFromName");
    if (RtlDeriveAppContainerSidFromName(u"", Package2) != STATUS_INVALID_PARAMETER)
        TEST_FAIL("empty package name refused");

    HANDLE Process, Box = NULL, Narrow = NULL;
    if (!NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &Process)))
        TEST_FAIL("open the process token");
    SID_AND_ATTRIBUTES Caps[1] = { { Cap, SE_GROUP_ENABLED } };
    if (NtCreateLowBoxToken(&Box, Process, TOKEN_ALL_ACCESS, NULL, Package, 1, Caps, 1, &Process) !=
            STATUS_NOT_SUPPORTED ||
        NtCreateLowBoxToken(&Box, Process, TOKEN_ALL_ACCESS, NULL, Cap, 0, NULL, 0, NULL) != STATUS_INVALID_PARAMETER)
        TEST_FAIL("NtCreateLowBoxToken refuses bad arguments");
    if (!NT_SUCCESS(NtCreateLowBoxToken(&Box, Process, TOKEN_ALL_ACCESS, NULL, Package, 1, Caps, 0, NULL)))
        TEST_FAIL("NtCreateLowBoxToken");

    ULONG IsContainer = 0, Number = 0, Length = 0;
    uint64_t Buffer[32];
    if (!QueryU32(Box, TokenIsAppContainer, &IsContainer) || !IsContainer ||
        !QueryU32(Box, TokenAppContainerNumber, &Number) || !Number ||
        !QueryU32(Process, TokenIsAppContainer, &IsContainer) || IsContainer)
        TEST_FAIL("TokenIsAppContainer / TokenAppContainerNumber");
    if (!NT_SUCCESS(NtQueryInformationToken(Box, TokenAppContainerSid, Buffer, sizeof(Buffer), &Length)) ||
        !((TOKEN_APPCONTAINER_INFORMATION *)Buffer)->TokenAppContainer ||
        !RtlEqualSid(((TOKEN_APPCONTAINER_INFORMATION *)Buffer)->TokenAppContainer, Package))
        TEST_FAIL("TokenAppContainerSid");
    if (!NT_SUCCESS(NtQueryInformationToken(Box, TokenCapabilities, Buffer, sizeof(Buffer), &Length)) ||
        ((TOKEN_GROUPS *)Buffer)->GroupCount != 1 || !RtlEqualSid(((TOKEN_GROUPS *)Buffer)->Groups[0].Sid, Cap))
        TEST_FAIL("TokenCapabilities");
    TOKEN_MANDATORY_LABEL *Label = (TOKEN_MANDATORY_LABEL *)Buffer;
    if (!NT_SUCCESS(NtQueryInformationToken(Box, TokenIntegrityLevel, Buffer, sizeof(Buffer), &Length)) ||
        *RtlSubAuthoritySid(Label->Label.Sid, 0) != SECURITY_MANDATORY_LOW_RID)
        TEST_FAIL("AppContainer tokens run at low integrity");

    // From inside the container: same package, fewer capabilities only.
    if (!NT_SUCCESS(NtCreateLowBoxToken(&Narrow, Box, TOKEN_ALL_ACCESS, NULL, Package, 0, NULL, 0, NULL)) ||
        NtCreateLowBoxToken(&Process, Box, TOKEN_ALL_ACCESS, NULL, Package2, 0, NULL, 0, NULL) != STATUS_ACCESS_DENIED)
        TEST_FAIL("an AppContainer token cannot leave its package");

    // The access check through NtAccessCheck: the user and the package must
    // both be granted. An identification-level copy for the check.
    HANDLE Client = NULL;
    SECURITY_QUALITY_OF_SERVICE Qos = { sizeof(Qos), SecurityIdentification, SECURITY_STATIC_TRACKING, false, 0 };
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, NULL);
    Oa.SecurityQualityOfService = &Qos;
    if (!NT_SUCCESS(NtDuplicateToken(Box, TOKEN_QUERY, &Oa, false, TokenImpersonation, &Client)))
        TEST_FAIL("identification copy of an AppContainer token");
    static SID System = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { SECURITY_LOCAL_SYSTEM_RID } };
    static SID LowLabel = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_LOW_RID } };
    uint8_t DaclBuffer[256], SaclBuffer[64];
    ACL *Dacl = (ACL *)DaclBuffer, *Sacl = (ACL *)SaclBuffer;
    RtlCreateAcl(Dacl, sizeof(DaclBuffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, &System);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_QUERY_STATE, Package);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_MODIFY_STATE, Package2);
    RtlCreateAcl(Sacl, sizeof(SaclBuffer), ACL_REVISION);
    RtlAddMandatoryAce(Sacl, ACL_REVISION, 0, &LowLabel, SYSTEM_MANDATORY_LABEL_ACE_TYPE,
                       SYSTEM_MANDATORY_LABEL_NO_WRITE_UP);
    SECURITY_DESCRIPTOR Sd;
    RtlCreateSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Sd, &System, false);
    RtlSetGroupSecurityDescriptor(&Sd, &System, false);
    RtlSetDaclSecurityDescriptor(&Sd, true, Dacl, false);
    RtlSetSaclSecurityDescriptor(&Sd, true, Sacl, false);
    struct { PRIVILEGE_SET Set; LUID_AND_ATTRIBUTES More; } Privileges;
    ULONG SetLength = sizeof(Privileges);
    ACCESS_MASK Granted = 0;
    NTSTATUS Result = 0;
    if (!NT_SUCCESS(NtAccessCheck(&Sd, Client, MAXIMUM_ALLOWED, &EventMapping, &Privileges.Set, &SetLength, &Granted,
                                  &Result)) ||
        Result != STATUS_SUCCESS || Granted != EVENT_QUERY_STATE)
        TEST_FAIL("AppContainer access check: user and package both needed");

    NtClose(Client);
    NtClose(Narrow);
    NtClose(Box);
    NtClose(Process);
    return true;
}

// --- Security attributes and conditional ACEs ------------------------------------------

bool CheckConditionalAces(void)
{
    // The process token gets Clearance = 3 (SeTcbPrivilege: onoinit is SYSTEM).
    HANDLE Token;
    if (!NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), TOKEN_ALL_ACCESS, &Token)))
        TEST_FAIL("open the process token");
    HANDLE Copy;
    if (!NT_SUCCESS(NtDuplicateToken(Token, TOKEN_ALL_ACCESS, NULL, false, TokenPrimary, &Copy)))
        TEST_FAIL("copy the process token");
    NtClose(Token);
    static const WCHAR Name[] = u"Clearance", Label[] = u"Team", Ono[] = u"ono";
    int64_t Three = 3;
    WCHAR *Strings[1] = { (WCHAR *)Ono };
    CLAIM_SECURITY_ATTRIBUTE_V1 A[2] = { 0 };
    A[0].Name = (WCHAR *)Name;
    A[0].ValueType = CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64;
    A[0].ValueCount = 1;
    A[0].Values.pInt64 = &Three;
    A[1].Name = (WCHAR *)Label;
    A[1].ValueType = CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING;
    A[1].ValueCount = 1;
    A[1].Values.ppString = Strings;
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION Info = { CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1, 0, 2, A };
    if (!NT_SUCCESS(NtSetInformationToken(Copy, TokenSecurityAttributes, &Info, sizeof(Info))))
        TEST_FAIL("NtSetInformationToken(TokenSecurityAttributes)");
    A[0].ValueType = CLAIM_SECURITY_ATTRIBUTE_TYPE_FQBN;
    if (NtSetInformationToken(Copy, TokenSecurityAttributes, &Info, sizeof(Info)) != STATUS_NOT_SUPPORTED)
        TEST_FAIL("FQBN attributes refused");
    uint64_t Buffer[64];
    ULONG Length = 0;
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION *Out = (CLAIM_SECURITY_ATTRIBUTES_INFORMATION *)Buffer;
    if (!NT_SUCCESS(NtQueryInformationToken(Copy, TokenSecurityAttributes, Buffer, sizeof(Buffer), &Length)) ||
        Out->AttributeCount != 2 || Out->pAttributeV1[0].Values.pInt64[0] != 3 ||
        Out->pAttributeV1[1].ValueType != CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING ||
        Out->pAttributeV1[1].Values.ppString[0][0] != 'o' || Out->pAttributeV1[1].Name[0] != 'T')
        TEST_FAIL("NtQueryInformationToken(TokenSecurityAttributes)");

    // A conditional ACE: allow EVENT_QUERY_STATE to Everyone if
    // (@User.Clearance >= 2 && @User.Team == "ONO").
    uint8_t Expr[128];
    uint32_t N = 0;
    uint32_t Sig = CONDITIONAL_ACE_SIGNATURE, L;
    memcpy(Expr + N, &Sig, 4), N += 4;
    Expr[N++] = CONDITIONAL_TOKEN_USER_ATTRIBUTE;
    L = 18, memcpy(Expr + N, &L, 4), N += 4;
    for (int i = 0; i < 9; i++)
        Expr[N++] = (uint8_t)Name[i], Expr[N++] = 0;
    Expr[N++] = CONDITIONAL_TOKEN_INT64;
    int64_t Two = 2;
    memcpy(Expr + N, &Two, 8), N += 8;
    Expr[N++] = 3, Expr[N++] = 2;
    Expr[N++] = CONDITIONAL_TOKEN_GREATER_EQUAL;
    Expr[N++] = CONDITIONAL_TOKEN_USER_ATTRIBUTE;
    L = 8, memcpy(Expr + N, &L, 4), N += 4;
    for (int i = 0; i < 4; i++)
        Expr[N++] = (uint8_t)Label[i], Expr[N++] = 0;
    Expr[N++] = CONDITIONAL_TOKEN_UNICODE_STRING;
    L = 6, memcpy(Expr + N, &L, 4), N += 4;
    Expr[N++] = 'O', Expr[N++] = 0, Expr[N++] = 'N', Expr[N++] = 0, Expr[N++] = 'O', Expr[N++] = 0;
    Expr[N++] = CONDITIONAL_TOKEN_EQUALS;
    Expr[N++] = CONDITIONAL_TOKEN_AND;
    while (N & 3)
        Expr[N++] = 0;

    static SID World = { SID_REVISION, 1, SECURITY_WORLD_SID_AUTHORITY, { SECURITY_WORLD_RID } };
    static SID System = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { SECURITY_LOCAL_SYSTEM_RID } };
    uint8_t DaclBuffer[256];
    ACL *Dacl = (ACL *)DaclBuffer;
    RtlCreateAcl(Dacl, sizeof(DaclBuffer), ACL_REVISION);
    ACCESS_ALLOWED_ACE *Ace = (ACCESS_ALLOWED_ACE *)(Dacl + 1);
    Ace->Header.AceType = ACCESS_ALLOWED_CALLBACK_ACE_TYPE;
    Ace->Header.AceFlags = 0;
    Ace->Header.AceSize = (uint16_t)(8 + RtlLengthSid(&World) + N);
    Ace->Mask = EVENT_QUERY_STATE;
    memcpy(&Ace->SidStart, &World, RtlLengthSid(&World));
    memcpy((uint8_t *)&Ace->SidStart + RtlLengthSid(&World), Expr, N);
    Dacl->AceCount = 1;
    if (!RtlValidAcl(Dacl))
        TEST_FAIL("a conditional ACE is a valid ACE");
    SECURITY_DESCRIPTOR Sd;
    RtlCreateSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Sd, &System, false);
    RtlSetGroupSecurityDescriptor(&Sd, &System, false);
    RtlSetDaclSecurityDescriptor(&Sd, true, Dacl, false);

    HANDLE WithClaims, Without;
    SECURITY_QUALITY_OF_SERVICE Qos = { sizeof(Qos), SecurityIdentification, SECURITY_STATIC_TRACKING, false, 0 };
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, NULL);
    Oa.SecurityQualityOfService = &Qos;
    if (!NT_SUCCESS(NtDuplicateToken(Copy, TOKEN_QUERY, &Oa, false, TokenImpersonation, &WithClaims)) ||
        !NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), TOKEN_DUPLICATE, &Token)) ||
        !NT_SUCCESS(NtDuplicateToken(Token, TOKEN_QUERY, &Oa, false, TokenImpersonation, &Without)))
        TEST_FAIL("client tokens for the conditional check");
    NtClose(Token);
    struct { PRIVILEGE_SET Set; LUID_AND_ATTRIBUTES More; } Privileges;
    ULONG SetLength = sizeof(Privileges);
    ACCESS_MASK Granted = 0;
    NTSTATUS Result = 0;
    if (!NT_SUCCESS(NtAccessCheck(&Sd, WithClaims, EVENT_QUERY_STATE, &EventMapping, &Privileges.Set, &SetLength,
                                  &Granted, &Result)) || Result != STATUS_SUCCESS)
        TEST_FAIL("conditional ACE grants when the expression is TRUE");
    if (!NT_SUCCESS(NtAccessCheck(&Sd, Without, EVENT_QUERY_STATE, &EventMapping, &Privileges.Set, &SetLength,
                                  &Granted, &Result)) || Result != STATUS_ACCESS_DENIED)
        TEST_FAIL("conditional ACE does not grant without the attributes");

    // An event protected by it keeps the ACE through the object manager.
    HANDLE Event;
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, &Sd);
    uint64_t SdBuffer[64];
    if (!NT_SUCCESS(NtCreateEvent(&Event, EVENT_ALL_ACCESS, &Oa, NotificationEvent, false)) ||
        !NT_SUCCESS(NtQuerySecurityObject(Event, DACL_SECURITY_INFORMATION, SdBuffer, sizeof(SdBuffer), &Length)))
        TEST_FAIL("object with a conditional ACE");
    BOOLEAN Present, Defaulted;
    ACL *Kept = NULL;
    void *First = NULL;
    if (!NT_SUCCESS(RtlGetDaclSecurityDescriptor(SdBuffer, &Present, &Kept, &Defaulted)) || !Kept ||
        !NT_SUCCESS(RtlGetAce(Kept, 0, &First)) || ((ACE_HEADER *)First)->AceType != ACCESS_ALLOWED_CALLBACK_ACE_TYPE ||
        memcmp((uint8_t *)First + 8 + RtlLengthSid(&World), Expr, N) != 0)
        TEST_FAIL("the kernel keeps the conditional expression");

    NtClose(Event);
    NtClose(Without);
    NtClose(WithClaims);
    NtClose(Copy);
    return true;
}
