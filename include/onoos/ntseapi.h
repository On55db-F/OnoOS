// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// NT security model types shared by the kernel (security reference monitor)
// and the user-mode DLLs: security identifiers (SIDs), access control lists
// (ACLs) and entries (ACEs), security descriptors, access tokens and
// privileges.
//
// Names, numeric values and x64 layouts follow the public Microsoft Learn
// documentation of the Windows security API ("Access Control", "Security
// Identifiers", "Well-known SIDs", "ACL", "ACE_HEADER", "SECURITY_DESCRIPTOR",
// "Privilege Constants", "TOKEN_INFORMATION_CLASS", "Mandatory Integrity
// Control") and the [MS-DTYP] specification. Written for OnoOS from that
// documentation only.

#ifndef ONOOS_NTSEAPI_H
#define ONOOS_NTSEAPI_H

#include <onoos/ntdef.h>

// --- Locally unique identifiers --------------------------------------------

typedef struct {
    uint32_t LowPart;
    int32_t HighPart;
} LUID;

// Attributes are packed on 4 bytes, as documented (12-byte entries).
typedef struct __attribute__((packed, aligned(4))) {
    LUID Luid;
    uint32_t Attributes;
} LUID_AND_ATTRIBUTES;

_Static_assert(sizeof(LUID_AND_ATTRIBUTES) == 12, "LUID_AND_ATTRIBUTES layout");

// Logon session of the local system account.
#define SYSTEM_LUID           { 0x3E7, 0 }
#define ANONYMOUS_LOGON_LUID  { 0x3E6, 0 }
#define LOCALSERVICE_LUID     { 0x3E5, 0 }
#define NETWORKSERVICE_LUID   { 0x3E4, 0 }

// --- Security identifiers --------------------------------------------------

typedef struct {
    uint8_t Value[6];             // big endian
} SID_IDENTIFIER_AUTHORITY;

typedef struct {
    uint8_t Revision;
    uint8_t SubAuthorityCount;
    SID_IDENTIFIER_AUTHORITY IdentifierAuthority;
    uint32_t SubAuthority[1];     // SubAuthorityCount entries
} SID;

typedef void *PSID;

#define SID_REVISION                 1
#define SID_MAX_SUB_AUTHORITIES      15
#define SECURITY_MAX_SID_SIZE        (8 + SID_MAX_SUB_AUTHORITIES * 4)

typedef struct {
    PSID Sid;
    uint32_t Attributes;
} SID_AND_ATTRIBUTES;

_Static_assert(sizeof(SID_AND_ATTRIBUTES) == 16, "x64 SID_AND_ATTRIBUTES layout");

#define SECURITY_NULL_SID_AUTHORITY         { { 0, 0, 0, 0, 0, 0 } }
#define SECURITY_WORLD_SID_AUTHORITY        { { 0, 0, 0, 0, 0, 1 } }
#define SECURITY_LOCAL_SID_AUTHORITY        { { 0, 0, 0, 0, 0, 2 } }
#define SECURITY_CREATOR_SID_AUTHORITY      { { 0, 0, 0, 0, 0, 3 } }
#define SECURITY_NT_AUTHORITY               { { 0, 0, 0, 0, 0, 5 } }
#define SECURITY_MANDATORY_LABEL_AUTHORITY  { { 0, 0, 0, 0, 0, 16 } }
#define SECURITY_APP_PACKAGE_AUTHORITY      { { 0, 0, 0, 0, 0, 15 } }

#define SECURITY_NULL_RID                   0x00000000u
#define SECURITY_WORLD_RID                  0x00000000u   // S-1-1-0 Everyone
#define SECURITY_LOCAL_RID                  0x00000000u   // S-1-2-0 Local
#define SECURITY_LOCAL_LOGON_RID            0x00000001u   // S-1-2-1 Console logon
#define SECURITY_CREATOR_OWNER_RID          0x00000000u   // S-1-3-0
#define SECURITY_CREATOR_GROUP_RID          0x00000001u   // S-1-3-1
#define SECURITY_CREATOR_OWNER_RIGHTS_RID   0x00000004u   // S-1-3-4 Owner rights

#define SECURITY_DIALUP_RID                 0x00000001u
#define SECURITY_NETWORK_RID                0x00000002u
#define SECURITY_BATCH_RID                  0x00000003u
#define SECURITY_INTERACTIVE_RID            0x00000004u   // S-1-5-4
#define SECURITY_LOGON_IDS_RID              0x00000005u   // S-1-5-5-X-Y
#define SECURITY_SERVICE_RID                0x00000006u   // S-1-5-6
#define SECURITY_ANONYMOUS_LOGON_RID        0x00000007u   // S-1-5-7
#define SECURITY_PRINCIPAL_SELF_RID         0x0000000Au
#define SECURITY_AUTHENTICATED_USER_RID     0x0000000Bu   // S-1-5-11
#define SECURITY_RESTRICTED_CODE_RID        0x0000000Cu
#define SECURITY_LOCAL_SYSTEM_RID           0x00000012u   // S-1-5-18
#define SECURITY_LOCAL_SERVICE_RID          0x00000013u   // S-1-5-19
#define SECURITY_NETWORK_SERVICE_RID        0x00000014u   // S-1-5-20
#define SECURITY_BUILTIN_DOMAIN_RID         0x00000020u   // S-1-5-32

#define DOMAIN_ALIAS_RID_ADMINS             0x00000220u   // S-1-5-32-544
#define DOMAIN_ALIAS_RID_USERS              0x00000221u   // S-1-5-32-545
#define DOMAIN_ALIAS_RID_GUESTS             0x00000222u   // S-1-5-32-546

// AppContainers (S-1-15-2-*) and capabilities (S-1-15-3-*), Microsoft Learn
// "Well-known SIDs" and "AppContainer isolation". A package SID is
// S-1-15-2 followed by SECURITY_APP_PACKAGE_RID_COUNT - 1 values derived
// from the package name; a capability is S-1-15-3-N for the well-known
// ones, S-1-15-3-1024 followed by 8 values derived from its name for the
// others (ntdll RtlDeriveAppContainerSidFromName / RtlDeriveCapabilitySidFromName).
#define SECURITY_APP_PACKAGE_BASE_RID                   0x00000002u
#define SECURITY_CAPABILITY_BASE_RID                    0x00000003u
#define SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE            0x00000001u   // S-1-15-2-1 ALL APPLICATION PACKAGES
#define SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE 0x00000002u   // S-1-15-2-2
#define SECURITY_APP_PACKAGE_RID_COUNT                  8u
#define SECURITY_CAPABILITY_APP_RID                     0x00000400u   // S-1-15-3-1024-...
#define SECURITY_CAPABILITY_RID_COUNT                   9u            // derived capability SIDs
#define SECURITY_CAPABILITY_INTERNET_CLIENT             1u
#define SECURITY_CAPABILITY_INTERNET_CLIENT_SERVER      2u
#define SECURITY_CAPABILITY_PRIVATE_NETWORK_CLIENT_SERVER 3u
#define SECURITY_CAPABILITY_PICTURES_LIBRARY            4u
#define SECURITY_CAPABILITY_VIDEOS_LIBRARY              5u
#define SECURITY_CAPABILITY_MUSIC_LIBRARY               6u
#define SECURITY_CAPABILITY_DOCUMENTS_LIBRARY           7u
#define SECURITY_CAPABILITY_ENTERPRISE_AUTHENTICATION   8u
#define SECURITY_CAPABILITY_SHARED_USER_CERTIFICATES    9u
#define SECURITY_CAPABILITY_REMOVABLE_STORAGE           10u
#define SECURITY_CAPABILITY_APPOINTMENTS                11u
#define SECURITY_CAPABILITY_CONTACTS                    12u

// Integrity levels (S-1-16-X).
#define SECURITY_MANDATORY_UNTRUSTED_RID          0x00000000u
#define SECURITY_MANDATORY_LOW_RID                0x00001000u
#define SECURITY_MANDATORY_MEDIUM_RID             0x00002000u
#define SECURITY_MANDATORY_MEDIUM_PLUS_RID        0x00002100u
#define SECURITY_MANDATORY_HIGH_RID               0x00003000u
#define SECURITY_MANDATORY_SYSTEM_RID             0x00004000u
#define SECURITY_MANDATORY_PROTECTED_PROCESS_RID  0x00005000u

// --- Access control entries and lists --------------------------------------

typedef struct {
    uint8_t AceType;
    uint8_t AceFlags;
    uint16_t AceSize;
} ACE_HEADER;

#define ACCESS_ALLOWED_ACE_TYPE          0x00
#define ACCESS_DENIED_ACE_TYPE           0x01
#define SYSTEM_AUDIT_ACE_TYPE            0x02
#define SYSTEM_ALARM_ACE_TYPE            0x03
#define ACCESS_ALLOWED_OBJECT_ACE_TYPE   0x05
#define ACCESS_DENIED_OBJECT_ACE_TYPE    0x06
#define SYSTEM_AUDIT_OBJECT_ACE_TYPE     0x07
#define ACCESS_ALLOWED_CALLBACK_ACE_TYPE 0x09
#define ACCESS_DENIED_CALLBACK_ACE_TYPE  0x0A
#define ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE 0x0B
#define ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE  0x0C
#define SYSTEM_AUDIT_CALLBACK_ACE_TYPE          0x0D
#define SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE   0x0F
#define SYSTEM_MANDATORY_LABEL_ACE_TYPE  0x11
#define SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE 0x12

// AceFlags.
#define OBJECT_INHERIT_ACE          0x01
#define CONTAINER_INHERIT_ACE       0x02
#define NO_PROPAGATE_INHERIT_ACE    0x04
#define INHERIT_ONLY_ACE            0x08
#define INHERITED_ACE               0x10
#define VALID_INHERIT_FLAGS         0x1F
#define SUCCESSFUL_ACCESS_ACE_FLAG  0x40
#define FAILED_ACCESS_ACE_FLAG      0x80

// ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, SYSTEM_AUDIT_ACE and
// SYSTEM_MANDATORY_LABEL_ACE share this layout: the SID starts at SidStart.
typedef struct {
    ACE_HEADER Header;
    ACCESS_MASK Mask;
    uint32_t SidStart;
} ACCESS_ALLOWED_ACE;

typedef ACCESS_ALLOWED_ACE ACCESS_DENIED_ACE;
typedef ACCESS_ALLOWED_ACE SYSTEM_AUDIT_ACE;
typedef ACCESS_ALLOWED_ACE SYSTEM_MANDATORY_LABEL_ACE;

// Object ACEs (ACCESS_ALLOWED_OBJECT_ACE, ACCESS_DENIED_OBJECT_ACE,
// SYSTEM_AUDIT_OBJECT_ACE): after Flags come the GUIDs that Flags says are
// present, then the SID. They need an ACL of revision ACL_REVISION_DS.
typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
} SE_GUID;
_Static_assert(sizeof(SE_GUID) == 16, "GUID layout");

#define ACE_OBJECT_TYPE_PRESENT            0x1u
#define ACE_INHERITED_OBJECT_TYPE_PRESENT  0x2u

typedef struct {
    ACE_HEADER Header;
    ACCESS_MASK Mask;
    uint32_t Flags;
    SE_GUID ObjectType;           // only if ACE_OBJECT_TYPE_PRESENT
    SE_GUID InheritedObjectType;  // only if ACE_INHERITED_OBJECT_TYPE_PRESENT
    uint32_t SidStart;            // real place depends on Flags
} ACCESS_ALLOWED_OBJECT_ACE;
typedef ACCESS_ALLOWED_OBJECT_ACE ACCESS_DENIED_OBJECT_ACE;
typedef ACCESS_ALLOWED_OBJECT_ACE SYSTEM_AUDIT_OBJECT_ACE;

// One entry of the object type list given to NtAccessCheckByType: a tree
// in pre-order, Level 0 is the object itself (at most one), 1 its property
// sets, 2 their properties, and so on up to ACCESS_MAX_LEVEL.
typedef struct {
    uint16_t Level;
    uint16_t Sbz;
    SE_GUID *ObjectType;
} OBJECT_TYPE_LIST;
_Static_assert(sizeof(OBJECT_TYPE_LIST) == 16, "x64 OBJECT_TYPE_LIST layout");

#define ACCESS_OBJECT_GUID        0
#define ACCESS_PROPERTY_SET_GUID  1
#define ACCESS_PROPERTY_GUID      2
#define ACCESS_MAX_LEVEL          4

// Callback ACEs (ACCESS_ALLOWED_CALLBACK_ACE and the others above) have the
// layout of the plain or object ACE of the same kind, followed by
// application data up to AceSize. Application data starting with
// "artx" is a conditional expression ([MS-DTYP] 2.4.4.17), evaluated by
// the access check; other application data is opaque to the kernel.
#define CONDITIONAL_ACE_SIGNATURE 0x78747261u   // "artx", little endian

// Conditional expression tokens ([MS-DTYP] 2.4.4.17.4 - 2.4.4.17.8).
#define CONDITIONAL_TOKEN_PADDING        0x00
#define CONDITIONAL_TOKEN_INT8           0x01   // QWORD value, BYTE sign, BYTE base
#define CONDITIONAL_TOKEN_INT16          0x02
#define CONDITIONAL_TOKEN_INT32          0x03
#define CONDITIONAL_TOKEN_INT64          0x04
#define CONDITIONAL_TOKEN_UNICODE_STRING 0x10   // DWORD byte length, UTF-16 characters
#define CONDITIONAL_TOKEN_OCTET_STRING   0x18   // DWORD byte length, bytes
#define CONDITIONAL_TOKEN_COMPOSITE      0x50   // DWORD byte length, literal tokens
#define CONDITIONAL_TOKEN_SID            0x51   // DWORD byte length, SID
#define CONDITIONAL_TOKEN_EQUALS         0x80
#define CONDITIONAL_TOKEN_NOT_EQUALS     0x81
#define CONDITIONAL_TOKEN_LESS           0x82
#define CONDITIONAL_TOKEN_LESS_EQUAL     0x83
#define CONDITIONAL_TOKEN_GREATER        0x84
#define CONDITIONAL_TOKEN_GREATER_EQUAL  0x85
#define CONDITIONAL_TOKEN_CONTAINS       0x86
#define CONDITIONAL_TOKEN_EXISTS         0x87
#define CONDITIONAL_TOKEN_ANY_OF         0x88
#define CONDITIONAL_TOKEN_MEMBER_OF      0x89
#define CONDITIONAL_TOKEN_DEVICE_MEMBER_OF 0x8A
#define CONDITIONAL_TOKEN_MEMBER_OF_ANY  0x8B
#define CONDITIONAL_TOKEN_DEVICE_MEMBER_OF_ANY 0x8C
#define CONDITIONAL_TOKEN_NOT_EXISTS     0x8D
#define CONDITIONAL_TOKEN_NOT_CONTAINS   0x8E
#define CONDITIONAL_TOKEN_NOT_ANY_OF     0x8F
#define CONDITIONAL_TOKEN_NOT_MEMBER_OF  0x90
#define CONDITIONAL_TOKEN_NOT_DEVICE_MEMBER_OF 0x91
#define CONDITIONAL_TOKEN_NOT_MEMBER_OF_ANY 0x92
#define CONDITIONAL_TOKEN_NOT_DEVICE_MEMBER_OF_ANY 0x93
#define CONDITIONAL_TOKEN_AND            0xA0
#define CONDITIONAL_TOKEN_OR             0xA1
#define CONDITIONAL_TOKEN_NOT            0xA2
#define CONDITIONAL_TOKEN_LOCAL_ATTRIBUTE    0xF8  // DWORD byte length, UTF-16 name
#define CONDITIONAL_TOKEN_USER_ATTRIBUTE     0xF9
#define CONDITIONAL_TOKEN_RESOURCE_ATTRIBUTE 0xFA
#define CONDITIONAL_TOKEN_DEVICE_ATTRIBUTE   0xFB

// Security attributes (claims): CLAIM_SECURITY_ATTRIBUTES_INFORMATION and
// the relative form kept in SYSTEM_RESOURCE_ATTRIBUTE_ACEs (Microsoft
// Learn, CLAIM_SECURITY_ATTRIBUTE_V1 / CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1).
#define CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64        0x0001
#define CLAIM_SECURITY_ATTRIBUTE_TYPE_UINT64       0x0002
#define CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING       0x0003
#define CLAIM_SECURITY_ATTRIBUTE_TYPE_FQBN         0x0004
#define CLAIM_SECURITY_ATTRIBUTE_TYPE_SID          0x0005
#define CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN      0x0006
#define CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING 0x0010

#define CLAIM_SECURITY_ATTRIBUTE_NON_INHERITABLE      0x0001u
#define CLAIM_SECURITY_ATTRIBUTE_VALUE_CASE_SENSITIVE 0x0002u
#define CLAIM_SECURITY_ATTRIBUTE_USE_FOR_DENY_ONLY    0x0004u
#define CLAIM_SECURITY_ATTRIBUTE_DISABLED_BY_DEFAULT  0x0008u
#define CLAIM_SECURITY_ATTRIBUTE_DISABLED             0x0010u
#define CLAIM_SECURITY_ATTRIBUTE_MANDATORY            0x0020u
#define CLAIM_SECURITY_ATTRIBUTE_VALID_FLAGS          0x003Fu

#define CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1 1

typedef struct {
    void *pValue;
    uint32_t ValueLength;
} CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE;

typedef struct {
    WCHAR *Name;
    uint16_t ValueType;
    uint16_t Reserved;
    uint32_t Flags;
    uint32_t ValueCount;
    union {
        int64_t *pInt64;
        uint64_t *pUint64;
        WCHAR **ppString;
        CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE *pOctetString;
    } Values;
} CLAIM_SECURITY_ATTRIBUTE_V1;
_Static_assert(sizeof(CLAIM_SECURITY_ATTRIBUTE_V1) == 32, "x64 CLAIM_SECURITY_ATTRIBUTE_V1 layout");

typedef struct {
    uint16_t Version;
    uint16_t Reserved;
    uint32_t AttributeCount;
    CLAIM_SECURITY_ATTRIBUTE_V1 *pAttributeV1;
} CLAIM_SECURITY_ATTRIBUTES_INFORMATION;
_Static_assert(sizeof(CLAIM_SECURITY_ATTRIBUTES_INFORMATION) == 16, "x64 CLAIM_SECURITY_ATTRIBUTES_INFORMATION layout");

// In a SYSTEM_RESOURCE_ATTRIBUTE_ACE, after the SID: offsets are from the
// start of this structure. Integer values are 8 bytes at their offset,
// strings NUL-terminated UTF-16, SIDs and octet strings a DWORD length then
// the bytes.
typedef struct {
    uint32_t Name;
    uint16_t ValueType;
    uint16_t Reserved;
    uint32_t Flags;
    uint32_t ValueCount;
    uint32_t Values[1];
} CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1;

// Mask of a SYSTEM_MANDATORY_LABEL_ACE: the integrity policy.
#define SYSTEM_MANDATORY_LABEL_NO_WRITE_UP     0x1u
#define SYSTEM_MANDATORY_LABEL_NO_READ_UP      0x2u
#define SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP   0x4u
#define SYSTEM_MANDATORY_LABEL_VALID_MASK      0x7u

typedef struct {
    uint8_t AclRevision;
    uint8_t Sbz1;
    uint16_t AclSize;             // bytes, header and ACEs
    uint16_t AceCount;
    uint16_t Sbz2;
} ACL;

#define ACL_REVISION     2
#define ACL_REVISION_DS  4
#define MIN_ACL_REVISION ACL_REVISION
#define MAX_ACL_REVISION ACL_REVISION_DS

// --- Security descriptors -------------------------------------------------

typedef uint16_t SECURITY_DESCRIPTOR_CONTROL;

#define SE_OWNER_DEFAULTED          0x0001u
#define SE_GROUP_DEFAULTED          0x0002u
#define SE_DACL_PRESENT             0x0004u
#define SE_DACL_DEFAULTED           0x0008u
#define SE_SACL_PRESENT             0x0010u
#define SE_SACL_DEFAULTED           0x0020u
#define SE_DACL_AUTO_INHERIT_REQ    0x0100u
#define SE_SACL_AUTO_INHERIT_REQ    0x0200u
#define SE_DACL_AUTO_INHERITED      0x0400u
#define SE_SACL_AUTO_INHERITED      0x0800u
#define SE_DACL_PROTECTED           0x1000u
#define SE_SACL_PROTECTED           0x2000u
#define SE_RM_CONTROL_VALID         0x4000u
#define SE_SELF_RELATIVE            0x8000u

#define SECURITY_DESCRIPTOR_REVISION  1

// Absolute form: components anywhere in memory.
typedef struct {
    uint8_t Revision;
    uint8_t Sbz1;
    SECURITY_DESCRIPTOR_CONTROL Control;
    PSID Owner;
    PSID Group;
    ACL *Sacl;
    ACL *Dacl;
} SECURITY_DESCRIPTOR;

// Self-relative form: one block, components at offsets from its start
// (0 = absent).
typedef struct {
    uint8_t Revision;
    uint8_t Sbz1;
    SECURITY_DESCRIPTOR_CONTROL Control;
    uint32_t Owner;
    uint32_t Group;
    uint32_t Sacl;
    uint32_t Dacl;
} SECURITY_DESCRIPTOR_RELATIVE;

_Static_assert(sizeof(SECURITY_DESCRIPTOR) == 40, "x64 SECURITY_DESCRIPTOR layout");
_Static_assert(sizeof(SECURITY_DESCRIPTOR_RELATIVE) == 20, "SECURITY_DESCRIPTOR_RELATIVE layout");

#define SECURITY_DESCRIPTOR_MIN_LENGTH sizeof(SECURITY_DESCRIPTOR)

typedef void *PSECURITY_DESCRIPTOR;

typedef uint32_t SECURITY_INFORMATION;

#define OWNER_SECURITY_INFORMATION             0x00000001u
#define GROUP_SECURITY_INFORMATION             0x00000002u
#define DACL_SECURITY_INFORMATION              0x00000004u
#define SACL_SECURITY_INFORMATION              0x00000008u
#define LABEL_SECURITY_INFORMATION             0x00000010u
#define ATTRIBUTE_SECURITY_INFORMATION         0x00000020u
#define PROTECTED_DACL_SECURITY_INFORMATION    0x80000000u
#define PROTECTED_SACL_SECURITY_INFORMATION    0x40000000u
#define UNPROTECTED_DACL_SECURITY_INFORMATION  0x20000000u
#define UNPROTECTED_SACL_SECURITY_INFORMATION  0x10000000u

typedef enum {
    SecurityAnonymous = 0,
    SecurityIdentification = 1,
    SecurityImpersonation = 2,
    SecurityDelegation = 3,
} SECURITY_IMPERSONATION_LEVEL;

// NtSetInformationThread class that sets or clears the thread's
// impersonation token (THREADINFOCLASS value).
#define ThreadImpersonationToken 5

#define SECURITY_DYNAMIC_TRACKING  1
#define SECURITY_STATIC_TRACKING   0

typedef struct {
    uint32_t Length;              // sizeof(SECURITY_QUALITY_OF_SERVICE)
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    uint8_t ContextTrackingMode;
    uint8_t EffectiveOnly;
    uint16_t Pad;
} SECURITY_QUALITY_OF_SERVICE;

_Static_assert(sizeof(SECURITY_QUALITY_OF_SERVICE) == 12, "SECURITY_QUALITY_OF_SERVICE layout");

// --- Privileges --------------------------------------------------------------

#define SE_PRIVILEGE_ENABLED_BY_DEFAULT  0x00000001u
#define SE_PRIVILEGE_ENABLED             0x00000002u
#define SE_PRIVILEGE_REMOVED             0x00000004u
#define SE_PRIVILEGE_USED_FOR_ACCESS     0x80000000u
#define SE_PRIVILEGE_VALID_ATTRIBUTES    0x80000007u

// Well-known privilege values (the LowPart of the privilege LUID).
#define SE_MIN_WELL_KNOWN_PRIVILEGE              2
#define SE_CREATE_TOKEN_PRIVILEGE                2
#define SE_ASSIGNPRIMARYTOKEN_PRIVILEGE          3
#define SE_LOCK_MEMORY_PRIVILEGE                 4
#define SE_INCREASE_QUOTA_PRIVILEGE              5
#define SE_MACHINE_ACCOUNT_PRIVILEGE             6
#define SE_TCB_PRIVILEGE                         7
#define SE_SECURITY_PRIVILEGE                    8
#define SE_TAKE_OWNERSHIP_PRIVILEGE              9
#define SE_LOAD_DRIVER_PRIVILEGE                 10
#define SE_SYSTEM_PROFILE_PRIVILEGE              11
#define SE_SYSTEMTIME_PRIVILEGE                  12
#define SE_PROF_SINGLE_PROCESS_PRIVILEGE         13
#define SE_INC_BASE_PRIORITY_PRIVILEGE           14
#define SE_CREATE_PAGEFILE_PRIVILEGE             15
#define SE_CREATE_PERMANENT_PRIVILEGE            16
#define SE_BACKUP_PRIVILEGE                      17
#define SE_RESTORE_PRIVILEGE                     18
#define SE_SHUTDOWN_PRIVILEGE                    19
#define SE_DEBUG_PRIVILEGE                       20
#define SE_AUDIT_PRIVILEGE                       21
#define SE_SYSTEM_ENVIRONMENT_PRIVILEGE          22
#define SE_CHANGE_NOTIFY_PRIVILEGE               23
#define SE_REMOTE_SHUTDOWN_PRIVILEGE             24
#define SE_UNDOCK_PRIVILEGE                      25
#define SE_SYNC_AGENT_PRIVILEGE                  26
#define SE_ENABLE_DELEGATION_PRIVILEGE           27
#define SE_MANAGE_VOLUME_PRIVILEGE               28
#define SE_IMPERSONATE_PRIVILEGE                 29
#define SE_CREATE_GLOBAL_PRIVILEGE               30
#define SE_TRUSTED_CREDMAN_ACCESS_PRIVILEGE      31
#define SE_RELABEL_PRIVILEGE                     32
#define SE_INC_WORKING_SET_PRIVILEGE             33
#define SE_TIME_ZONE_PRIVILEGE                   34
#define SE_CREATE_SYMBOLIC_LINK_PRIVILEGE        35
#define SE_DELEGATE_SESSION_USER_IMPERSONATE_PRIVILEGE 36
#define SE_MAX_WELL_KNOWN_PRIVILEGE              36

typedef struct {
    uint32_t PrivilegeCount;
    LUID_AND_ATTRIBUTES Privileges[1];
} TOKEN_PRIVILEGES;

#define PRIVILEGE_SET_ALL_NECESSARY 1u

typedef struct {
    uint32_t PrivilegeCount;
    uint32_t Control;             // PRIVILEGE_SET_ALL_NECESSARY or 0 (any)
    LUID_AND_ATTRIBUTES Privilege[1];
} PRIVILEGE_SET;

_Static_assert(sizeof(TOKEN_PRIVILEGES) == 16, "TOKEN_PRIVILEGES layout");
_Static_assert(sizeof(PRIVILEGE_SET) == 20, "PRIVILEGE_SET layout");

// --- Access tokens -----------------------------------------------------------

// Token access rights.
#define TOKEN_ASSIGN_PRIMARY     0x0001u
#define TOKEN_DUPLICATE          0x0002u
#define TOKEN_IMPERSONATE        0x0004u
#define TOKEN_QUERY              0x0008u
#define TOKEN_QUERY_SOURCE       0x0010u
#define TOKEN_ADJUST_PRIVILEGES  0x0020u
#define TOKEN_ADJUST_GROUPS      0x0040u
#define TOKEN_ADJUST_DEFAULT     0x0080u
#define TOKEN_ADJUST_SESSIONID   0x0100u
#define TOKEN_ALL_ACCESS         (STANDARD_RIGHTS_REQUIRED | 0x01FFu)
#define TOKEN_READ               (STANDARD_RIGHTS_READ | TOKEN_QUERY)
#define TOKEN_WRITE              (STANDARD_RIGHTS_WRITE | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_GROUPS | \
                                  TOKEN_ADJUST_DEFAULT)
#define TOKEN_EXECUTE            STANDARD_RIGHTS_EXECUTE

// Group attributes.
#define SE_GROUP_MANDATORY           0x00000001u
#define SE_GROUP_ENABLED_BY_DEFAULT  0x00000002u
#define SE_GROUP_ENABLED             0x00000004u
#define SE_GROUP_OWNER               0x00000008u
#define SE_GROUP_USE_FOR_DENY_ONLY   0x00000010u
#define SE_GROUP_INTEGRITY           0x00000020u
#define SE_GROUP_INTEGRITY_ENABLED   0x00000040u
#define SE_GROUP_RESOURCE            0x20000000u
#define SE_GROUP_LOGON_ID            0xC0000000u

typedef enum {
    TokenPrimary = 1,
    TokenImpersonation = 2,
} TOKEN_TYPE;

typedef enum {
    TokenElevationTypeDefault = 1,
    TokenElevationTypeFull = 2,
    TokenElevationTypeLimited = 3,
} TOKEN_ELEVATION_TYPE;

typedef enum {
    TokenUser = 1,
    TokenGroups = 2,
    TokenPrivileges = 3,
    TokenOwner = 4,
    TokenPrimaryGroup = 5,
    TokenDefaultDacl = 6,
    TokenSource = 7,
    TokenType = 8,
    TokenImpersonationLevel = 9,
    TokenStatistics = 10,
    TokenRestrictedSids = 11,
    TokenSessionId = 12,
    TokenGroupsAndPrivileges = 13,
    TokenSessionReference = 14,
    TokenSandBoxInert = 15,
    TokenAuditPolicy = 16,
    TokenOrigin = 17,
    TokenElevationType = 18,
    TokenLinkedToken = 19,
    TokenElevation = 20,
    TokenHasRestrictions = 21,
    TokenAccessInformation = 22,
    TokenVirtualizationAllowed = 23,
    TokenVirtualizationEnabled = 24,
    TokenIntegrityLevel = 25,
    TokenUIAccess = 26,
    TokenMandatoryPolicy = 27,
    TokenLogonSid = 28,
    TokenIsAppContainer = 29,
    TokenCapabilities = 30,
    TokenAppContainerSid = 31,
    TokenAppContainerNumber = 32,
    TokenUserClaimAttributes = 33,
    TokenDeviceClaimAttributes = 34,
    TokenSecurityAttributes = 39,
} TOKEN_INFORMATION_CLASS;

typedef struct {
    PSID TokenAppContainer;       // NULL when the token is not an AppContainer token
} TOKEN_APPCONTAINER_INFORMATION;

// NtFilterToken flags.
#define DISABLE_MAX_PRIVILEGE  0x1u
#define SANDBOX_INERT          0x2u
#define LUA_TOKEN              0x4u
#define WRITE_RESTRICTED       0x8u

typedef struct {
    SID_AND_ATTRIBUTES User;
} TOKEN_USER;

typedef struct {
    uint32_t GroupCount;
    SID_AND_ATTRIBUTES Groups[1];
} TOKEN_GROUPS;

typedef struct {
    PSID Owner;
} TOKEN_OWNER;

typedef struct {
    PSID PrimaryGroup;
} TOKEN_PRIMARY_GROUP;

typedef struct {
    ACL *DefaultDacl;
} TOKEN_DEFAULT_DACL;

typedef struct {
    SID_AND_ATTRIBUTES Label;
} TOKEN_MANDATORY_LABEL;

#define TOKEN_MANDATORY_POLICY_OFF              0x0u
#define TOKEN_MANDATORY_POLICY_NO_WRITE_UP      0x1u
#define TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN  0x2u
#define TOKEN_MANDATORY_POLICY_VALID_MASK       0x3u

typedef struct {
    uint32_t Policy;
} TOKEN_MANDATORY_POLICY;

typedef struct {
    uint32_t TokenIsElevated;
} TOKEN_ELEVATION;

typedef struct {
    HANDLE LinkedToken;
} TOKEN_LINKED_TOKEN;

typedef struct {
    LUID OriginatingLogonSession;
} TOKEN_ORIGIN;

typedef struct {
    uint32_t SidCount;
    uint32_t SidLength;
    SID_AND_ATTRIBUTES *Sids;
    uint32_t RestrictedSidCount;
    uint32_t RestrictedSidLength;
    SID_AND_ATTRIBUTES *RestrictedSids;
    uint32_t PrivilegeCount;
    uint32_t PrivilegeLength;
    LUID_AND_ATTRIBUTES *Privileges;
    LUID AuthenticationId;
} TOKEN_GROUPS_AND_PRIVILEGES;
_Static_assert(sizeof(TOKEN_GROUPS_AND_PRIVILEGES) == 56, "x64 TOKEN_GROUPS_AND_PRIVILEGES layout");

#define TOKEN_SOURCE_LENGTH 8

typedef struct {
    char SourceName[TOKEN_SOURCE_LENGTH];
    LUID SourceIdentifier;
} TOKEN_SOURCE;

typedef struct {
    LUID TokenId;
    LUID AuthenticationId;
    LARGE_INTEGER ExpirationTime;
    TOKEN_TYPE TokenType;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    uint32_t DynamicCharged;
    uint32_t DynamicAvailable;
    uint32_t GroupCount;
    uint32_t PrivilegeCount;
    LUID ModifiedId;
} TOKEN_STATISTICS;

_Static_assert(sizeof(TOKEN_GROUPS) == 24, "x64 TOKEN_GROUPS layout");
_Static_assert(sizeof(TOKEN_STATISTICS) == 56, "TOKEN_STATISTICS layout");
_Static_assert(sizeof(TOKEN_SOURCE) == 16, "TOKEN_SOURCE layout");

// --- Secure prompt (OnoOS) ---------------------------------------------------------------
//
// NtSecurePrompt: the kernel asks the person at the console, on the
// kernel's own screen and keyboard (no program can read a key, and
// NtDisplayString waits while a prompt shows). Only a caller holding
// SeTcbPrivilege (the LSA) may ask, and only about a request still pending
// on one of its ports: the kernel names that request's program itself.
// See docs/SECURITY.md "Consent prompts".

#define ONO_PROMPT_CONSENT          1   // allow / deny
#define ONO_PROMPT_CREDENTIALS      2   // an administrator's name and password

#define ONO_PROMPT_ALLOWED          1
#define ONO_PROMPT_DENIED           2   // refused, or Esc
#define ONO_PROMPT_TIMED_OUT        3   // denied: nobody answered in time

#define ONO_PROMPT_DEFAULT_TIMEOUT  30000u   // milliseconds
#define ONO_PROMPT_MAX_TIMEOUT      120000u
#define ONO_PROMPT_REASON_LENGTH    96
#define ONO_PROMPT_NAME_LENGTH      32
#define ONO_PROMPT_SECRET_LENGTH    255

typedef struct {
    uint32_t Kind;                              // in: ONO_PROMPT_CONSENT or _CREDENTIALS
    uint32_t TimeoutMs;                         // in: 0 = default; capped at the maximum
    uint32_t Answer;                            // out: ONO_PROMPT_ALLOWED, _DENIED, _TIMED_OUT
    uint32_t PasswordLength;                    // out (credentials)
    char Reason[ONO_PROMPT_REASON_LENGTH];      // in: shown as one line (printable ASCII)
    char UserName[ONO_PROMPT_NAME_LENGTH + 1];  // out (credentials), NUL-terminated
    char Password[ONO_PROMPT_SECRET_LENGTH];    // out (credentials), not terminated
} ONO_SECURE_PROMPT;

_Static_assert(sizeof(ONO_SECURE_PROMPT) == 400, "ONO_SECURE_PROMPT layout");

#endif
