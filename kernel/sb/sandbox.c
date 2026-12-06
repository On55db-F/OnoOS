// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// App Sandbox: per-application identity, token, private object directory,
// file and system-call policy. Design, threat model and provenance:
// docs/APP-SANDBOX.md.
//
// Written for OnoOS from public documentation (Microsoft Learn: "AppContainer
// isolation", "Restricted Tokens", "Mandatory Integrity Control", "Kernel
// object namespaces", "Object Namespaces"; GrapheneOS's public description
// of its app sandbox and permission model; the Chromium sandbox design
// document). No code of Windows, ReactOS, Wine, Chromium or GrapheneOS was
// used or read.

#include <onoos/sb.h>
#include <onoos/ps.h>
#include <onoos/ob.h>
#include <onoos/ex.h>
#include <onoos/crypto.h>

#define SB_TAG POOL_TAG('S', 'b', 'o', 'x')

// Live sandboxes, by name: two processes of one app share one sandbox (one
// SID, one object directory). Guarded by SbLock.
typedef struct SB_ENTRY {
    struct SB_ENTRY *Next;
    SB_SANDBOX *Sandbox;
} SB_ENTRY;

static KMUTEX SbLock;
static SB_ENTRY *SbLive;
static uint32_t SbNextAppNumber = 1;
static bool SbReady;

static const WCHAR SbAppContainerRoot[] = u"\\Sessions\\0\\AppContainerNamedObjects";

// --- Names and SIDs ---------------------------------------------------------------

static char Upper(char C)
{
    return (C >= 'a' && C <= 'z') ? (char)(C - 'a' + 'A') : C;
}

static char Lower(char C)
{
    return (C >= 'A' && C <= 'Z') ? (char)(C - 'A' + 'a') : C;
}

static bool ValidName(const char *Name, size_t *Length)
{
    size_t N = 0;
    if (!Name)
        return false;
    for (; Name[N]; N++) {
        char C = Name[N];
        bool Ok = (C >= 'a' && C <= 'z') || (C >= 'A' && C <= 'Z') || (C >= '0' && C <= '9') || C == '.' ||
                  C == '_' || C == '-';
        if (!Ok || N >= ONO_SANDBOX_NAME_MAX - 1)
            return false;
    }
    *Length = N;
    return N > 0;
}

NTSTATUS SbDeriveAppSid(const char *Name, uint8_t Sid[8 + 4 * 8])
{
    size_t Length;
    if (!ValidName(Name, &Length))
        return STATUS_INVALID_PARAMETER;
    // SHA-256 over the lower-case name as UTF-16LE, no terminator.
    uint8_t Utf16[2 * ONO_SANDBOX_NAME_MAX];
    for (size_t i = 0; i < Length; i++) {
        Utf16[2 * i] = (uint8_t)Lower(Name[i]);
        Utf16[2 * i + 1] = 0;
    }
    uint8_t Digest[SHA256_DIGEST_SIZE];
    RtlSha256(Utf16, 2 * Length, Digest);
    static const SID_IDENTIFIER_AUTHORITY AppAuthority = { { 0, 0, 0, 0, 0, 15 } };
    RtlInitializeSid(Sid, &AppAuthority, 8);
    *RtlSubAuthoritySid(Sid, 0) = 2;                     // SECURITY_APP_PACKAGE_BASE_RID
    for (unsigned i = 0; i < 7; i++)
        *RtlSubAuthoritySid(Sid, i + 1) = (uint32_t)Digest[4 * i] | (uint32_t)Digest[4 * i + 1] << 8 |
                                          (uint32_t)Digest[4 * i + 2] << 16 | (uint32_t)Digest[4 * i + 3] << 24;
    return STATUS_SUCCESS;
}

static void SidToString(PSID Sid, char *Out, size_t Size)
{
    SID *S = Sid;
    uint64_t Authority = 0;
    for (int i = 0; i < 6; i++)
        Authority = Authority << 8 | S->IdentifierAuthority.Value[i];
    size_t N = RtlFormatString(Out, Size, "S-%u-%llu", S->Revision, (unsigned long long)Authority);
    for (unsigned i = 0; i < S->SubAuthorityCount && N < Size; i++)
        N += RtlFormatString(Out + N, Size - N, "-%u", (unsigned)S->SubAuthority[i]);
}

// --- Profiles -----------------------------------------------------------------------

// Strict: an allowlist. A system service added later is refused to strict
// apps until it is reviewed and listed here (fail closed).
#define SB_SERVICE_ENUM(Number, Name, Args) SB_SVC_##Name = Number,
enum { ONOOS_SYSTEM_SERVICES(SB_SERVICE_ENUM) SB_SVC_COUNT_ };

static const uint16_t SbStrictAllowed[] = {
    SB_SVC_NtTerminateProcess, SB_SVC_NtTerminateThread, SB_SVC_NtDisplayString, SB_SVC_NtAllocateVirtualMemory,
    SB_SVC_NtFreeVirtualMemory, SB_SVC_NtProtectVirtualMemory, SB_SVC_NtYieldExecution, SB_SVC_NtQuerySystemTime,
    SB_SVC_NtQueryVirtualMemory, SB_SVC_NtClose, SB_SVC_NtDuplicateObject, SB_SVC_NtWaitForSingleObject,
    SB_SVC_NtWaitForMultipleObjects, SB_SVC_NtDelayExecution, SB_SVC_NtCreateEvent, SB_SVC_NtOpenEvent,
    SB_SVC_NtSetEvent, SB_SVC_NtResetEvent, SB_SVC_NtClearEvent, SB_SVC_NtCreateSection, SB_SVC_NtOpenSection,
    SB_SVC_NtMapViewOfSection, SB_SVC_NtUnmapViewOfSection, SB_SVC_NtQuerySection,
    SB_SVC_NtQueryInformationProcess, SB_SVC_NtOpenProcessToken, SB_SVC_NtOpenProcessTokenEx,
    SB_SVC_NtOpenThreadToken, SB_SVC_NtOpenThreadTokenEx, SB_SVC_NtQueryInformationToken,
    SB_SVC_NtSetInformationToken, SB_SVC_NtAdjustTokenPrivileges, SB_SVC_NtDuplicateToken, SB_SVC_NtAccessCheck,
    SB_SVC_NtPrivilegeCheck, SB_SVC_NtQuerySecurityObject, SB_SVC_NtSetSecurityObject, SB_SVC_NtQueueApcThread,
    SB_SVC_NtTestAlert, SB_SVC_NtAlertThread, SB_SVC_NtContinue, SB_SVC_NtImpersonateThread,
    SB_SVC_NtSetInformationThread, SB_SVC_NtFilterToken, SB_SVC_NtAccessCheckByType,
    SB_SVC_NtAccessCheckByTypeResultList, SB_SVC_NtAllocateLocallyUniqueId, SB_SVC_NtCompareTokens,
    SB_SVC_NtAdjustGroupsToken, SB_SVC_NtCreateFile, SB_SVC_NtOpenFile, SB_SVC_NtReadFile, SB_SVC_NtWriteFile,
    SB_SVC_NtQueryInformationFile, SB_SVC_NtSetInformationFile, SB_SVC_NtFlushVirtualMemory,
    SB_SVC_NtAlpcConnectPort, SB_SVC_NtAlpcSendWaitReceivePort, SB_SVC_NtAlpcDisconnectPort,
    SB_SVC_NtGetRandomBytes, SB_SVC_NtQuerySystemInformation,
};
// Never useful to an app, whatever its profile (they also need privileges
// an app token never holds: defence in depth, and less kernel code reachable).
static const uint16_t SbAlwaysDenied[] = {
    SB_SVC_NtCreateToken, SB_SVC_NtCreateLogonSession, SB_SVC_NtDeleteLogonSession,
    SB_SVC_NtImpersonateAnonymousToken,
};

static void BuildSyscallFilter(SB_SANDBOX *Sb)
{
    memset(Sb->SyscallFilter, 0, sizeof(Sb->SyscallFilter));
    if (Sb->Profile == OnoSandboxStrict) {
        for (size_t i = 0; i < ARRAY_SIZE(SbStrictAllowed); i++)
            Sb->SyscallFilter[SbStrictAllowed[i] >> 3] |= (uint8_t)(1u << (SbStrictAllowed[i] & 7));
    } else {
        for (uint32_t n = 0; n < ONOOS_SYSTEM_SERVICE_COUNT; n++)
            Sb->SyscallFilter[n >> 3] |= (uint8_t)(1u << (n & 7));
    }
    for (size_t i = 0; i < ARRAY_SIZE(SbAlwaysDenied); i++)
        Sb->SyscallFilter[SbAlwaysDenied[i] >> 3] &= (uint8_t)~(1u << (SbAlwaysDenied[i] & 7));
}

static uint32_t ProfilePermissions(ONO_SANDBOX_PROFILE Profile, uint32_t Requested)
{
    uint32_t P = Requested & ONO_SBP_ALL & ~ONO_SBP_RAW_DEVICES;    // never for an app
    if (Profile == OnoSandboxPerformance)
        P |= ONO_SBP_GPU_FULL;
    return P;
}

// --- The private object directory -------------------------------------------------

// \Sessions\0\AppContainerNamedObjects\<app SID>: the app SID and SYSTEM
// get full control, inherited by everything created inside; low integrity
// label (no-write-up, inherited), so a strict (low) app can create in it.
static NTSTATUS CreateNamedObjects(SB_SANDBOX *Sb)
{
    char SidText[96];
    SidToString(Sb->AppSid, SidText, sizeof(SidText));
    size_t Root = ARRAY_SIZE(SbAppContainerRoot) - 1, N = 0;
    for (; N < Root; N++)
        Sb->NamedObjectsPath[N] = SbAppContainerRoot[N];
    Sb->NamedObjectsPath[N++] = '\\';
    for (size_t i = 0; SidText[i] && N + 1 < ARRAY_SIZE(Sb->NamedObjectsPath); i++)
        Sb->NamedObjectsPath[N++] = (WCHAR)SidText[i];
    Sb->NamedObjectsPath[N] = 0;

    uint8_t DaclBuffer[192], SaclBuffer[64];
    ACL *Dacl = (ACL *)DaclBuffer, *Sacl = (ACL *)SaclBuffer;
    RtlCreateAcl(Dacl, sizeof(DaclBuffer), ACL_REVISION);
    RtlAddAccessAllowedAceEx(Dacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_ALL, Sb->AppSid);
    RtlAddAccessAllowedAceEx(Dacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_ALL,
                             SeLocalSystemSid);
    RtlCreateAcl(Sacl, sizeof(SaclBuffer), ACL_REVISION);
    RtlAddMandatoryAce(Sacl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, SeLowMandatorySid,
                       SYSTEM_MANDATORY_LABEL_ACE_TYPE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP);
    SECURITY_DESCRIPTOR Sd;
    RtlCreateSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Sd, SeLocalSystemSid, false);
    RtlSetGroupSecurityDescriptor(&Sd, SeLocalSystemSid, false);
    RtlSetDaclSecurityDescriptor(&Sd, true, Dacl, false);
    RtlSetSaclSecurityDescriptor(&Sd, true, Sacl, false);

    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, Sb->NamedObjectsPath);
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_PERMANENT | OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &Sd);
    void *Dir;
    NTSTATUS Status = ObCreateObject(KernelMode, ObpDirectoryObjectType, &Oa, sizeof(OBJECT_DIRECTORY), &Dir);
    if (!NT_SUCCESS(Status))
        return Status;
    ObReferenceObject(Dir);                              // the sandbox's reference
    Status = ObInsertObject(Dir, 0, KernelMode, NULL);  // keeps the namespace's (permanent) one
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(Dir);                       // ObInsertObject dropped the creation one
        return Status;
    }
    Sb->NamedObjects = Dir;
    return STATUS_SUCCESS;
}

// --- Sandboxes --------------------------------------------------------------------------

void SbReferenceSandbox(SB_SANDBOX *Sandbox)
{
    __atomic_add_fetch(&Sandbox->References, 1, __ATOMIC_RELAXED);
}

void SbDereferenceSandbox(SB_SANDBOX *Sandbox)
{
    if (!Sandbox)
        return;
    KeWaitForSingleObject(&SbLock, Executive, KernelMode, false, NULL);
    if (__atomic_sub_fetch(&Sandbox->References, 1, __ATOMIC_ACQ_REL) != 0) {
        KeReleaseMutex(&SbLock, false);
        return;
    }
    for (SB_ENTRY **P = &SbLive; *P; P = &(*P)->Next)
        if ((*P)->Sandbox == Sandbox) {
            SB_ENTRY *E = *P;
            *P = E->Next;
            ExFreePoolWithTag(E, SB_TAG);
            break;
        }
    KeReleaseMutex(&SbLock, false);
    if (Sandbox->NamedObjects) {
        // The directory leaves the namespace with its last app process;
        // objects still open inside it keep it alive until closed.
        ObMakeTemporaryObject(Sandbox->NamedObjects);
        ObDereferenceObject(Sandbox->NamedObjects);
    }
    ExFreePoolWithTag(Sandbox, SB_TAG);
}

NTSTATUS SbCreateSandbox(const char *Name, ONO_SANDBOX_PROFILE Profile, uint32_t Permissions, SB_SANDBOX **Sandbox)
{
    size_t Length;
    *Sandbox = NULL;
    if (!SbReady)
        return STATUS_DEVICE_NOT_READY;
    if (!ValidName(Name, &Length) || Profile <= OnoSandboxNone || Profile >= OnoSandboxProfileCount)
        return STATUS_INVALID_PARAMETER;
    uint32_t Granted = ProfilePermissions(Profile, Permissions);

    KeWaitForSingleObject(&SbLock, Executive, KernelMode, false, NULL);
    for (SB_ENTRY *E = SbLive; E; E = E->Next) {
        SB_SANDBOX *S = E->Sandbox;
        bool Same = true;
        for (size_t i = 0; i <= Length; i++)
            if (Lower(S->Name[i]) != Lower(Name[i]))
                Same = false;
        if (!Same)
            continue;
        // One app, one sandbox: a second launch with another profile or
        // other permissions must wait until the first instance ends.
        NTSTATUS Status = STATUS_OBJECT_NAME_COLLISION;
        if (S->Profile == Profile && S->Permissions == Granted) {
            SbReferenceSandbox(S);
            *Sandbox = S;
            Status = STATUS_SUCCESS;
        }
        KeReleaseMutex(&SbLock, false);
        return Status;
    }

    SB_SANDBOX *Sb = ExAllocatePoolWithTag(sizeof(*Sb), SB_TAG);
    SB_ENTRY *Entry = ExAllocatePoolWithTag(sizeof(*Entry), SB_TAG);
    NTSTATUS Status = STATUS_INSUFFICIENT_RESOURCES;
    if (!Sb || !Entry)
        goto Fail;
    memset(Sb, 0, sizeof(*Sb));
    Sb->References = 1;
    Sb->Profile = Profile;
    Sb->Permissions = Granted;
    for (size_t i = 0; i <= Length; i++)
        Sb->Name[i] = Lower(Name[i]);
    if (!NT_SUCCESS(Status = SbDeriveAppSid(Name, Sb->AppSid)))
        goto Fail;
    // Data folder name: 8 hex digits (FAT 8.3) from the SID's hash. The
    // installer refuses a second app whose key collides.
    RtlFormatString(Sb->Key, sizeof(Sb->Key), "%08X", (unsigned)*RtlSubAuthoritySid(Sb->AppSid, 1));
    BuildSyscallFilter(Sb);
    if (!NT_SUCCESS(Status = CreateNamedObjects(Sb)))
        goto Fail;
    Sb->AppNumber = SbNextAppNumber++;
    Entry->Sandbox = Sb;
    Entry->Next = SbLive;
    SbLive = Entry;
    KeReleaseMutex(&SbLock, false);
    *Sandbox = Sb;
    return STATUS_SUCCESS;

Fail:
    KeReleaseMutex(&SbLock, false);
    if (Sb)
        ExFreePoolWithTag(Sb, SB_TAG);
    if (Entry)
        ExFreePoolWithTag(Entry, SB_TAG);
    return Status;
}

// --- The app's token ---------------------------------------------------------------

// Capability SIDs for the permissions that have one: the well-known
// S-1-15-3-N (Microsoft Learn, "Well-known SIDs"), else S-1-15-3-1024-...
// from SHA-256 of the capability name upper-cased (ASCII) as UTF-16LE,
// the derivation of ntdll!RtlDeriveCapabilitySidFromName.
#define SB_CAP_SID_SIZE (8 + 4 * 10)
#define SB_MAX_CAPS 10

static void WellKnownCapability(uint8_t *Sid, uint32_t Rid)
{
    static const SID_IDENTIFIER_AUTHORITY AppAuthority = { { 0, 0, 0, 0, 0, 15 } };
    RtlInitializeSid(Sid, &AppAuthority, 2);
    *RtlSubAuthoritySid(Sid, 0) = SECURITY_CAPABILITY_BASE_RID;
    *RtlSubAuthoritySid(Sid, 1) = Rid;
}

static void NamedCapability(uint8_t *Sid, const char *Name)
{
    uint8_t Utf16[64];
    size_t N = 0;
    for (; Name[N] && N < 32; N++) {
        Utf16[2 * N] = (uint8_t)Upper(Name[N]);
        Utf16[2 * N + 1] = 0;
    }
    uint8_t Digest[SHA256_DIGEST_SIZE];
    RtlSha256(Utf16, 2 * N, Digest);
    static const SID_IDENTIFIER_AUTHORITY AppAuthority = { { 0, 0, 0, 0, 0, 15 } };
    RtlInitializeSid(Sid, &AppAuthority, 10);
    *RtlSubAuthoritySid(Sid, 0) = SECURITY_CAPABILITY_BASE_RID;
    *RtlSubAuthoritySid(Sid, 1) = SECURITY_CAPABILITY_APP_RID;
    for (unsigned i = 0; i < 8; i++)
        *RtlSubAuthoritySid(Sid, 2 + i) = (uint32_t)Digest[4 * i] | (uint32_t)Digest[4 * i + 1] << 8 |
                                          (uint32_t)Digest[4 * i + 2] << 16 | (uint32_t)Digest[4 * i + 3] << 24;
}

static uint32_t BuildCapabilities(uint32_t Permissions, uint8_t Sids[SB_MAX_CAPS][SB_CAP_SID_SIZE],
                                  SID_AND_ATTRIBUTES *Caps)
{
    static const struct { uint32_t Permission, Rid; const char *Name; } Map[] = {
        { ONO_SBP_NETWORK_CLIENT, SECURITY_CAPABILITY_INTERNET_CLIENT, NULL },
        { ONO_SBP_NETWORK_SERVER, SECURITY_CAPABILITY_INTERNET_CLIENT_SERVER, NULL },
        { ONO_SBP_LOCAL_NETWORK, SECURITY_CAPABILITY_PRIVATE_NETWORK_CLIENT_SERVER, NULL },
        { ONO_SBP_SHARED_FOLDERS, SECURITY_CAPABILITY_PICTURES_LIBRARY, NULL },
        { ONO_SBP_SHARED_FOLDERS, SECURITY_CAPABILITY_VIDEOS_LIBRARY, NULL },
        { ONO_SBP_SHARED_FOLDERS, SECURITY_CAPABILITY_MUSIC_LIBRARY, NULL },
        { ONO_SBP_SHARED_FOLDERS, SECURITY_CAPABILITY_DOCUMENTS_LIBRARY, NULL },
        { ONO_SBP_REMOVABLE_STORAGE, SECURITY_CAPABILITY_REMOVABLE_STORAGE, NULL },
        { ONO_SBP_CAMERA, 0, "webcam" },
        { ONO_SBP_MICROPHONE, 0, "microphone" },
    };
    _Static_assert(ARRAY_SIZE(Map) <= SB_MAX_CAPS, "capability table");
    uint32_t Count = 0;
    for (size_t i = 0; i < ARRAY_SIZE(Map); i++) {
        if (!(Permissions & Map[i].Permission))
            continue;
        if (Map[i].Name)
            NamedCapability(Sids[Count], Map[i].Name);
        else
            WellKnownCapability(Sids[Count], Map[i].Rid);
        Caps[Count] = (SID_AND_ATTRIBUTES){ Sids[Count], SE_GROUP_ENABLED };
        Count++;
    }
    return Count;
}

#define SB_MAX_GROUPS 64

NTSTATUS SbCreateAppToken(SB_SANDBOX *Sb, TOKEN *Creator, TOKEN **Token)
{
    // Work on a private copy: the creator's token may change meanwhile.
    TOKEN *Copy;
    NTSTATUS Status = SeDuplicateToken(Creator, TokenPrimary, SecurityAnonymous, false, &Copy);
    if (!NT_SUCCESS(Status))
        return Status;

    static SID_AND_ATTRIBUTES Groups[SB_MAX_GROUPS];    // serialised by SbLock below
    KeWaitForSingleObject(&SbLock, Executive, KernelMode, false, NULL);
    uint32_t Count = 0;
    for (uint32_t i = 1; i < Copy->UserAndGroupCount && Count < SB_MAX_GROUPS - 2; i++) {
        SID_AND_ATTRIBUTES G = Copy->UserAndGroups[i];
        if (G.Attributes & SE_GROUP_INTEGRITY)
            continue;                                   // replaced below
        // Groups that could open more than the user alone: deny-only.
        // Ownership comes only from the app SID.
        if (RtlEqualSid(G.Sid, SeAliasAdminsSid) || (G.Attributes & SE_GROUP_OWNER))
            G.Attributes = SE_GROUP_USE_FOR_DENY_ONLY;
        G.Attributes &= ~SE_GROUP_OWNER;
        Groups[Count++] = G;
    }
    Groups[Count++] = (SID_AND_ATTRIBUTES){ Sb->AppSid, SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT |
                                                        SE_GROUP_ENABLED | SE_GROUP_OWNER };
    // Integrity: low for strict, medium otherwise, never above the creator.
    uint32_t Want = Sb->Profile == OnoSandboxStrict ? SECURITY_MANDATORY_LOW_RID : SECURITY_MANDATORY_MEDIUM_RID;
    PSID Level = (SeTokenIntegrityLevel(Copy) < Want) ? NULL
                 : Want == SECURITY_MANDATORY_LOW_RID ? SeLowMandatorySid : SeMediumMandatorySid;
    uint8_t CreatorLevel[SECURITY_MAX_SID_SIZE];
    if (!Level && Copy->IntegrityLevelIndex != UINT32_MAX) {
        RtlCopySid(sizeof(CreatorLevel), CreatorLevel, Copy->UserAndGroups[Copy->IntegrityLevelIndex].Sid);
        Level = CreatorLevel;
    }
    if (Level)
        Groups[Count++] = (SID_AND_ATTRIBUTES){ Level, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED };

    // The second access check. Strict: an AppContainer (lowbox) token,
    // made below, whose container pass sees only the app's package SID, its
    // capabilities and ALL APPLICATION PACKAGES. Compat and performance:
    // restricting SIDs that add the shared, world- or users-readable parts
    // of the system, never objects that only the user's own SID (or logon
    // SID) opens, i.e. the user's private data.
    SID_AND_ATTRIBUTES Restricting[5];
    uint32_t RestrictCount = 0;
    if (Sb->Profile != OnoSandboxStrict) {
        Restricting[RestrictCount++] = (SID_AND_ATTRIBUTES){ Sb->AppSid, SE_GROUP_ENABLED };
        Restricting[RestrictCount++] = (SID_AND_ATTRIBUTES){ SeWorldSid, SE_GROUP_ENABLED };
        Restricting[RestrictCount++] = (SID_AND_ATTRIBUTES){ SeAliasUsersSid, SE_GROUP_ENABLED };
        Restricting[RestrictCount++] = (SID_AND_ATTRIBUTES){ SeAuthenticatedUsersSid, SE_GROUP_ENABLED };
        Restricting[RestrictCount++] = (SID_AND_ATTRIBUTES){ SeInteractiveSid, SE_GROUP_ENABLED };
    }

    // Only SeChangeNotifyPrivilege (traverse), enabled.
    LUID_AND_ATTRIBUTES Privilege = { SeLuid(SE_CHANGE_NOTIFY_PRIVILEGE),
                                      SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };

    // New objects: the app and SYSTEM, nobody else.
    uint8_t DaclBuffer[128];
    ACL *Dacl = (ACL *)DaclBuffer;
    RtlCreateAcl(Dacl, sizeof(DaclBuffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, Sb->AppSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, SeLocalSystemSid);

    SE_TOKEN_TEMPLATE T = { 0 };
    T.User = Copy->UserAndGroups[0].Sid;
    T.UserAttributes = 0;
    T.GroupCount = Count;
    T.Groups = Groups;
    T.PrivilegeCount = 1;
    T.Privileges = &Privilege;
    T.Owner = Sb->AppSid;
    T.PrimaryGroup = NULL;
    T.DefaultDacl = Dacl;
    T.TokenType = TokenPrimary;
    T.ImpersonationLevel = SecurityAnonymous;
    T.AuthenticationId = Copy->AuthenticationId;
    T.SourceName = "AppSbox";
    T.SessionId = Copy->SessionId;
    T.RestrictedSidCount = RestrictCount;
    T.RestrictedSids = Restricting;
    T.TokenFlags = SEP_TOKEN_FILTERED;
    T.OriginatingLogonSession = Copy->AuthenticationId;
    TOKEN *Base;
    Status = SepCreateToken(&T, &Base);
    KeReleaseMutex(&SbLock, false);
    ObDereferenceObject(Copy);
    if (!NT_SUCCESS(Status) || Sb->Profile != OnoSandboxStrict) {
        *Token = NT_SUCCESS(Status) ? Base : NULL;
        return Status;
    }
    // Strict: the same token as an AppContainer of the app, with the
    // capabilities of its permissions.
    uint8_t CapSids[SB_MAX_CAPS][SB_CAP_SID_SIZE];
    SID_AND_ATTRIBUTES Caps[SB_MAX_CAPS];
    uint32_t CapCount = BuildCapabilities(Sb->Permissions, CapSids, Caps);
    Status = SeCreateLowBoxToken(Base, Sb->AppSid, CapCount, Caps, Token);
    ObDereferenceObject(Base);
    return Status;
}

// --- Queries used by the rest of the kernel --------------------------------------

SB_SANDBOX *SbCurrentSandbox(void)
{
    KPROCESS *P = KeGetCurrentThread()->Process;
    if (!P || P == &KiSystemProcess || ObGetObjectType(P) != PsProcessType)
        return NULL;
    return ((EPROCESS *)P)->Sandbox;
}

bool SbCheckPermission(uint32_t Permission)
{
    SB_SANDBOX *Sb = SbCurrentSandbox();
    return !Sb || (Sb->Permissions & Permission) == Permission;
}

void *SbNamedObjectsRedirect(void)
{
    SB_SANDBOX *Sb = SbCurrentSandbox();
    return Sb ? Sb->NamedObjects : NULL;
}

static bool HasPrefix(const char *S, const char *Prefix)
{
    while (*Prefix)
        if (*S++ != *Prefix++)
            return false;
    return true;
}

NTSTATUS SbCheckFilePath(const char *Path)
{
    return SbpCheckFilePath(SbCurrentSandbox(), Path);
}

NTSTATUS SbpCheckFilePath(SB_SANDBOX *Sb, const char *Path)
{
    if (!Sb)
        return STATUS_SUCCESS;
    // No "." or ".." component: the policy below compares canonical keys,
    // and a sandboxed app has no reason to climb out of a directory.
    for (const char *P = Path; *P;) {
        while (*P == '\\' || *P == '/')
            P++;
        const char *Start = P;
        while (*P && *P != '\\' && *P != '/')
            P++;
        size_t Len = (size_t)(P - Start);
        if ((Len == 1 && Start[0] == '.') || (Len == 2 && Start[0] == '.' && Start[1] == '.'))
            return STATUS_ACCESS_DENIED;
        for (size_t i = 0; i < Len; i++)
            if (Start[i] == ':')
                return STATUS_ACCESS_DENIED;            // no alternate streams or device names
    }
    // Other volumes and raw devices go through the file broker.
    char Head[9];
    size_t i = 0;
    for (; i < 8 && Path[i]; i++)
        Head[i] = Upper(Path[i]);
    Head[i] = 0;
    if (HasPrefix(Head, "\\DEVICE\\") && !(Sb->Permissions & ONO_SBP_RAW_DEVICES))
        return STATUS_ACCESS_DENIED;
    return STATUS_SUCCESS;
}

NTSTATUS SbCheckFileOpen(const char *Key, bool Write)
{
    return SbpCheckFileOpen(SbCurrentSandbox(), Key, Write);
}

NTSTATUS SbpCheckFileOpen(SB_SANDBOX *Sb, const char *Key, bool Write)
{
    if (!Sb)
        return STATUS_SUCCESS;
    char Own[40];
    RtlFormatString(Own, sizeof(Own), "\\SYSTEMROOT\\APPS\\%s", Sb->Key);
    size_t OwnLen = strlen(Own);
    // Its own data folder: everything.
    if (HasPrefix(Key, Own) && (Key[OwnLen] == 0 || Key[OwnLen] == '\\'))
        return STATUS_SUCCESS;
    // Other apps' data (and the list of apps): never.
    if (HasPrefix(Key, "\\SYSTEMROOT\\APPS") && (Key[16] == 0 || Key[16] == '\\'))
        return STATUS_ACCESS_DENIED;
    // System files: read and execute.
    if (HasPrefix(Key, "\\SYSTEMROOT\\SYSTEM\\"))
        return Write ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
    // Elsewhere: strict apps see nothing, the others read only. User files
    // come from the file broker as handles (docs/APP-SANDBOX.md).
    if (Sb->Profile == OnoSandboxStrict || Write)
        return STATUS_ACCESS_DENIED;
    return STATUS_SUCCESS;
}

// --- Initialisation ---------------------------------------------------------------

void SbInitSystem(void)
{
    KeInitializeMutex(&SbLock, 0);
    // \Sessions exists (ob); add \Sessions\0 and its AppContainerNamedObjects.
    // They get the creator's (system) default DACL: SYSTEM full control,
    // Administrators read; apps open only their own subdirectory.
    NTSTATUS Status = ObCreateDirectory(u"\\Sessions\\0", NULL);
    if (NT_SUCCESS(Status) || Status == STATUS_OBJECT_NAME_COLLISION)
        Status = ObCreateDirectory(SbAppContainerRoot, NULL);
    if (!NT_SUCCESS(Status))
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, (uint64_t)(uint32_t)Status, 0x5B, 0, 0);
    SbReady = true;
    KdPrint("sb: app sandbox ready (%u services allowed to strict apps)\n", (unsigned)ARRAY_SIZE(SbStrictAllowed));
}
