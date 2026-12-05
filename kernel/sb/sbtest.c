// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// App Sandbox boot self-tests: identity, tokens, isolation between apps,
// profiles, file and system-call policy; then a real strict app
// (ONOSBTST.EXE) that checks the same rules from user mode.

#include <onoos/sb.h>
#include <onoos/ps.h>
#include <onoos/ob.h>
#include <onoos/ex.h>

void KiSelfTestCheck(bool Ok, const char *What);
#define Check KiSelfTestCheck

static const GENERIC_MAPPING EventMapping = {
    STANDARD_RIGHTS_READ | EVENT_QUERY_STATE, STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE,
    STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE, EVENT_ALL_ACCESS,
};

static bool AllowedFor(PSECURITY_DESCRIPTOR Sd, TOKEN *Token, ACCESS_MASK Desired, const GENERIC_MAPPING *Mapping)
{
    ACCESS_MASK Granted;
    NTSTATUS Result;
    return SeAccessCheck(Sd, Token, Desired, 0, Mapping, UserMode, &Granted, &Result, NULL);
}

static bool Allowed(PSECURITY_DESCRIPTOR Sd, TOKEN *Token, ACCESS_MASK Desired)
{
    return AllowedFor(Sd, Token, Desired, &EventMapping);
}

static PSECURITY_DESCRIPTOR DaclSd(PSID A, ACCESS_MASK MaskA, PSID B, ACCESS_MASK MaskB)
{
    uint8_t Buffer[160];
    ACL *Dacl = (ACL *)Buffer;
    RtlCreateAcl(Dacl, sizeof(Buffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, MaskA, A);
    if (B)
        RtlAddAccessAllowedAce(Dacl, ACL_REVISION, MaskB, B);
    SECURITY_DESCRIPTOR Abs;
    RtlCreateSecurityDescriptor(&Abs, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Abs, SeLocalSystemSid, false);
    RtlSetGroupSecurityDescriptor(&Abs, SeLocalSystemSid, false);
    RtlSetDaclSecurityDescriptor(&Abs, true, Dacl, false);
    PSECURITY_DESCRIPTOR Sd = NULL;
    Check(NT_SUCCESS(SepMakeCountedDescriptor(&Abs, &Sd)), "sb: build a security descriptor");
    return Sd;
}

static bool SidIs(const uint8_t *Sid, const uint32_t *Sub, unsigned Count)
{
    const SID *S = (const SID *)Sid;
    if (S->Revision != 1 || S->SubAuthorityCount != Count || S->IdentifierAuthority.Value[5] != 15)
        return false;
    for (unsigned i = 0; i < Count; i++)
        if (S->SubAuthority[i] != Sub[i])
            return false;
    return true;
}

static bool NameExists(const WCHAR *Path)
{
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, Path);
    void *Object;
    if (!NT_SUCCESS(ObReferenceObjectByName(&Name, OBJ_CASE_INSENSITIVE, 0, NULL, KernelMode, NULL, &Object)))
        return false;
    ObDereferenceObject(Object);
    return true;
}

void SbRunSelfTests(void)
{
    // Identity: a fixed derivation (ntdll derives the same SID).
    uint8_t Sid[40], Sid2[40];
    static const uint32_t Expected[8] = { 2, 413955190u, 4224175358u, 2105543427u, 2860805483u,
                                          1936921749u, 1921548781u, 377165198u };
    Check(NT_SUCCESS(SbDeriveAppSid("org.onoos.sandboxtest", Sid)) && SidIs(Sid, Expected, 8),
          "sb: app SID derivation (S-1-15-2-..., SHA-256 of the name)");
    Check(NT_SUCCESS(SbDeriveAppSid("ORG.Onoos.SandboxTest", Sid2)) && RtlEqualSid(Sid, Sid2) &&
          NT_SUCCESS(SbDeriveAppSid("org.onoos.other", Sid2)) && !RtlEqualSid(Sid, Sid2),
          "sb: app names compare without case, other names give other SIDs");
    Check(SbDeriveAppSid("", Sid2) == STATUS_INVALID_PARAMETER &&
          SbDeriveAppSid("bad\\name", Sid2) == STATUS_INVALID_PARAMETER &&
          SbDeriveAppSid("0123456789012345678901234567890123456789012345678901234567890123", Sid2) ==
              STATUS_INVALID_PARAMETER,
          "sb: empty, too long and non [A-Za-z0-9._-] names are refused");

    // Sandboxes: one per app; another profile for a running app is refused.
    SB_SANDBOX *A = NULL, *B = NULL, *A2 = NULL, *P = NULL, *Bad = NULL;
    Check(NT_SUCCESS(SbCreateSandbox("org.onoos.test.a", OnoSandboxStrict, ONO_SBP_NETWORK_CLIENT, &A)) &&
          NT_SUCCESS(SbCreateSandbox("org.onoos.test.b", OnoSandboxCompat, ONO_SBP_RAW_DEVICES, &B)) &&
          NT_SUCCESS(SbCreateSandbox("org.onoos.test.p", OnoSandboxPerformance, 0, &P)),
          "sb: create strict, compat and performance sandboxes");
    Check(A->AppNumber != B->AppNumber && NT_SUCCESS(SbCreateSandbox("ORG.ONOOS.TEST.A", OnoSandboxStrict,
                                                                     ONO_SBP_NETWORK_CLIENT, &A2)) && A2 == A &&
          SbCreateSandbox("org.onoos.test.a", OnoSandboxCompat, ONO_SBP_NETWORK_CLIENT, &Bad) ==
              STATUS_OBJECT_NAME_COLLISION && !Bad,
          "sb: a second launch shares the app's sandbox; another profile is refused");
    SbDereferenceSandbox(A2);
    Check(A->Permissions == ONO_SBP_NETWORK_CLIENT && B->Permissions == 0 && P->Permissions == ONO_SBP_GPU_FULL,
          "sb: permissions are explicit; raw devices never; performance gets the full GPU");
    Check(NameExists(A->NamedObjectsPath) && NameExists(B->NamedObjectsPath),
          "sb: each app has its directory under \\Sessions\\0\\AppContainerNamedObjects");

    // Tokens (creator: the system token, the worst case: SYSTEM, high integrity).
    TOKEN *Ta = NULL, *Tb = NULL, *Tp = NULL;
    Check(NT_SUCCESS(SbCreateAppToken(A, SeSystemToken, &Ta)) && NT_SUCCESS(SbCreateAppToken(B, SeSystemToken, &Tb)) &&
          NT_SUCCESS(SbCreateAppToken(P, SeSystemToken, &Tp)),
          "sb: app tokens");
    Check(SeTokenIntegrityLevel(Ta) == SECURITY_MANDATORY_LOW_RID &&
          SeTokenIntegrityLevel(Tb) == SECURITY_MANDATORY_MEDIUM_RID &&
          SeTokenIntegrityLevel(Tp) == SECURITY_MANDATORY_MEDIUM_RID,
          "sb: strict apps run at low integrity, compat and performance at medium");
    uint8_t Package[SECURITY_MAX_SID_SIZE];
    Check(SeTokenIsAppContainer(Ta) && SeQueryAppContainerSid(Ta, Package) && RtlEqualSid(Package, A->AppSid) &&
          Ta->CapabilityCount == 1 && *RtlSubAuthoritySid(Ta->Capabilities[0].Sid, 1) ==
                                          SECURITY_CAPABILITY_INTERNET_CLIENT &&
          !SeTokenIsAppContainer(Tb) && SeTokenIsRestricted(Tb) && Tb->RestrictedSidCount == 5 &&
          Ta->PrivilegeCount == 1 && Tb->PrivilegeCount == 1 && !SeTokenIsAdmin(Ta) && !SeTokenIsAdmin(Tb),
          "sb: strict = AppContainer token with its capabilities (network: internetClient), compat = restricted; "
          "one privilege, no Administrators");
    Check(!SePrivilegeEnabled(Ta, SeLuid(SE_DEBUG_PRIVILEGE), UserMode) &&
          !SePrivilegeEnabled(Ta, SeLuid(SE_TCB_PRIVILEGE), UserMode) &&
          SePrivilegeEnabled(Ta, SeLuid(SE_CHANGE_NOTIFY_PRIVILEGE), UserMode),
          "sb: no privilege of the creator survives but SeChangeNotifyPrivilege");

    // Isolation between apps: each one's object directory and objects.
    PSECURITY_DESCRIPTOR DirA = ObGetObjectSecurity(A->NamedObjects);
    const GENERIC_MAPPING *DirMap = &ObpDirectoryObjectType->TypeInfo.GenericMapping;
    Check(DirA && AllowedFor(DirA, Ta, DIRECTORY_CREATE_OBJECT, DirMap) &&
          !AllowedFor(DirA, Tb, DIRECTORY_QUERY, DirMap) && !AllowedFor(DirA, Tp, DIRECTORY_QUERY, DirMap),
          "sb: an app creates in its own directory; other apps cannot even look inside");
    PSECURITY_DESCRIPTOR Obj = NULL;
    NTSTATUS S = DirA ? SeAssignSecurity(DirA, NULL, &Obj, false, Ta, &EventMapping, UserMode) : STATUS_UNSUCCESSFUL;
    Check(NT_SUCCESS(S) && Allowed(Obj, Ta, EVENT_ALL_ACCESS) && !Allowed(Obj, Tb, SYNCHRONIZE) &&
          !Allowed(Obj, Tp, SYNCHRONIZE),
          "sb: an app's named objects are its own (inherited from its directory)");
    if (Obj)
        SeReleaseSecurityDescriptor(Obj);
    if (DirA)
        SeReleaseSecurityDescriptor(DirA);
    S = SeAssignSecurity(NULL, NULL, &Obj, false, Tb, &EventMapping, UserMode);
    Check(NT_SUCCESS(S) && Allowed(Obj, Tb, EVENT_ALL_ACCESS) && !Allowed(Obj, Ta, SYNCHRONIZE),
          "sb: unnamed objects get the app's default DACL (app and SYSTEM only)");
    if (Obj)
        SeReleaseSecurityDescriptor(Obj);

    // Profiles against ordinary objects.
    PSECURITY_DESCRIPTOR Shared = DaclSd(SeLocalSystemSid, GENERIC_ALL, SeWorldSid, GENERIC_READ | SYNCHRONIZE);
    Check(!Allowed(Shared, Ta, SYNCHRONIZE) && Allowed(Shared, Tb, EVENT_QUERY_STATE | SYNCHRONIZE) &&
          !Allowed(Shared, Tb, EVENT_MODIFY_STATE) && Allowed(Shared, Tp, EVENT_QUERY_STATE),
          "sb: world-readable objects: strict sees nothing, compat/performance read but never write");
    SeReleaseSecurityDescriptor(Shared);
    PSECURITY_DESCRIPTOR Private = DaclSd(SeLocalSystemSid, GENERIC_ALL, NULL, 0);
    Check(!Allowed(Private, Ta, SYNCHRONIZE) && !Allowed(Private, Tb, SYNCHRONIZE) &&
          !Allowed(Private, Tp, SYNCHRONIZE),
          "sb: objects only the user's own SID may open stay closed to every profile");
    SeReleaseSecurityDescriptor(Private);

    // System calls.
    Check(!(A->SyscallFilter[0x2B >> 3] & (1u << (0x2B & 7))) && (A->SyscallFilter[0x09 >> 3] & (1u << (0x09 & 7))) &&
          !(B->SyscallFilter[0x3A >> 3] & (1u << (0x3A & 7))) && (B->SyscallFilter[0x33 >> 3] & (1u << (0x33 & 7))),
          "sb: system-call filters (NtCreateToken, NtCreateLogonSession never; NtClose, NtCreateFile yes)");

    // Files (keys are canonical upper case, see IoGetFileKey).
    char Own[48];
    RtlFormatString(Own, sizeof(Own), "\\SYSTEMROOT\\APPS\\%s\\SETTINGS.INI", A->Key);
    Check(NT_SUCCESS(SbpCheckFileOpen(A, Own, true)) && SbpCheckFileOpen(B, Own, false) == STATUS_ACCESS_DENIED &&
          SbpCheckFileOpen(A, "\\SYSTEMROOT\\APPS", false) == STATUS_ACCESS_DENIED,
          "sb: an app's data folder is its own; other apps and the list of apps are closed");
    Check(NT_SUCCESS(SbpCheckFileOpen(A, "\\SYSTEMROOT\\SYSTEM\\NTDLL.DLL", false)) &&
          SbpCheckFileOpen(A, "\\SYSTEMROOT\\SYSTEM\\NTDLL.DLL", true) == STATUS_ACCESS_DENIED &&
          SbpCheckFileOpen(A, "\\WARNING.TXT", false) == STATUS_ACCESS_DENIED &&
          NT_SUCCESS(SbpCheckFileOpen(B, "\\WARNING.TXT", false)) &&
          SbpCheckFileOpen(B, "\\WARNING.TXT", true) == STATUS_ACCESS_DENIED,
          "sb: system files read-only; elsewhere strict sees nothing, compat reads only");
    Check(SbpCheckFilePath(A, "\\SystemRoot\\SYSTEM\\..\\APPS\\X") == STATUS_ACCESS_DENIED &&
          SbpCheckFilePath(A, "\\SystemRoot\\.\\SYSTEM") == STATUS_ACCESS_DENIED &&
          SbpCheckFilePath(A, "\\SystemRoot\\SYSTEM\\A.TXT:stream") == STATUS_ACCESS_DENIED &&
          SbpCheckFilePath(B, "\\Device\\Harddisk0\\X") == STATUS_ACCESS_DENIED &&
          NT_SUCCESS(SbpCheckFilePath(A, "\\SystemRoot\\SYSTEM\\..FOO")),
          "sb: no \".\" or \"..\" components, streams or raw devices in app file names");

    ObDereferenceObject(Ta);
    ObDereferenceObject(Tb);
    ObDereferenceObject(Tp);
    WCHAR PathA[160];
    memcpy(PathA, A->NamedObjectsPath, sizeof(PathA));
    SbDereferenceSandbox(A);
    SbDereferenceSandbox(B);
    SbDereferenceSandbox(P);
    Check(!NameExists(PathA), "sb: an app's directory leaves the namespace with its last process");
}

// A strict app from user mode. The kernel leaves a global event that the
// app must not see (its \BaseNamedObjects is its own directory).
void SbRunSandboxedProgramTest(void)
{
    UNICODE_STRING Name = RTL_CONSTANT_STRING(u"\\BaseNamedObjects\\OnoSbGlobalProbe");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    void *Body;
    HANDLE Probe = NULL;
    NTSTATUS S = ObCreateObject(KernelMode, ExEventObjectType, &Oa, sizeof(KEVENT), &Body);
    if (NT_SUCCESS(S)) {
        KeInitializeEvent(Body, NotificationEvent, false);
        S = ObInsertObject(Body, EVENT_ALL_ACCESS, KernelMode, &Probe);
    }
    Check(NT_SUCCESS(S), "sb: global probe event for the sandboxed test");

    static const struct { const char *Name; ONO_SANDBOX_PROFILE Profile; const char *What; } Runs[] = {
        { "org.onoos.sandboxtest", OnoSandboxStrict, "sb: strict app passed its user-mode checks (ONOSBTST.EXE)" },
        { "org.onoos.sandboxtest.compat", OnoSandboxCompat,
          "sb: compat app passed its user-mode checks (ONOSBTST.EXE)" },
    };
    for (unsigned i = 0; i < ARRAY_SIZE(Runs); i++) {
        SB_SANDBOX *Sb;
        S = SbCreateSandbox(Runs[i].Name, Runs[i].Profile, 0, &Sb);
        Check(NT_SUCCESS(S), "sb: sandbox for ONOSBTST.EXE");
        S = PsRunSandboxedProgram("ONOSBTST.EXE", Sb);
        SbDereferenceSandbox(Sb);
        if (S == STATUS_OBJECT_NAME_NOT_FOUND) {
            KdPrint("sb: ONOSBTST.EXE not on this image, user-mode sandbox test skipped\n");
            break;
        }
        Check(S == STATUS_SUCCESS, Runs[i].What);
    }
    ObCloseHandle(Probe, KernelMode);
}
