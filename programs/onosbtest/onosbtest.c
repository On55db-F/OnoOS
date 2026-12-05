// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onosbtst.exe: the App Sandbox test app (docs/APP-SANDBOX.md). The kernel
// starts it at boot twice, in a strict sandbox "org.onoos.sandboxtest" and
// in a compat sandbox "org.onoos.sandboxtest.compat", and stops the boot
// unless both runs exit with STATUS_SUCCESS. Each check is a rule
// the sandbox promises, seen from inside.

#include <onoos/ntapi.h>
#include <onoos/appsandbox.h>
#include <onoos/ntlpcapi.h>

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

static int Failures;
static bool Strict;     // else compat

static void Expect(bool Ok, const char *What, NTSTATUS Status)
{
    if (!Ok)
        Failures++;
    Print("onosbtst: [%s] %s (0x%08X)\n", Ok ? " OK " : "FAIL", What, (unsigned)Status);
}

static NTSTATUS OpenEvent(const WCHAR *Path, ACCESS_MASK Access, HANDLE *Handle)
{
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, Path);
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    *Handle = NULL;
    return NtOpenEvent(Handle, Access, &Oa);
}

static NTSTATUS OpenFile(const WCHAR *Path, ACCESS_MASK Access)
{
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, Path);
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, 0, NULL, NULL);
    IO_STATUS_BLOCK Iosb;
    HANDLE Handle = NULL;
    NTSTATUS Status = NtOpenFile(&Handle, Access, &Oa, &Iosb, FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT);
    if (NT_SUCCESS(Status))
        NtClose(Handle);
    return Status;
}

static bool SameSid(const void *A, const void *B)
{
    const SID *Sa = A, *Sb = B;
    if (Sa->SubAuthorityCount != Sb->SubAuthorityCount)
        return false;
    const uint8_t *Pa = A, *Pb = B;
    for (unsigned i = 0; i < 8u + 4u * Sa->SubAuthorityCount; i++)
        if (Pa[i] != Pb[i])
            return false;
    return true;
}

static void CheckIdentity(ONO_APP_SANDBOX_INFORMATION *Info)
{
    ULONG Length = 0;
    NTSTATUS S = NtQueryInformationProcess(NtCurrentProcess(), ProcessOnoAppSandboxInformation, Info, sizeof(*Info),
                                           &Length);
    Strict = Info->Profile == OnoSandboxStrict;
    bool Ok = NT_SUCCESS(S) && Length == sizeof(*Info) &&
              (Info->Profile == OnoSandboxStrict || Info->Profile == OnoSandboxCompat) && Info->Permissions == 0 &&
              Info->AppNumber != 0;
    const char *N = Strict ? "org.onoos.sandboxtest" : "org.onoos.sandboxtest.compat";
    for (unsigned i = 0; Ok && (i == 0 || N[i - 1]); i++)
        Ok = Info->AppName[i] == N[i];
    const char *K = Strict ? "18AC7476" : "55FB2C34";
    for (unsigned i = 0; Ok && i <= 8; i++)
        Ok = Info->AppKey[i] == K[i];
    Print("onosbtst: running in the %s profile\n", Strict ? "strict" : "compat");
    Expect(Ok, "identity: profile, no permissions, name and data key", S);

    // The token: restricted to the app SID, low integrity, one privilege.
    HANDLE Token;
    S = NtOpenProcessToken(NtCurrentProcess(), TOKEN_QUERY, &Token);
    Expect(NT_SUCCESS(S), "the app opens its own token (its default DACL names the app SID)", S);
    if (!NT_SUCCESS(S))
        return;
    union {
        TOKEN_GROUPS Groups;
        TOKEN_MANDATORY_LABEL Label;
        TOKEN_PRIVILEGES Privileges;
        uint8_t Raw[1024];
    } Buf;
    ULONG Returned;
    ULONG IsAppContainer = 0;
    S = NtQueryInformationToken(Token, TokenIsAppContainer, &IsAppContainer, sizeof(IsAppContainer), &Returned);
    if (Strict) {
        Expect(NT_SUCCESS(S) && IsAppContainer == 1, "token: an AppContainer token", S);
        S = NtQueryInformationToken(Token, TokenAppContainerSid, &Buf, sizeof(Buf), &Returned);
        Expect(NT_SUCCESS(S) && SameSid(((TOKEN_APPCONTAINER_INFORMATION *)&Buf)->TokenAppContainer, Info->AppSid),
               "token: its package SID is the app SID", S);
        S = NtQueryInformationToken(Token, TokenCapabilities, &Buf, sizeof(Buf), &Returned);
        Expect(NT_SUCCESS(S) && Buf.Groups.GroupCount == 0, "token: no capability (no permission granted)", S);
    } else {
        Expect(NT_SUCCESS(S) && IsAppContainer == 0, "token: not an AppContainer token", S);
        S = NtQueryInformationToken(Token, TokenRestrictedSids, &Buf, sizeof(Buf), &Returned);
        Expect(NT_SUCCESS(S) && Buf.Groups.GroupCount == 5 && SameSid(Buf.Groups.Groups[0].Sid, Info->AppSid),
               "token: restricted to the app SID and the shared groups (never the user)", S);
    }
    S = NtQueryInformationToken(Token, TokenIntegrityLevel, &Buf, sizeof(Buf), &Returned);
    const SID *Level = Buf.Label.Label.Sid;
    Expect(NT_SUCCESS(S) && Level->SubAuthority[0] == (Strict ? SECURITY_MANDATORY_LOW_RID
                                                              : SECURITY_MANDATORY_MEDIUM_RID),
           Strict ? "token: low integrity" : "token: medium integrity", S);
    S = NtQueryInformationToken(Token, TokenPrivileges, &Buf, sizeof(Buf), &Returned);
    Expect(NT_SUCCESS(S) && Buf.Privileges.PrivilegeCount == 1 &&
           Buf.Privileges.Privileges[0].Luid.LowPart == SE_CHANGE_NOTIFY_PRIVILEGE,
           "token: SeChangeNotifyPrivilege only", S);
    NtClose(Token);
}

static void CheckNamespace(const ONO_APP_SANDBOX_INFORMATION *Info)
{
    // \BaseNamedObjects is the app's own directory.
    HANDLE Mine = NULL, Again = NULL, Other = NULL;
    UNICODE_STRING Name = RTL_CONSTANT_STRING(u"\\BaseNamedObjects\\OnoSbMine");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS S = NtCreateEvent(&Mine, EVENT_ALL_ACCESS, &Oa, NotificationEvent, false);
    Expect(NT_SUCCESS(S), "create a named event in \\BaseNamedObjects", S);

    WCHAR Private[200];
    unsigned n = 0;
    for (; Info->NamedObjects[n] && n < 160; n++)
        Private[n] = Info->NamedObjects[n];
    const WCHAR *Leaf = u"\\OnoSbMine";
    for (unsigned i = 0; Leaf[i]; i++)
        Private[n++] = Leaf[i];
    Private[n] = 0;
    S = OpenEvent(Private, EVENT_MODIFY_STATE, &Again);
    Expect(NT_SUCCESS(S), "... it is in the app's own directory (\\Sessions\\0\\AppContainerNamedObjects\\<SID>)", S);
    if (Again)
        NtClose(Again);
    if (Mine)
        NtClose(Mine);

    // The kernel's global \BaseNamedObjects\OnoSbGlobalProbe is invisible,
    // whatever the path used to reach the global directory.
    S = OpenEvent(u"\\BaseNamedObjects\\OnoSbGlobalProbe", SYNCHRONIZE, &Other);
    Expect(S == STATUS_OBJECT_NAME_NOT_FOUND, "global named objects are invisible", S);
    S = OpenEvent(u"\\??\\GLOBALROOT\\BaseNamedObjects\\OnoSbGlobalProbe", SYNCHRONIZE, &Other);
    Expect(S == STATUS_OBJECT_NAME_NOT_FOUND, "... also through \\??\\GLOBALROOT", S);
    if (Other)
        NtClose(Other);
}

static void CheckSystemCalls(void)
{
    LUID Luid;
    NTSTATUS S = NtCreateLogonSession(&Luid);
    Expect(S == STATUS_ACCESS_DENIED, "system-call filter: NtCreateLogonSession refused", S);
    S = NtImpersonateAnonymousToken(NtCurrentThread());
    Expect(S == STATUS_ACCESS_DENIED, "system-call filter: NtImpersonateAnonymousToken refused", S);
    // \RPC Control: brokers' ports. Strict apps cannot create ports at all
    // (filter); no sandboxed app may put a name there (object manager).
    HANDLE Port = NULL;
    UNICODE_STRING PortName = RTL_CONSTANT_STRING(u"\\RPC Control\\OnoSbSquat");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &PortName, 0, NULL, NULL);
    S = NtAlpcCreatePort(&Port, &Oa, NULL);
    Expect(S == STATUS_ACCESS_DENIED, "no port names in \\RPC Control (no squatting of service ports)", S);
    if (NT_SUCCESS(S))
        NtClose(Port);
    LARGE_INTEGER Time;
    S = NtQuerySystemTime(&Time);
    Expect(NT_SUCCESS(S), "system-call filter: ordinary services work", S);
}

static void CheckFiles(void)
{
    NTSTATUS S = OpenFile(u"\\SystemRoot\\SYSTEM\\NTDLL.DLL", FILE_READ_DATA | SYNCHRONIZE);
    Expect(NT_SUCCESS(S), "files: system files can be read", S);
    S = OpenFile(u"\\SystemRoot\\SYSTEM\\NTDLL.DLL", FILE_WRITE_DATA | SYNCHRONIZE);
    Expect(S == STATUS_ACCESS_DENIED, "files: ... never written", S);
    S = OpenFile(u"\\SystemRoot\\SYSTEM\\ONOINIT.EXE", FILE_WRITE_ATTRIBUTES | SYNCHRONIZE);
    Expect(S == STATUS_ACCESS_DENIED, "files: ... nor their attributes", S);
    S = OpenFile(u"\\WARNING.TXT", FILE_READ_DATA | SYNCHRONIZE);
    if (Strict)
        Expect(S == STATUS_ACCESS_DENIED, "files: nothing outside the app's folder and system files", S);
    else
        Expect(NT_SUCCESS(S), "files: compat reads outside its folder", S);
    S = OpenFile(u"\\WARNING.TXT", FILE_WRITE_DATA | SYNCHRONIZE);
    Expect(S == STATUS_ACCESS_DENIED, "files: ... and never writes there", S);
    S = OpenFile(u"\\SystemRoot\\SYSTEM\\..\\..\\WARNING.TXT", FILE_READ_DATA | SYNCHRONIZE);
    Expect(S == STATUS_ACCESS_DENIED, "files: no \"..\" in names", S);
    S = OpenFile(u"\\Device\\CdRom0", FILE_READ_DATA | SYNCHRONIZE);
    Expect(S == STATUS_ACCESS_DENIED, "files: no raw devices", S);
}

NTSTATUS NtProcessStartup(ONOOS_PEB *Peb)
{
    (void)Peb;
    ONO_APP_SANDBOX_INFORMATION Info;
    Print("onosbtst: App Sandbox test app, checking its confinement from user mode\n");
    CheckIdentity(&Info);
    CheckNamespace(&Info);
    CheckSystemCalls();
    CheckFiles();
    if (Failures) {
        Print("onosbtst: %d check(s) failed\n", Failures);
        return STATUS_UNSUCCESSFUL;
    }
    Print("onosbtst: all App Sandbox checks passed\n");
    return STATUS_SUCCESS;
}
