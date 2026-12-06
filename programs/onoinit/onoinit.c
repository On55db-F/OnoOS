// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onoinit: the first user-mode process of OnoOS (native subsystem, like a
// session manager). The kernel starts it once its own initialisation is
// done. For now it proves that user mode works end to end: it prints through
// a system call, uses virtual memory services, and exits with a status that
// the kernel reports. Later it will start the subsystem server and the
// first sessions.

#include <onoos/ntapi.h>
#include "lsaclient.h"
#include "onoinit.h"

void Print(const char *Format, ...)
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

static bool CheckVirtualMemory(void)
{
    void *Base = NULL;
    SIZE_T Size = 3 * 4096 + 100;
    NTSTATUS Status = NtAllocateVirtualMemory(NtCurrentProcess(), &Base, 0, &Size,
                                              MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!NT_SUCCESS(Status)) {
        Print("onoinit: NtAllocateVirtualMemory failed (0x%08X)\n", (unsigned)Status);
        return false;
    }

    // Fresh pages are zero; write a pattern and read it back.
    uint32_t *Words = Base;
    for (SIZE_T i = 0; i < Size / 4; i++)
        if (Words[i] != 0)
            return false;
    for (SIZE_T i = 0; i < Size / 4; i++)
        Words[i] = (uint32_t)i * 2654435761u;
    for (SIZE_T i = 0; i < Size / 4; i++)
        if (Words[i] != (uint32_t)i * 2654435761u)
            return false;

    // Read-only, then free.
    ULONG Old = 0;
    void *ProtectBase = Base;
    SIZE_T ProtectSize = 4096;
    Status = NtProtectVirtualMemory(NtCurrentProcess(), &ProtectBase, &ProtectSize, PAGE_READONLY, &Old);
    if (!NT_SUCCESS(Status) || Old != PAGE_READWRITE)
        return false;

    SIZE_T FreeSize = 0;
    Status = NtFreeVirtualMemory(NtCurrentProcess(), &Base, &FreeSize, MEM_RELEASE);
    if (!NT_SUCCESS(Status))
        return false;

    Print("onoinit: virtual memory: allocated, used, protected and freed %llu KiB\n",
          (unsigned long long)(Size >> 10));
    return true;
}

// Uses about Depth KiB of stack, beyond the initially committed part, so the
// kernel must grow the stack on guard-page faults.
static __attribute__((noinline)) uint32_t UseStack(uint32_t Depth)
{
    volatile uint8_t Frame[1024];
    for (unsigned i = 0; i < sizeof(Frame); i += 256)
        Frame[i] = (uint8_t)Depth;
    return Depth ? Frame[0] + UseStack(Depth - 1) : 0;
}

static bool CheckObjects(void)
{
    // Unnamed synchronisation event: not signalled, then signalled.
    HANDLE Event;
    NTSTATUS Status = NtCreateEvent(&Event, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, false);
    if (!NT_SUCCESS(Status)) {
        Print("onoinit: NtCreateEvent failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    LARGE_INTEGER Zero = { .QuadPart = 0 };
    if (NtWaitForSingleObject(Event, false, &Zero) != STATUS_TIMEOUT)
        return false;
    LONG Previous = -1;
    if (!NT_SUCCESS(NtSetEvent(Event, &Previous)) || Previous != 0)
        return false;
    if (NtWaitForSingleObject(Event, false, &Zero) != STATUS_WAIT_0)
        return false;
    // A synchronisation event resets itself when a wait is satisfied.
    if (NtWaitForSingleObject(Event, false, &Zero) != STATUS_TIMEOUT)
        return false;

    // A named notification event in the object namespace, opened by name.
    static const WCHAR NameText[] = u"\\BaseNamedObjects\\OnoInitReady";
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, NameText);
    OBJECT_ATTRIBUTES Attributes;
    InitializeObjectAttributes(&Attributes, &Name, 0, NULL, NULL);
    HANDLE Named, Opened;
    Status = NtCreateEvent(&Named, EVENT_ALL_ACCESS, &Attributes, NotificationEvent, true);
    if (NT_SUCCESS(Status)) {
        if (!NT_SUCCESS(NtOpenEvent(&Opened, SYNCHRONIZE, &Attributes)))
            return false;
        HANDLE Both[2] = { Opened, Named };
        if (NtWaitForMultipleObjects(2, Both, WaitAll, false, &Zero) != STATUS_WAIT_0)
            return false;
        // Opened with SYNCHRONIZE only: changing the state must be refused.
        if (NtSetEvent(Opened, NULL) != STATUS_ACCESS_DENIED)
            return false;
        NtClose(Opened);
        NtClose(Named);
    } else {
        Print("onoinit: named event not available (0x%08X), skipped\n", (unsigned)Status);
    }

    // A real handle to this process, then a 10 ms sleep.
    HANDLE Self;
    if (!NT_SUCCESS(NtDuplicateObject(NtCurrentProcess(), NtCurrentProcess(), NtCurrentProcess(), &Self, 0, 0,
                                      DUPLICATE_SAME_ACCESS)))
        return false;
    if (NtWaitForSingleObject(Self, false, &Zero) != STATUS_TIMEOUT)   // the process is still running
        return false;
    LARGE_INTEGER Before, After;
    LARGE_INTEGER Delay = { .QuadPart = -10 * 10000 };   // 10 ms, relative
    NtQuerySystemTime(&Before);
    if (!NT_SUCCESS(NtDelayExecution(false, &Delay)))
        return false;
    NtQuerySystemTime(&After);
    if (After.QuadPart - Before.QuadPart < 9 * 10000)
        return false;
    if (!NT_SUCCESS(NtClose(Self)) || NtClose(Self) != STATUS_INVALID_HANDLE)
        return false;
    NtClose(Event);

    // The image is visible through NtQueryVirtualMemory.
    MEMORY_BASIC_INFORMATION Info;
    if (!NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), (void *)CheckObjects, MemoryBasicInformation,
                                         &Info, sizeof(Info), NULL)) ||
        Info.State != MEM_COMMIT || Info.Protect != PAGE_EXECUTE_READ)
        return false;

    Print("onoinit: objects: events, waits, handles, sleep and memory queries work\n");
    return true;
}

// Shared memory through a named section: two views of it in this process
// see the same pages, a write-copy view gets private copies, and the
// images (this program, ntdll) are image views.
static bool CheckSections(void)
{
    static const WCHAR NameText[] = u"\\BaseNamedObjects\\OnoInitSharedMemory";
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, NameText);
    OBJECT_ATTRIBUTES Attributes;
    InitializeObjectAttributes(&Attributes, &Name, 0, NULL, NULL);
    LARGE_INTEGER Size = { .QuadPart = 64 * 1024 };
    HANDLE Section, Opened;
    NTSTATUS Status = NtCreateSection(&Section, SECTION_ALL_ACCESS, &Attributes, &Size, PAGE_READWRITE, SEC_COMMIT,
                                      NULL);
    if (!NT_SUCCESS(Status)) {
        Print("onoinit: NtCreateSection failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    if (!NT_SUCCESS(NtOpenSection(&Opened, SECTION_MAP_READ | SECTION_MAP_WRITE, &Attributes)))
        return false;

    void *First = NULL, *Second = NULL, *Copy = NULL;
    SIZE_T FirstSize = 0, SecondSize = 0, CopySize = 0;
    if (!NT_SUCCESS(NtMapViewOfSection(Section, NtCurrentProcess(), &First, 0, 0, NULL, &FirstSize, ViewUnmap, 0,
                                       PAGE_READWRITE)) ||
        !NT_SUCCESS(NtMapViewOfSection(Opened, NtCurrentProcess(), &Second, 0, 0, NULL, &SecondSize, ViewUnmap, 0,
                                       PAGE_READWRITE)) ||
        !NT_SUCCESS(NtMapViewOfSection(Section, NtCurrentProcess(), &Copy, 0, 0, NULL, &CopySize, ViewUnmap, 0,
                                       PAGE_WRITECOPY)))
        return false;
    if (First == Second || FirstSize != 64 * 1024)
        return false;

    volatile uint32_t *A = First, *B = Second, *C = Copy;
    A[1000] = 0x0A0B0C0D;
    if (B[1000] != 0x0A0B0C0D || C[1000] != 0x0A0B0C0D)   // all three views share the page
        return false;
    C[1000] = 42;                                           // private copy for this view only
    if (A[1000] != 0x0A0B0C0D || B[1000] != 0x0A0B0C0D || C[1000] != 42)
        return false;

    // A view opened for reading only cannot be mapped writable.
    HANDLE ReadOnly;
    void *Refused = NULL;
    SIZE_T RefusedSize = 0;
    if (!NT_SUCCESS(NtOpenSection(&ReadOnly, SECTION_MAP_READ, &Attributes)) ||
        NtMapViewOfSection(ReadOnly, NtCurrentProcess(), &Refused, 0, 0, NULL, &RefusedSize, ViewUnmap, 0,
                           PAGE_READWRITE) != STATUS_ACCESS_DENIED)
        return false;
    NtClose(ReadOnly);

    SECTION_BASIC_INFORMATION Basic;
    MEMORY_BASIC_INFORMATION Mapped, Image, Ntdll;
    if (!NT_SUCCESS(NtQuerySection(Section, SectionBasicInformation, &Basic, sizeof(Basic), NULL)) ||
        Basic.MaximumSize.QuadPart != 64 * 1024 || !(Basic.AllocationAttributes & SEC_COMMIT))
        return false;
    if (!NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), First, MemoryBasicInformation, &Mapped,
                                         sizeof(Mapped), NULL)) ||
        !NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), (void *)CheckSections, MemoryBasicInformation,
                                         &Image, sizeof(Image), NULL)) ||
        !NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), (void *)NtClose, MemoryBasicInformation, &Ntdll,
                                         sizeof(Ntdll), NULL)))
        return false;
    if (Mapped.Type != MEM_MAPPED || Image.Type != MEM_IMAGE || Ntdll.Type != MEM_IMAGE ||
        Ntdll.Protect != PAGE_EXECUTE_READ)
        return false;

    if (!NT_SUCCESS(NtUnmapViewOfSection(NtCurrentProcess(), First)) ||
        !NT_SUCCESS(NtUnmapViewOfSection(NtCurrentProcess(), Second)) ||
        !NT_SUCCESS(NtUnmapViewOfSection(NtCurrentProcess(), Copy)) ||
        NtUnmapViewOfSection(NtCurrentProcess(), Copy) != STATUS_NOT_MAPPED_VIEW)
        return false;
    NtClose(Opened);
    NtClose(Section);

    VM_COUNTERS_EX Counters;
    ULONG Returned = 0;
    if (!NT_SUCCESS(NtQueryInformationProcess(NtCurrentProcess(), ProcessVmCounters, &Counters, sizeof(Counters),
                                              &Returned)) ||
        Returned != sizeof(Counters) || !Counters.WorkingSetSize || !Counters.PageFaultCount)
        return false;
    Print("onoinit: sections: shared views, copy-on-write, image views work "
          "(working set %llu KiB, private %llu KiB, %u page faults)\n",
          (unsigned long long)(Counters.WorkingSetSize >> 10), (unsigned long long)(Counters.PrivateUsage >> 10),
          (unsigned)Counters.PageFaultCount);
    return true;
}

// Files: handles, reads and writes, file sections (image and data, writable
// views coherent with NtWriteFile), and the rules that protect running
// images and the page file. The disk part runs when the I/O test disks are
// attached (tools/io-test.sh).

static NTSTATUS OpenFile(HANDLE *Handle, const WCHAR *Path, ACCESS_MASK Access)
{
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, Path);
    OBJECT_ATTRIBUTES Attributes;
    InitializeObjectAttributes(&Attributes, &Name, 0, NULL, NULL);
    IO_STATUS_BLOCK Iosb;
    return NtOpenFile(Handle, Access, &Attributes, &Iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
}

static bool SameBytes(const volatile void *A, const void *B, SIZE_T Length)
{
    const volatile uint8_t *X = A;
    const uint8_t *Y = B;
    for (SIZE_T i = 0; i < Length; i++)
        if (X[i] != Y[i])
            return false;
    return true;
}

static bool CheckFiles(void)
{
    // A program image through a handle: read it, map it as an image.
    HANDLE File, Section;
    IO_STATUS_BLOCK Iosb;
    NTSTATUS Status = OpenFile(&File, u"\\SystemRoot\\SYSTEM\\NTDLL.DLL", FILE_GENERIC_READ | FILE_EXECUTE);
    if (!NT_SUCCESS(Status)) {
        Print("onoinit: NtOpenFile(NTDLL.DLL) failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    char Mz[2] = { 0 };
    FILE_STANDARD_INFORMATION Standard;
    FILE_POSITION_INFORMATION Position;
    if (!NT_SUCCESS(NtReadFile(File, NULL, NULL, NULL, &Iosb, Mz, 2, NULL, NULL)) || Iosb.Information != 2 ||
        Mz[0] != 'M' || Mz[1] != 'Z' ||
        !NT_SUCCESS(NtQueryInformationFile(File, &Iosb, &Standard, sizeof(Standard), FileStandardInformation)) ||
        Standard.EndOfFile < 1024 || Standard.Directory ||
        !NT_SUCCESS(NtQueryInformationFile(File, &Iosb, &Position, sizeof(Position), FilePositionInformation)) ||
        Position.CurrentByteOffset.QuadPart != 2)
        return false;
    LARGE_INTEGER Past = { .QuadPart = Standard.EndOfFile };
    if (NtReadFile(File, NULL, NULL, NULL, &Iosb, Mz, 2, &Past, NULL) != STATUS_END_OF_FILE)
        return false;
    if (!NT_SUCCESS(Status = NtCreateSection(&Section, SECTION_MAP_READ | SECTION_MAP_EXECUTE | SECTION_QUERY, NULL,
                                             NULL, PAGE_EXECUTE_READ, SEC_IMAGE, File))) {
        Print("onoinit: NtCreateSection(SEC_IMAGE, NTDLL.DLL) failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    MEMORY_BASIC_INFORMATION Loaded;
    void *View = NULL;
    SIZE_T ViewSize = 0;
    if (!NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), (void *)NtClose, MemoryBasicInformation, &Loaded,
                                         sizeof(Loaded), NULL)))
        return false;
    // ntdll is already at its base here, so the second view goes elsewhere.
    Status = NtMapViewOfSection(Section, NtCurrentProcess(), &View, 0, 0, NULL, &ViewSize, ViewUnmap, 0,
                                PAGE_EXECUTE_READ);
    if (Status != STATUS_IMAGE_NOT_AT_BASE || !SameBytes(View, Loaded.AllocationBase, 4096))
        return false;
    NtUnmapViewOfSection(NtCurrentProcess(), View);
    NtClose(Section);
    NtClose(File);

    // A running image (or a CD) cannot be opened for writing.
    Status = OpenFile(&File, u"\\SystemRoot\\SYSTEM\\NTDLL.DLL", FILE_GENERIC_READ | FILE_GENERIC_WRITE);
    if (Status != STATUS_SHARING_VIOLATION && Status != STATUS_MEDIA_WRITE_PROTECTED)
        return false;

    // Data files on the test disk.
    Status = OpenFile(&File, u"\\Device\\Harddisk0\\Partition1\\ONOMAP.DAT",
                      FILE_GENERIC_READ | FILE_GENERIC_WRITE);
    // No such disk, or a partition no file system recognises (for example a
    // locked encrypted volume): nothing to write to.
    if (Status == STATUS_OBJECT_PATH_NOT_FOUND || Status == STATUS_OBJECT_NAME_NOT_FOUND ||
        Status == STATUS_UNRECOGNIZED_VOLUME) {
        Print("onoinit: files: handles, reads, image sections work (no test disk: writes not tested)\n");
        return true;
    }
    if (!NT_SUCCESS(Status)) {
        Print("onoinit: NtOpenFile(ONOMAP.DAT) failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    static const char Written[] = "file write ok";
    static const char Mapped[] = "mapped write ok";
    static const char Late[] = "late file write";
    char Back[32] = { 0 };
    LARGE_INTEGER At100 = { .QuadPart = 100 }, At1008 = { .QuadPart = 0x1008 }, At200 = { .QuadPart = 200 };
    LARGE_INTEGER Huge = { .QuadPart = 1 << 30 };
    if (!NT_SUCCESS(NtWriteFile(File, NULL, NULL, NULL, &Iosb, Written, sizeof(Written), &At100, NULL)) ||
        Iosb.Information != sizeof(Written) ||
        !NT_SUCCESS(NtReadFile(File, NULL, NULL, NULL, &Iosb, Back, sizeof(Written), &At100, NULL)) ||
        !SameBytes(Back, Written, sizeof(Written)) ||
        NtWriteFile(File, NULL, NULL, NULL, &Iosb, Written, sizeof(Written), &Huge, NULL) != STATUS_DISK_FULL)
        return false;

    if (!NT_SUCCESS(Status = NtCreateSection(&Section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT,
                                             File))) {
        Print("onoinit: NtCreateSection(PAGE_READWRITE, ONOMAP.DAT) failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    View = NULL;
    ViewSize = 0;
    if (!NT_SUCCESS(NtMapViewOfSection(Section, NtCurrentProcess(), &View, 0, 0, NULL, &ViewSize, ViewUnmap, 0,
                                       PAGE_READWRITE)))
        return false;
    volatile char *Bytes = View;
    if (!SameBytes(Bytes + 100, Written, sizeof(Written)))
        return false;                       // the view sees the earlier file write
    for (SIZE_T i = 0; i < sizeof(Mapped); i++)
        Bytes[0x1008 + i] = Mapped[i];
    memset(Back, 0, sizeof(Back));
    if (!NT_SUCCESS(NtReadFile(File, NULL, NULL, NULL, &Iosb, Back, sizeof(Mapped), &At1008, NULL)) ||
        !SameBytes(Back, Mapped, sizeof(Mapped)))
        return false;                       // file reads see the view's write
    if (!NT_SUCCESS(NtWriteFile(File, NULL, NULL, NULL, &Iosb, Late, sizeof(Late), &At200, NULL)) ||
        !SameBytes(Bytes + 200, Late, sizeof(Late)))
        return false;                       // the view sees later file writes
    void *FlushBase = View;
    SIZE_T FlushSize = 0;
    if (!NT_SUCCESS(Status = NtFlushVirtualMemory(NtCurrentProcess(), &FlushBase, &FlushSize, &Iosb))) {
        Print("onoinit: NtFlushVirtualMemory failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    NtUnmapViewOfSection(NtCurrentProcess(), View);
    NtClose(Section);
    NtClose(File);

    // Read-only handle: no writable section; the page file: never.
    if (!NT_SUCCESS(OpenFile(&File, u"\\Device\\Harddisk0\\Partition1\\ONOMAP.DAT", FILE_GENERIC_READ)) ||
        NtCreateSection(&Section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, File) !=
            STATUS_ACCESS_DENIED ||
        NtWriteFile(File, NULL, NULL, NULL, &Iosb, Written, 1, &At100, NULL) != STATUS_ACCESS_DENIED)
        return false;
    NtClose(File);
    Status = OpenFile(&File, u"\\Device\\Harddisk0\\Partition2\\PAGEFILE.SYS", FILE_GENERIC_READ);
    if (NT_SUCCESS(Status))
        return false;
    Print("onoinit: files: handles, reads, writes, image and writable file sections are coherent "
          "(page file protected: 0x%08X)\n", (unsigned)Status);
    return true;
}

// Security: the process token, privileges, object security, access checks.
static const GENERIC_MAPPING EventMapping = {
    STANDARD_RIGHTS_READ | EVENT_QUERY_STATE, STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE,
    STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE, EVENT_ALL_ACCESS,
};

#define SECURITY_FAIL(What) do { Print("onoinit: security check failed: %s\n", What); return false; } while (0)

static bool PrivilegeEnabled(HANDLE Token, ULONG Privilege)
{
    uint64_t Buffer[64];
    ULONG Length;
    if (!NT_SUCCESS(NtQueryInformationToken(Token, TokenPrivileges, Buffer, sizeof(Buffer), &Length)))
        return false;
    TOKEN_PRIVILEGES *P = (TOKEN_PRIVILEGES *)Buffer;
    for (ULONG i = 0; i < P->PrivilegeCount; i++)
        if (P->Privileges[i].Luid.LowPart == Privilege)
            return (P->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0;
    return false;
}

static bool CheckSecurity(void)
{
    HANDLE Token;
    if (!NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_DUPLICATE,
                                       &Token)))
        SECURITY_FAIL("NtOpenProcessToken");

    // Who are we? The local system account, at system integrity.
    static const SID_IDENTIFIER_AUTHORITY Nt = SECURITY_NT_AUTHORITY;
    uint64_t Buffer[64];
    ULONG Length = 0;
    if (NtQueryInformationToken(Token, TokenUser, Buffer, 8, &Length) != STATUS_BUFFER_TOO_SMALL || Length != 28)
        SECURITY_FAIL("TokenUser size");
    if (!NT_SUCCESS(NtQueryInformationToken(Token, TokenUser, Buffer, sizeof(Buffer), &Length)))
        SECURITY_FAIL("TokenUser");
    static uint8_t UserSid[SECURITY_MAX_SID_SIZE];
    if (!NT_SUCCESS(RtlCopySid(sizeof(UserSid), UserSid, ((TOKEN_USER *)Buffer)->User.Sid)))
        SECURITY_FAIL("copy the user SID");
    SID *User = (SID *)UserSid;
    if (User->SubAuthorityCount != 1 || User->SubAuthority[0] != SECURITY_LOCAL_SYSTEM_RID ||
        memcmp(&User->IdentifierAuthority, &Nt, sizeof(Nt)))
        SECURITY_FAIL("user is not S-1-5-18");
    if (!NT_SUCCESS(NtQueryInformationToken(Token, TokenIntegrityLevel, Buffer, sizeof(Buffer), &Length)) ||
        *RtlSubAuthoritySid(((TOKEN_MANDATORY_LABEL *)Buffer)->Label.Sid, 0) != SECURITY_MANDATORY_SYSTEM_RID)
        SECURITY_FAIL("integrity level");

    // Privileges: off by default, enabled on request, then off again.
    BOOLEAN Was = true;
    if (PrivilegeEnabled(Token, SE_SHUTDOWN_PRIVILEGE) ||
        !NT_SUCCESS(RtlAdjustPrivilege(SE_SHUTDOWN_PRIVILEGE, true, false, &Was)) || Was ||
        !PrivilegeEnabled(Token, SE_SHUTDOWN_PRIVILEGE) ||
        !NT_SUCCESS(RtlAdjustPrivilege(SE_SHUTDOWN_PRIVILEGE, false, false, &Was)) || !Was ||
        PrivilegeEnabled(Token, SE_SHUTDOWN_PRIVILEGE))
        SECURITY_FAIL("enable and disable a privilege");
    TOKEN_PRIVILEGES Unknown = { 1, { { { 99, 0 }, SE_PRIVILEGE_ENABLED } } };
    if (NtAdjustTokenPrivileges(Token, false, &Unknown, 0, NULL, NULL) != STATUS_NOT_ALL_ASSIGNED)
        SECURITY_FAIL("privilege not held");
    HANDLE ThreadToken;
    if (NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, false, &ThreadToken) != STATUS_NO_TOKEN)
        SECURITY_FAIL("no thread token before impersonating");

    // A named event that everyone may only wait on and query.
    uint8_t AclBuffer[64];
    ACL *Dacl = (ACL *)AclBuffer;
    static SID World = { SID_REVISION, 1, SECURITY_WORLD_SID_AUTHORITY, { SECURITY_WORLD_RID } };
    RtlCreateAcl(Dacl, sizeof(AclBuffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, SYNCHRONIZE | EVENT_QUERY_STATE, &World);
    SECURITY_DESCRIPTOR Sd;
    RtlCreateSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetDaclSecurityDescriptor(&Sd, true, Dacl, false);
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, u"\\BaseNamedObjects\\OnoInitSecured");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, 0, NULL, &Sd);
    HANDLE Event, Opened;
    if (!NT_SUCCESS(NtCreateEvent(&Event, EVENT_ALL_ACCESS, &Oa, NotificationEvent, false)))
        SECURITY_FAIL("create a secured event");
    InitializeObjectAttributes(&Oa, &Name, 0, NULL, NULL);
    if (NtOpenEvent(&Opened, EVENT_MODIFY_STATE, &Oa) != STATUS_ACCESS_DENIED)
        SECURITY_FAIL("open refused by the DACL");
    if (!NT_SUCCESS(NtOpenEvent(&Opened, SYNCHRONIZE, &Oa)))
        SECURITY_FAIL("open allowed by the DACL");
    NtClose(Opened);

    // Read the DACL back, then open it up.
    if (!NT_SUCCESS(NtQuerySecurityObject(Event, DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION, Buffer,
                                          sizeof(Buffer), &Length)))
        SECURITY_FAIL("NtQuerySecurityObject");
    BOOLEAN Present, Defaulted;
    ACL *Read = NULL;
    PSID Owner = NULL;
    RtlGetDaclSecurityDescriptor(Buffer, &Present, &Read, &Defaulted);
    RtlGetOwnerSecurityDescriptor(Buffer, &Owner, &Defaulted);
    if (!Present || !Read || Read->AceCount != 1 || !Owner)
        SECURITY_FAIL("DACL read back");
    RtlCreateAcl(Dacl, sizeof(AclBuffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, EVENT_ALL_ACCESS, &World);
    if (!NT_SUCCESS(NtSetSecurityObject(Event, DACL_SECURITY_INFORMATION, &Sd)) ||
        !NT_SUCCESS(NtOpenEvent(&Opened, EVENT_MODIFY_STATE, &Oa)))
        SECURITY_FAIL("NtSetSecurityObject");
    NtClose(Opened);
    NtClose(Event);

    // A low-integrity copy of our token, checked by NtAccessCheck.
    SECURITY_QUALITY_OF_SERVICE Qos = { sizeof(Qos), SecurityImpersonation, SECURITY_STATIC_TRACKING, false, 0 };
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, NULL);
    Oa.SecurityQualityOfService = &Qos;
    HANDLE Client;
    if (!NT_SUCCESS(NtDuplicateToken(Token, TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &Oa, false, TokenImpersonation,
                                     &Client)))
        SECURITY_FAIL("NtDuplicateToken");
    static SID Low = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_LOW_RID } };
    TOKEN_MANDATORY_LABEL Label = { { &Low, SE_GROUP_INTEGRITY } };
    if (!NT_SUCCESS(NtSetInformationToken(Client, TokenIntegrityLevel, &Label, sizeof(Label))))
        SECURITY_FAIL("lower the integrity level");

    RtlCreateSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Sd, User, false);
    RtlSetGroupSecurityDescriptor(&Sd, User, false);
    RtlSetDaclSecurityDescriptor(&Sd, true, NULL, false);      // NULL DACL: only integrity applies
    struct { PRIVILEGE_SET Set; LUID_AND_ATTRIBUTES More; } Privileges;
    ULONG SetLength = sizeof(Privileges);
    ACCESS_MASK Granted = 0;
    NTSTATUS Result = 0;
    NTSTATUS Status = NtAccessCheck(&Sd, Client, EVENT_MODIFY_STATE, &EventMapping, &Privileges.Set, &SetLength,
                                    &Granted, &Result);
    if (!NT_SUCCESS(Status) || Result != STATUS_ACCESS_DENIED) {
        Print("onoinit: NtAccessCheck 0x%08X, access 0x%08X, granted 0x%X\n", (unsigned)Status, (unsigned)Result,
              (unsigned)Granted);
        SECURITY_FAIL("low integrity may not write up");
    }
    if (!NT_SUCCESS(NtAccessCheck(&Sd, Client, EVENT_QUERY_STATE, &EventMapping, &Privileges.Set, &SetLength,
                                  &Granted, &Result)) || Result != STATUS_SUCCESS || Granted != EVENT_QUERY_STATE)
        SECURITY_FAIL("low integrity may read");
    if (NtAccessCheck(&Sd, Token, EVENT_QUERY_STATE, &EventMapping, &Privileges.Set, &SetLength, &Granted,
                      &Result) != STATUS_NO_IMPERSONATION_TOKEN)
        SECURITY_FAIL("NtAccessCheck needs an impersonation token");
    PRIVILEGE_SET Needed = { 1, PRIVILEGE_SET_ALL_NECESSARY, { { { SE_CHANGE_NOTIFY_PRIVILEGE, 0 }, 0 } } };
    BOOLEAN Held = false;
    if (!NT_SUCCESS(NtPrivilegeCheck(Client, &Needed, &Held)) || !Held ||
        !(Needed.Privilege[0].Attributes & SE_PRIVILEGE_USED_FOR_ACCESS))
        SECURITY_FAIL("NtPrivilegeCheck");
    NtClose(Client);
    NtClose(Token);
    Print("onoinit: security: system token, privileges, DACLs, integrity and access checks work\n");
    return true;
}

// Impersonation and the token services of a logon process.
static bool ThreadTokenLevel(SECURITY_IMPERSONATION_LEVEL *Level)
{
    HANDLE T;
    if (!NT_SUCCESS(NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, true, &T)))
        return false;
    ULONG Value = 0, Length;
    NTSTATUS Status = NtQueryInformationToken(T, TokenImpersonationLevel, &Value, sizeof(Value), &Length);
    NtClose(T);
    *Level = (SECURITY_IMPERSONATION_LEVEL)Value;
    return NT_SUCCESS(Status);
}

static bool CheckImpersonation(void)
{
    // ImpersonateSelf, then back to the process token.
    SECURITY_IMPERSONATION_LEVEL Level;
    HANDLE None = NULL, T;
    if (!NT_SUCCESS(RtlImpersonateSelf(SecurityImpersonation)) || !ThreadTokenLevel(&Level) ||
        Level != SecurityImpersonation)
        SECURITY_FAIL("RtlImpersonateSelf");
    if (!NT_SUCCESS(NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None))) ||
        NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, true, &T) != STATUS_NO_TOKEN)
        SECURITY_FAIL("revert to self");

    // An identification-level token says who the client is but cannot open
    // objects.
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, u"\\BaseNamedObjects\\OnoInitImpersonation");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, 0, NULL, NULL);
    HANDLE Event, Opened;
    if (!NT_SUCCESS(NtCreateEvent(&Event, EVENT_ALL_ACCESS, &Oa, NotificationEvent, false)))
        SECURITY_FAIL("create an event");
    if (!NT_SUCCESS(RtlImpersonateSelf(SecurityIdentification)) || !ThreadTokenLevel(&Level) ||
        Level != SecurityIdentification)
        SECURITY_FAIL("identification-level impersonation");
    if (NtOpenEvent(&Opened, SYNCHRONIZE, &Oa) != STATUS_BAD_IMPERSONATION_LEVEL)
        SECURITY_FAIL("identification level cannot open objects");
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    if (!NT_SUCCESS(NtOpenEvent(&Opened, SYNCHRONIZE, &Oa)))
        SECURITY_FAIL("open again after reverting");
    NtClose(Opened);

    // The anonymous token matches no Everyone ACE.
    if (!NT_SUCCESS(NtImpersonateAnonymousToken(NtCurrentThread())))
        SECURITY_FAIL("NtImpersonateAnonymousToken");
    NTSTATUS Status = NtOpenEvent(&Opened, SYNCHRONIZE, &Oa);
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    if (Status != STATUS_ACCESS_DENIED)
        SECURITY_FAIL("anonymous client is refused");

    // A thread impersonating itself through NtImpersonateThread.
    SECURITY_QUALITY_OF_SERVICE Qos = { sizeof(Qos), SecurityImpersonation, SECURITY_STATIC_TRACKING, false, 0 };
    if (!NT_SUCCESS(NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos)) || !ThreadTokenLevel(&Level) ||
        Level != SecurityImpersonation)
        SECURITY_FAIL("NtImpersonateThread");
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));

    // Dynamic tracking: the thread acts with its process's live primary
    // token; opening the thread token gives an impersonation copy instead.
    Qos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    TOKEN_TYPE Type = TokenPrimary;
    ULONG Got;
    if (!NT_SUCCESS(NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos)) ||
        !NT_SUCCESS(NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, true, &T)))
        SECURITY_FAIL("NtImpersonateThread with dynamic tracking");
    Status = NtQueryInformationToken(T, TokenType, &Type, sizeof(Type), &Got);
    NtClose(T);
    if (!NT_SUCCESS(Status) || Type != TokenImpersonation || !ThreadTokenLevel(&Level) ||
        Level != SecurityImpersonation || !NT_SUCCESS(NtOpenEvent(&Opened, SYNCHRONIZE, &Oa)))
        SECURITY_FAIL("a dynamically tracked token is handed out as a copy");
    NtClose(Opened);
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    NtClose(Event);
    return true;
}

// A user token made the way a logon process would.
static SID OnoUser = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { 1001 } };

static NTSTATUS MakeUserToken(TOKEN_TYPE Type, SECURITY_IMPERSONATION_LEVEL Level, HANDLE *Token)
{
    static SID World = { SID_REVISION, 1, SECURITY_WORLD_SID_AUTHORITY, { SECURITY_WORLD_RID } };
    static SID Medium = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_MEDIUM_RID } };
    static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[2]; } Users = {
        SID_REVISION, 2, SECURITY_NT_AUTHORITY, { SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS }
    };
    struct { TOKEN_GROUPS G; SID_AND_ATTRIBUTES More[2]; } Groups = {
        { 3, { { &World, SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT } } },
        { { &Users, SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },
          { &Medium, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED } }
    };
    TOKEN_PRIVILEGES Privileges = { 1, { { { SE_CHANGE_NOTIFY_PRIVILEGE, 0 },
                                          SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT } } };
    TOKEN_USER User = { { &OnoUser, 0 } };
    TOKEN_OWNER Owner = { &OnoUser };
    TOKEN_PRIMARY_GROUP Group = { &OnoUser };
    TOKEN_SOURCE Source = { "OnoInit", { 0, 0 } };
    LUID Logon = SYSTEM_LUID;
    LARGE_INTEGER Expiration = { .QuadPart = INT64_MAX };
    SECURITY_QUALITY_OF_SERVICE Qos = { sizeof(Qos), Level, SECURITY_STATIC_TRACKING, false, 0 };
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, NULL);
    Oa.SecurityQualityOfService = &Qos;
    return NtCreateToken(Token, TOKEN_ALL_ACCESS, &Oa, Type, &Logon, &Expiration, &User, &Groups.G, &Privileges,
                         &Owner, &Group, NULL, &Source);
}

static bool CheckTokenServices(void)
{
    LUID A, B;
    if (!NT_SUCCESS(NtAllocateLocallyUniqueId(&A)) || !NT_SUCCESS(NtAllocateLocallyUniqueId(&B)) ||
        (A.LowPart == B.LowPart && A.HighPart == B.HighPart))
        SECURITY_FAIL("NtAllocateLocallyUniqueId");

    // NtCreateToken needs SeCreateTokenPrivilege, off by default.
    HANDLE User, Client;
    if (MakeUserToken(TokenPrimary, SecurityAnonymous, &User) != STATUS_PRIVILEGE_NOT_HELD)
        SECURITY_FAIL("NtCreateToken without the privilege");
    BOOLEAN Was;
    if (!NT_SUCCESS(RtlAdjustPrivilege(SE_CREATE_TOKEN_PRIVILEGE, true, false, &Was)) ||
        !NT_SUCCESS(MakeUserToken(TokenPrimary, SecurityAnonymous, &User)) ||
        !NT_SUCCESS(MakeUserToken(TokenImpersonation, SecurityImpersonation, &Client)))
        SECURITY_FAIL("NtCreateToken");

    // SYSTEM holds SeImpersonatePrivilege: it may act as the client...
    SECURITY_IMPERSONATION_LEVEL Level;
    HANDLE None = NULL;
    if (!NT_SUCCESS(NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &Client, sizeof(Client))) ||
        !ThreadTokenLevel(&Level) || Level != SecurityImpersonation)
        SECURITY_FAIL("impersonate a client with SeImpersonatePrivilege");
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    // ...but without it, only identify it.
    if (!NT_SUCCESS(RtlAdjustPrivilege(SE_IMPERSONATE_PRIVILEGE, false, false, &Was)) ||
        !NT_SUCCESS(NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &Client, sizeof(Client))) ||
        !ThreadTokenLevel(&Level) || Level != SecurityIdentification)
        SECURITY_FAIL("impersonation reduced to identification");
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    RtlAdjustPrivilege(SE_IMPERSONATE_PRIVILEGE, true, false, &Was);

    // Groups: optional ones can be turned off, mandatory ones cannot.
    static SID World = { SID_REVISION, 1, SECURITY_WORLD_SID_AUTHORITY, { SECURITY_WORLD_RID } };
    static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[2]; } Users = {
        SID_REVISION, 2, SECURITY_NT_AUTHORITY, { SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS }
    };
    TOKEN_GROUPS Off = { 1, { { &Users, 0 } } };
    uint64_t Previous[16];
    ULONG Length = 0;
    if (!NT_SUCCESS(NtAdjustGroupsToken(User, false, &Off, sizeof(Previous), (TOKEN_GROUPS *)Previous, &Length)) ||
        ((TOKEN_GROUPS *)Previous)->GroupCount != 1 ||
        !(((TOKEN_GROUPS *)Previous)->Groups[0].Attributes & SE_GROUP_ENABLED))
        SECURITY_FAIL("NtAdjustGroupsToken");
    TOKEN_GROUPS Mandatory = { 1, { { &World, 0 } } };
    if (NtAdjustGroupsToken(User, false, &Mandatory, 0, NULL, NULL) != STATUS_CANT_DISABLE_MANDATORY ||
        !NT_SUCCESS(NtAdjustGroupsToken(User, true, NULL, 0, NULL, NULL)))
        SECURITY_FAIL("mandatory groups stay enabled");

    // Restricted copy; comparisons.
    TOKEN_GROUPS Restrict = { 1, { { &Users, 0 } } };
    HANDLE Restricted, Same;
    BOOLEAN Equal = false;
    ULONG Has = 0;
    if (!NT_SUCCESS(NtFilterToken(User, 0, NULL, NULL, &Restrict, &Restricted)) ||
        !NT_SUCCESS(NtQueryInformationToken(Restricted, TokenHasRestrictions, &Has, sizeof(Has), &Length)) || !Has)
        SECURITY_FAIL("NtFilterToken");
    if (!NT_SUCCESS(NtDuplicateToken(User, TOKEN_QUERY, NULL, false, TokenPrimary, &Same)) ||
        !NT_SUCCESS(NtCompareTokens(User, Same, &Equal)) || !Equal ||
        !NT_SUCCESS(NtCompareTokens(User, Restricted, &Equal)) || Equal)
        SECURITY_FAIL("NtCompareTokens");

    // Elevation pair: the restricted copy as the "limited" token.
    TOKEN_LINKED_TOKEN Link = { Restricted };
    HANDLE Linked;
    ULONG Type = 0;
    if (!NT_SUCCESS(NtSetInformationToken(User, TokenLinkedToken, &Link, sizeof(Link))) ||
        !NT_SUCCESS(NtQueryInformationToken(Restricted, TokenLinkedToken, &Link, sizeof(Link), &Length)))
        SECURITY_FAIL("TokenLinkedToken");
    Linked = Link.LinkedToken;
    if (!NT_SUCCESS(NtCompareTokens(Linked, User, &Equal)) || !Equal ||
        !NT_SUCCESS(NtQueryInformationToken(Linked, TokenType, &Type, sizeof(Type), &Length)) || Type != TokenPrimary)
        SECURITY_FAIL("linked token is the full token");
    NtClose(Linked);

    // NtAccessCheckByType: Users may read one property set only.
    static const SE_GUID Object = { 0xA0, 1, 1, { 1 } }, Set = { 0xB0, 2, 2, { 2 } }, Other = { 0xC0, 3, 3, { 3 } };
    uint8_t AclBuffer[128];
    ACL *Dacl = (ACL *)AclBuffer;
    RtlCreateAcl(Dacl, sizeof(AclBuffer), ACL_REVISION_DS);
    RtlAddAccessAllowedObjectAce(Dacl, ACL_REVISION_DS, 0, EVENT_QUERY_STATE, &Set, NULL, &Users);
    SECURITY_DESCRIPTOR Sd;
    RtlCreateSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Sd, &OnoUser, false);
    RtlSetGroupSecurityDescriptor(&Sd, &OnoUser, false);
    RtlSetDaclSecurityDescriptor(&Sd, true, Dacl, false);
    OBJECT_TYPE_LIST Types[] = { { 0, 0, (SE_GUID *)&Object }, { 1, 0, (SE_GUID *)&Set }, { 1, 0, (SE_GUID *)&Other } };
    struct { PRIVILEGE_SET Set; LUID_AND_ATTRIBUTES More; } Privileges;
    ULONG SetLength = sizeof(Privileges);
    ACCESS_MASK Granted[3] = { 0 };
    NTSTATUS Results[3] = { 0 };
    if (!NT_SUCCESS(NtAccessCheckByTypeResultList(&Sd, NULL, Client, EVENT_QUERY_STATE, Types, 3, &EventMapping,
                                                  &Privileges.Set, &SetLength, Granted, Results)) ||
        Results[0] != STATUS_ACCESS_DENIED || Results[1] != STATUS_SUCCESS || Results[2] != STATUS_ACCESS_DENIED ||
        Granted[1] != EVENT_QUERY_STATE)
        SECURITY_FAIL("NtAccessCheckByTypeResultList");
    if (!NT_SUCCESS(NtAccessCheckByType(&Sd, NULL, Client, EVENT_QUERY_STATE, Types, 3, &EventMapping,
                                        &Privileges.Set, &SetLength, Granted, Results)) ||
        Results[0] != STATUS_ACCESS_DENIED)
        SECURITY_FAIL("NtAccessCheckByType");

    RtlAdjustPrivilege(SE_CREATE_TOKEN_PRIVILEGE, false, false, &Was);
    NtClose(Same);
    NtClose(Restricted);
    NtClose(Client);
    NtClose(User);
    return true;
}

// --- Minimal LSA ------------------------------------------------------------------

// A test-only verifier: one fixed secret, compared in constant time. The
// real one comes with the credential store.
static const char TestSecret[] = "onoinit-test-only";

static bool TokenAuthenticationId(HANDLE Token, LUID *Id)
{
    TOKEN_STATISTICS S;
    ULONG Length;
    if (!NT_SUCCESS(NtQueryInformationToken(Token, TokenStatistics, &S, sizeof(S), &Length)))
        return false;
    *Id = S.AuthenticationId;
    return true;
}

static bool SameLuid(LUID A, LUID B)
{
    return A.LowPart == B.LowPart && A.HighPart == B.HighPart;
}

static ULONG ElevationType(HANDLE Token)
{
    ULONG Type = 0, Length;
    NtQueryInformationToken(Token, TokenElevationType, &Type, sizeof(Type), &Length);
    return Type;
}

static uint32_t IntegrityRid(HANDLE Token)
{
    uint64_t Buffer[16];
    ULONG Length;
    if (!NT_SUCCESS(NtQueryInformationToken(Token, TokenIntegrityLevel, Buffer, sizeof(Buffer), &Length)))
        return ~0u;
    SID *Sid = (SID *)((TOKEN_MANDATORY_LABEL *)Buffer)->Label.Sid;
    return Sid->SubAuthority[Sid->SubAuthorityCount - 1];
}

// The token's user is S-1-5-21-0-0-0-Rid (or S-1-5-Rid for a service).
static bool UserRid(HANDLE Token, uint32_t *Rid)
{
    uint64_t Buffer[16];
    ULONG Length;
    if (!NT_SUCCESS(NtQueryInformationToken(Token, TokenUser, Buffer, sizeof(Buffer), &Length)))
        return false;
    SID *Sid = (SID *)((TOKEN_USER *)Buffer)->User.Sid;
    *Rid = Sid->SubAuthority[Sid->SubAuthorityCount - 1];
    return true;
}

// Exactly one logon SID, S-1-5-5-X-Y.
static bool HasLogonSid(HANDLE Token)
{
    uint64_t Buffer[16];
    ULONG Length;
    if (!NT_SUCCESS(NtQueryInformationToken(Token, TokenLogonSid, Buffer, sizeof(Buffer), &Length)))
        return false;
    TOKEN_GROUPS *G = (TOKEN_GROUPS *)Buffer;
    SID *Sid = G->GroupCount == 1 ? (SID *)G->Groups[0].Sid : NULL;
    return Sid && Sid->SubAuthorityCount == 3 && Sid->SubAuthority[0] == SECURITY_LOGON_IDS_RID &&
           (G->Groups[0].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID;
}

// Port rules that need no second thread: lengths, message ids, timeouts,
// disconnection. Lsa is a connection to the LSA.
static NTSTATUS CheckPorts(HANDLE Lsa)
{
    static struct { PORT_MESSAGE Header; uint8_t Data[1200]; } Big;
    Big.Header.DataLength = sizeof(Big.Data);
    Big.Header.TotalLength = sizeof(Big);
    SIZE_T Size = sizeof(Big);
    if (NtAlpcSendWaitReceivePort(Lsa, ALPC_MSGFLG_SYNC_REQUEST, &Big.Header, NULL, &Big.Header, &Size, NULL, NULL) !=
        STATUS_PORT_MESSAGE_TOO_LONG)
        return STATUS_UNSUCCESSFUL;
    Big.Header.TotalLength = 100;                       // does not match DataLength
    if (NtAlpcSendWaitReceivePort(Lsa, ALPC_MSGFLG_SYNC_REQUEST, &Big.Header, NULL, &Big.Header, &Size, NULL, NULL) !=
        STATUS_INVALID_PARAMETER)
        return STATUS_UNSUCCESSFUL;
    if (NtAlpcSendWaitReceivePort(Lsa, 0, NULL, NULL, &Big.Header, &Size, NULL, NULL) != STATUS_INVALID_PARAMETER)
        return STATUS_UNSUCCESSFUL;                     // clients do not receive on their port

    // A port of our own: nobody accepts, so a connection times out and
    // leaves nothing queued; unknown message ids are refused.
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, u"\\RPC Control\\OnoInitTest");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, 0, NULL, NULL);
    HANDLE Server, Client;
    if (!NT_SUCCESS(NtAlpcCreatePort(&Server, &Oa, NULL)))
        return STATUS_UNSUCCESSFUL;
    NTSTATUS Status = STATUS_SUCCESS;
    LARGE_INTEGER Short = { .QuadPart = -50 * 10000LL }, Zero = { .QuadPart = 0 };
    PORT_MESSAGE Message = { 0 };
    Message.TotalLength = sizeof(Message);
    Size = sizeof(Big);
    if (NtAlpcConnectPort(&Client, &Name, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, &Short) != STATUS_TIMEOUT ||
        NtAlpcSendWaitReceivePort(Server, 0, NULL, NULL, &Big.Header, &Size, NULL, &Zero) != STATUS_TIMEOUT)
        Status = STATUS_UNSUCCESSFUL;
    Message.MessageId = 12345;
    if (NtAlpcImpersonateClientOfPort(Server, &Message, NULL) != STATUS_REPLY_MESSAGE_MISMATCH ||
        NtAlpcSendWaitReceivePort(Server, 0, &Message, NULL, NULL, NULL, NULL, NULL) != STATUS_REPLY_MESSAGE_MISMATCH ||
        NtAlpcCreatePort(&Client, &Oa, NULL) != STATUS_OBJECT_NAME_COLLISION)
        Status = STATUS_UNSUCCESSFUL;
    NtClose(Server);

    // A disconnected client can send nothing more.
    if (NT_SUCCESS(Status) && NT_SUCCESS(LsaConnect(&Client))) {
        NtAlpcDisconnectPort(Client, 0);
        LSA_API_MESSAGE M = { .Call = LsaCallLogoff };
        M.Header.DataLength = LSA_API_DATA_LENGTH;
        M.Header.TotalLength = sizeof(M);
        Size = sizeof(M);
        if (NtAlpcSendWaitReceivePort(Client, ALPC_MSGFLG_SYNC_REQUEST, &M.Header, NULL, &M.Header, &Size, NULL,
                                      NULL) != STATUS_PORT_DISCONNECTED)
            Status = STATUS_UNSUCCESSFUL;
        NtClose(Client);
    }
    return Status;
}

// --- User Account Control -------------------------------------------------------

// A connection to the LSA made as Token (an impersonation copy of it): the
// port keeps that identity (static tracking).
static NTSTATUS ConnectAs(HANDLE Token, bool LowIntegrity, HANDLE *Port)
{
    HANDLE Imp;
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, NULL);
    SECURITY_QUALITY_OF_SERVICE Qos = { sizeof(Qos), SecurityImpersonation, SECURITY_STATIC_TRACKING, false, 0 };
    Oa.SecurityQualityOfService = &Qos;
    NTSTATUS Status = NtDuplicateToken(Token, TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &Oa, false,
                                       TokenImpersonation, &Imp);
    if (!NT_SUCCESS(Status))
        return Status;
    static SID Low = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_LOW_RID } };
    if (LowIntegrity) {
        TOKEN_MANDATORY_LABEL Label = { { &Low, SE_GROUP_INTEGRITY } };
        Status = NtSetInformationToken(Imp, TokenIntegrityLevel, &Label, sizeof(Label));
    }
    if (NT_SUCCESS(Status))
        Status = NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &Imp, sizeof(Imp));
    if (NT_SUCCESS(Status))
        Status = LsaConnect(Port);
    HANDLE None = NULL;
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    NtClose(Imp);
    return Status;
}

static const char *AnswerText(uint32_t Answer)
{
    return Answer == ONO_PROMPT_TIMED_OUT ? "no answer in time" : Answer == ONO_PROMPT_DENIED ? "refused" : "?";
}

// One elevation as Token. The person at the console (or tools/uac-test.sh)
// answers; nobody answering is a refusal. A token given must be the full
// administrator token of Expected's session (or of a new one).
static bool ElevateOnce(const char *What, HANDLE Token, uint32_t TimeoutMs, uint32_t ExpectedHow,
                        const LUID *SameSession, uint32_t ExpectedRid)
{
    HANDLE Port, Full = NULL;
    uint32_t How = 0, Answer = 0, Rid = 0;
    LUID Id;
    if (!NT_SUCCESS(ConnectAs(Token, false, &Port)))
        SECURITY_FAIL("UAC: connect to the LSA");
    NTSTATUS Status = LsaElevate(Port, TimeoutMs, &How, &Answer, &Full);
    NtClose(Port);
    if (How != ExpectedHow)
        SECURITY_FAIL("UAC: kind of prompt");
    if (Status == STATUS_CANCELLED && !Full && (Answer == ONO_PROMPT_TIMED_OUT || Answer == ONO_PROMPT_DENIED)) {
        Print("onoinit: uac: %s: %s, denied\n", What, AnswerText(Answer));
        return true;
    }
    if (Status == STATUS_DEVICE_NOT_READY && !Full) {
        Print("onoinit: uac: %s: no keyboard to ask with, denied\n", What);
        return true;
    }
    if (Status == STATUS_LOGON_FAILURE && How == LSA_ELEVATE_CREDENTIALS && !Full) {
        Print("onoinit: uac: %s: wrong administrator name or password, denied\n", What);
        return true;
    }
    if (!NT_SUCCESS(Status) || !Full || Answer != ONO_PROMPT_ALLOWED || ElevationType(Full) != TokenElevationTypeFull ||
        IntegrityRid(Full) != SECURITY_MANDATORY_HIGH_RID || !TokenAuthenticationId(Full, &Id) ||
        SameLuid(Id, *SameSession) != (How == LSA_ELEVATE_CONSENT) || !UserRid(Full, &Rid) || Rid != ExpectedRid)
        SECURITY_FAIL("UAC: the token given after an approval");
    NtClose(Full);
    Print("onoinit: uac: %s: allowed, full administrator token of RID %u issued\n", What, Rid);
    return true;
}

static bool CheckElevation(HANDLE Lsa, HANDLE UserToken, HANDLE AdminToken, LUID AdminSession)
{
    // No prompt at all: callers that already are administrators, and
    // sandboxed (here: low-integrity) callers, which never may be.
    HANDLE Port, Full = NULL;
    uint32_t How = 9, Answer = 9;
    LUID None = { 0, 0 };
    if (LsaElevate(Lsa, 0, &How, &Answer, &Full) != STATUS_INVALID_PARAMETER || Full || How || Answer)
        SECURITY_FAIL("UAC: SYSTEM is not asked");
    if (!NT_SUCCESS(ConnectAs(AdminToken, true, &Port)))
        SECURITY_FAIL("UAC: connect as a low-integrity caller");
    NTSTATUS Status = LsaElevate(Port, 0, &How, &Answer, &Full);
    NtClose(Port);
    if (Status != STATUS_ACCESS_DENIED || Full || How || Answer)
        SECURITY_FAIL("UAC: a low-integrity caller is refused without a prompt");

    // Three prompts; tools/uac-test.sh answers Y, N, then an administrator's
    // name and password. Without a keyboard answer each one times out.
    return ElevateOnce("consent prompt 1", AdminToken, 5000, LSA_ELEVATE_CONSENT, &AdminSession, 1002) &&
           ElevateOnce("consent prompt 2", AdminToken, 5000, LSA_ELEVATE_CONSENT, &AdminSession, 1002) &&
           ElevateOnce("credential prompt", UserToken, 8000, LSA_ELEVATE_CREDENTIALS, &None, 1002);
}

static bool CheckLsa(void)
{
    HANDLE Lsa, Other;
    if (!NT_SUCCESS(LsaConnect(&Lsa)))
        SECURITY_FAIL("LSA: connect to \\RPC Control\\OnoLsa");
    // Only the LSA's own account may serve it.
    static SID LocalService = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { SECURITY_LOCAL_SERVICE_RID } };
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, LSA_PORT_NAME);
    if (NtAlpcConnectPort(&Other, &Name, NULL, NULL, 0, &LocalService, NULL, NULL, NULL, NULL, NULL) !=
        STATUS_SERVER_SID_MISMATCH)
        SECURITY_FAIL("LSA: a client's required server SID is checked");

    if (!NT_SUCCESS(LsaAddAccount(Lsa, "OnoUser", 1001, LsaAccountUser, TestSecret)) ||
        !NT_SUCCESS(LsaAddAccount(Lsa, "OnoAdmin", 1002, LsaAccountAdministrator, TestSecret)) ||
        !NT_SUCCESS(LsaAddAccount(Lsa, "NoPassword", 1005, LsaAccountUser, NULL)) ||
        LsaAddAccount(Lsa, "onouser", 1003, LsaAccountUser, TestSecret) != STATUS_USER_EXISTS ||
        LsaAddAccount(Lsa, "Other", 1001, LsaAccountUser, TestSecret) != STATUS_USER_EXISTS ||
        LsaAddAccount(Lsa, "Low", 500, LsaAccountUser, TestSecret) != STATUS_INVALID_PARAMETER ||
        LsaAddAccount(Lsa, "Bad Name", 1004, LsaAccountUser, TestSecret) != STATUS_INVALID_PARAMETER)
        SECURITY_FAIL("LSA: account table");

    // Passwords are checked against the credential store.
    LSA_LOGON_RESULT User, Admin, Service, Bad;
    const SIZE_T SecretLength = sizeof(TestSecret) - 1;
    if (LsaLogonUser(Lsa, "OnoUser", LsaLogonInteractive, "wrong", 5, &Bad) != STATUS_LOGON_FAILURE || Bad.Token ||
        LsaLogonUser(Lsa, "OnoUser", LsaLogonInteractive, TestSecret, SecretLength - 1, &Bad) != STATUS_LOGON_FAILURE ||
        LsaLogonUser(Lsa, "NoPassword", LsaLogonInteractive, NULL, 0, &Bad) != STATUS_LOGON_FAILURE ||
        LsaLogonUser(Lsa, "Nobody", LsaLogonInteractive, TestSecret, SecretLength, &Bad) != STATUS_LOGON_FAILURE ||
        LsaLogonUser(Lsa, "OnoUser", LsaLogonService, TestSecret, SecretLength, &Bad) != STATUS_LOGON_TYPE_NOT_GRANTED ||
        LsaLogonUser(Lsa, "LocalService", LsaLogonInteractive, NULL, 0, &Bad) != STATUS_LOGON_TYPE_NOT_GRANTED ||
        LsaLogonUser(Lsa, "LocalService", LsaLogonService, "x", 1, &Bad) != STATUS_LOGON_FAILURE)
        SECURITY_FAIL("LSA: refused logons");

    // A standard user: a new session, its own user and logon SIDs, medium.
    LUID Id;
    uint32_t Rid;
    static const LUID System = SYSTEM_LUID, LocalServiceSession = LOCALSERVICE_LUID;
    if (!NT_SUCCESS(LsaLogonUser(Lsa, "onouser", LsaLogonInteractive, TestSecret, SecretLength, &User)) ||
        !User.OwnsSession || !TokenAuthenticationId(User.Token, &Id) || !SameLuid(Id, User.LogonId) ||
        SameLuid(Id, System) || !UserRid(User.Token, &Rid) || Rid != 1001 || !HasLogonSid(User.Token) ||
        IntegrityRid(User.Token) != SECURITY_MANDATORY_MEDIUM_RID ||
        ElevationType(User.Token) != TokenElevationTypeDefault ||
        !PrivilegeEnabled(User.Token, SE_CHANGE_NOTIFY_PRIVILEGE) || PrivilegeEnabled(User.Token, SE_SHUTDOWN_PRIVILEGE))
        SECURITY_FAIL("LSA: standard user logon");

    // An administrator: a limited token, linked to the full one.
    BOOLEAN Equal = true;
    TOKEN_LINKED_TOKEN Link = { NULL };
    ULONG Length;
    if (!NT_SUCCESS(LsaLogonUser(Lsa, "OnoAdmin", LsaLogonInteractive, TestSecret, SecretLength, &Admin)) ||
        ElevationType(Admin.Token) != TokenElevationTypeLimited ||
        IntegrityRid(Admin.Token) != SECURITY_MANDATORY_MEDIUM_RID || PrivilegeEnabled(Admin.Token, SE_DEBUG_PRIVILEGE) ||
        !NT_SUCCESS(NtQueryInformationToken(Admin.Token, TokenLinkedToken, &Link, sizeof(Link), &Length)) ||
        ElevationType(Link.LinkedToken) != TokenElevationTypeFull ||
        IntegrityRid(Link.LinkedToken) != SECURITY_MANDATORY_HIGH_RID ||
        !TokenAuthenticationId(Link.LinkedToken, &Id) || !SameLuid(Id, Admin.LogonId) ||
        !NT_SUCCESS(NtCompareTokens(Admin.Token, Link.LinkedToken, &Equal)) || Equal)
        SECURITY_FAIL("LSA: administrator logon (linked tokens)");
    NtClose(Link.LinkedToken);
    if (SameLuid(Admin.LogonId, User.LogonId))
        SECURITY_FAIL("LSA: one session per logon");

    // A service: the account's well-known session, never ended by logoff.
    if (!NT_SUCCESS(LsaLogonUser(Lsa, "LocalService", LsaLogonService, NULL, 0, &Service)) || Service.OwnsSession ||
        !TokenAuthenticationId(Service.Token, &Id) || !SameLuid(Id, LocalServiceSession) ||
        !UserRid(Service.Token, &Rid) || Rid != SECURITY_LOCAL_SERVICE_RID || !HasLogonSid(Service.Token) ||
        !PrivilegeEnabled(Service.Token, SE_IMPERSONATE_PRIVILEGE))
        SECURITY_FAIL("LSA: service logon");

    // The LSA knows who calls: a standard user (impersonated here) may not
    // add accounts, but may change its own password if it knows it.
    HANDLE Imp;
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, NULL, 0, NULL, NULL);
    SECURITY_QUALITY_OF_SERVICE Qos = { sizeof(Qos), SecurityImpersonation, SECURITY_STATIC_TRACKING, false, 0 };
    Oa.SecurityQualityOfService = &Qos;
    if (!NT_SUCCESS(NtDuplicateToken(User.Token, TOKEN_IMPERSONATE | TOKEN_QUERY, &Oa, false, TokenImpersonation, &Imp)) ||
        !NT_SUCCESS(NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &Imp, sizeof(Imp))))
        SECURITY_FAIL("LSA: impersonate the user");
    NTSTATUS AsUser = LsaConnect(&Other), Add = STATUS_UNSUCCESSFUL, Change = STATUS_UNSUCCESSFUL,
             Reset = STATUS_UNSUCCESSFUL;
    if (NT_SUCCESS(AsUser)) {
        Add = LsaAddAccount(Other, "Intruder", 1010, LsaAccountAdministrator, TestSecret);
        Reset = LsaSetPassword(Other, "OnoUser", NULL, "taken over");
        Change = LsaSetPassword(Other, "OnoUser", TestSecret, "new password");
        NtClose(Other);
    }
    HANDLE None = NULL;
    NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &None, sizeof(None));
    NtClose(Imp);
    if (!NT_SUCCESS(AsUser) || Add != STATUS_PRIVILEGE_NOT_HELD || Reset != STATUS_PRIVILEGE_NOT_HELD ||
        !NT_SUCCESS(Change) ||
        LsaLogonUser(Lsa, "OnoUser", LsaLogonInteractive, TestSecret, SecretLength, &Bad) != STATUS_LOGON_FAILURE ||
        !NT_SUCCESS(LsaLogonUser(Lsa, "OnoUser", LsaLogonInteractive, "new password", 12, &Bad)) ||
        !NT_SUCCESS(LsaLogoff(Lsa, &Bad)) ||
        LsaSetPassword(Lsa, "OnoUser", "wrong", "x") != STATUS_LOGON_FAILURE ||
        !NT_SUCCESS(LsaSetPassword(Lsa, "OnoUser", NULL, TestSecret)))
        SECURITY_FAIL("LSA: callers identified through the port (rights, password change and reset)");

    if (!CheckElevation(Lsa, User.Token, Admin.Token, Admin.LogonId))
        return false;

    // Logoff ends the sessions it made: they cannot be ended twice.
    BOOLEAN Was;
    LUID UserSession = User.LogonId, AdminSession = Admin.LogonId;
    if (!NT_SUCCESS(LsaLogoff(Lsa, &User)) || !NT_SUCCESS(LsaLogoff(Lsa, &Admin)) ||
        !NT_SUCCESS(LsaLogoff(Lsa, &Service)) ||
        !NT_SUCCESS(RtlAdjustPrivilege(SE_TCB_PRIVILEGE, true, false, &Was)) ||
        NtDeleteLogonSession(&UserSession) != STATUS_NO_SUCH_LOGON_SESSION ||
        NtDeleteLogonSession(&AdminSession) != STATUS_NO_SUCH_LOGON_SESSION ||
        NtDeleteLogonSession(&LocalServiceSession) == STATUS_SUCCESS)
        SECURITY_FAIL("LSA: logoff ends the session");
    if (!Was)
        RtlAdjustPrivilege(SE_TCB_PRIVILEGE, false, false, &Was);

    // A logon that fails half way leaves no session and no token behind.
    LUID Earlier = AdminSession;
    for (int Step = 1; Step <= 2; Step++) {
        LUID Abandoned;
        LsaInjectFault(Lsa, Step, NULL);
        NTSTATUS Status = LsaLogonUser(Lsa, "OnoAdmin", LsaLogonInteractive, TestSecret, SecretLength, &Bad);
        LsaInjectFault(Lsa, 0, &Abandoned);
        if (NT_SUCCESS(Status) || Bad.Token || SameLuid(Abandoned, Earlier) || !(Abandoned.LowPart | Abandoned.HighPart) ||
            !NT_SUCCESS(RtlAdjustPrivilege(SE_TCB_PRIVILEGE, true, false, &Was)) ||
            NtDeleteLogonSession(&Abandoned) != STATUS_NO_SUCH_LOGON_SESSION)
            SECURITY_FAIL("LSA: failed logon undone");
        Earlier = Abandoned;
        if (!Was)
            RtlAdjustPrivilege(SE_TCB_PRIVILEGE, false, false, &Was);
    }
    if (!NT_SUCCESS(CheckPorts(Lsa)))
        SECURITY_FAIL("LSA: port rules");
    NtClose(Lsa);
    return true;
}

// --- User APCs ------------------------------------------------------------------

static volatile int ApcCalls;
static volatile uintptr_t ApcSum;

static void CountApc(void *Argument1, void *Argument2, void *Argument3)
{
    ApcCalls++;
    ApcSum += (uintptr_t)Argument1 + (uintptr_t)Argument2 + (uintptr_t)Argument3;
}

static bool CheckApcs(void)
{
    // Queued APCs only run at an alertable wait (or NtTestAlert).
    if (!NT_SUCCESS(NtQueueApcThread(NtCurrentThread(), CountApc, (void *)1, (void *)2, (void *)3)) ||
        !NT_SUCCESS(NtQueueApcThread(NtCurrentThread(), CountApc, (void *)10, (void *)20, (void *)30)))
        return false;
    LARGE_INTEGER Short = { .QuadPart = -1 * 10000 };      // 1 ms
    if (!NT_SUCCESS(NtDelayExecution(false, &Short)) || ApcCalls != 0) {
        Print("onoinit: a user APC ran outside an alertable wait\n");
        return false;
    }
    // An alertable wait returns STATUS_USER_APC at once, after running both
    // (NtContinue chains from one to the next), and the thread resumes with
    // its registers intact.
    LARGE_INTEGER Long = { .QuadPart = -10000 * 10000LL };  // 10 s: must not be waited for
    volatile uint64_t Marker = 0x0123456789ABCDEFULL;
    NTSTATUS Status = NtDelayExecution(true, &Long);
    if (Status != STATUS_USER_APC || ApcCalls != 2 || ApcSum != 66 || Marker != 0x0123456789ABCDEFULL) {
        Print("onoinit: alertable wait: status 0x%08X, %d APC(s) run\n", (unsigned)Status, ApcCalls);
        return false;
    }
    // NtTestAlert delivers too.
    NtQueueApcThread(NtCurrentThread(), CountApc, (void *)100, NULL, NULL);
    NtTestAlert();
    if (ApcCalls != 3 || ApcSum != 166)
        return false;
    // An alert ends the next alertable wait with STATUS_ALERTED.
    if (!NT_SUCCESS(NtAlertThread(NtCurrentThread())) || NtDelayExecution(true, &Long) != STATUS_ALERTED)
        return false;
    Print("onoinit: APCs: user APCs run at alertable waits and NtTestAlert, alerts work\n");
    return true;
}

// A table of pointers: the image needs base relocations if it is moved.
static const char *const Words[] = { "hello", "from", "user", "mode!" };

// Exploit mitigations seen from user mode: with UMIP (when the processor
// has it) SGDT/SIDT/SMSW are emulated by the kernel with fixed values, so
// no kernel table address reaches user mode; the instructions still work.
static bool CheckMitigations(void)
{
    uint32_t A, B, C, D;
    __asm__ volatile("cpuid" : "=a"(A), "=b"(B), "=c"(C), "=d"(D) : "a"(7), "c"(0));
    bool Umip = C & (1u << 2);
    struct __attribute__((packed)) { uint16_t Limit; uint64_t Base; } Idt = { 0, 0 }, Gdt = { 0, 0 };
    uint64_t Msw = 0;
    __asm__ volatile("sidt %0" : "=m"(Idt));
    __asm__ volatile("sgdt %0" : "=m"(Gdt));
    __asm__ volatile("smsw %0" : "=r"(Msw));
    Print("onoinit: UMIP %s; SIDT base %p, SGDT base %p, SMSW 0x%llx\n", Umip ? "on" : "not supported by this CPU",
          (void *)Idt.Base, (void *)Gdt.Base, (unsigned long long)Msw);
    if (Umip && (Idt.Base != 0xFFFFFFFFFFFE0000ULL || Gdt.Base != 0xFFFFFFFFFFFE0000ULL || Msw != 0x33)) {
        Print("onoinit: UMIP emulation returned unexpected values\n");
        return false;
    }
    // The loader gave this image's /GS cookie a random value (dll/gs/gs.c).
    extern uint64_t __security_cookie;
    Print("onoinit: stack cookie %s\n", __security_cookie != 0x00002B992DDFA232ULL ? "randomised" : "NOT randomised");
    if (__security_cookie == 0x00002B992DDFA232ULL)
        return false;
    // A function with a local array is checked on return: the check passes.
    volatile char Buffer[32];
    for (unsigned i = 0; i < sizeof(Buffer); i++)
        Buffer[i] = (char)i;
    return Buffer[31] == 31;
}

NTSTATUS NtProcessStartup(ONOOS_PEB *Peb)
{
    ONOOS_TEB *Teb = NtCurrentTeb();

    Print("onoinit: %s %s %s %s (process %llu, thread %llu)\n", Words[0], Words[1], Words[2], Words[3],
          (unsigned long long)Teb->UniqueProcess, (unsigned long long)Teb->UniqueThread);
    Print("onoinit: image at %p, PEB at %p, TEB at %p, stack %p-%p\n", Peb->ImageBaseAddress, Peb,
          Teb, Teb->StackLimit, Teb->StackBase);

    if (Peb != RtlGetCurrentPeb() || Teb->Self != Teb) {
        Print("onoinit: PEB/TEB mismatch\n");
        return STATUS_UNSUCCESSFUL;
    }
    if (!CheckVirtualMemory())
        return STATUS_UNSUCCESSFUL;
    if (!CheckNt10())
        return STATUS_UNSUCCESSFUL;

    if (!CheckSecurity())
        return STATUS_UNSUCCESSFUL;
    if (!CheckImpersonation() || !CheckTokenServices())
        return STATUS_UNSUCCESSFUL;
    Print("onoinit: security: impersonation, NtCreateToken, restricted and linked tokens, "
          "object type access checks work\n");
    if (!CheckLsa())
        return STATUS_UNSUCCESSFUL;
    Print("onoinit: lsa: LSA process over a port, credential store, logon sessions, user/administrator/service "
          "tokens, password changes, logoff and failed logons work\n");
    if (!CheckAppContainers())
        return STATUS_UNSUCCESSFUL;
    Print("onoinit: security: AppContainer tokens, capabilities and derived SIDs work\n");
    if (!CheckConditionalAces())
        return STATUS_UNSUCCESSFUL;
    Print("onoinit: security: token security attributes and conditional ACEs work\n");

    if (!CheckMitigations())
        return STATUS_UNSUCCESSFUL;

    if (!CheckObjects()) {
        Print("onoinit: object services check failed\n");
        return STATUS_UNSUCCESSFUL;
    }

    if (!CheckSections()) {
        Print("onoinit: section services check failed\n");
        return STATUS_UNSUCCESSFUL;
    }
    if (!CheckFiles()) {
        Print("onoinit: file services check failed\n");
        return STATUS_UNSUCCESSFUL;
    }
    if (!CheckApcs()) {
        Print("onoinit: APC check failed\n");
        return STATUS_UNSUCCESSFUL;
    }

    uint32_t Sum = UseStack(200);
    uint32_t Expected = 0;
    for (uint32_t d = 1; d <= 200; d++)
        Expected += (uint8_t)d;
    if (Sum != Expected) {
        Print("onoinit: stack growth check failed\n");
        return STATUS_UNSUCCESSFUL;
    }
    Print("onoinit: stack: grew on demand past the committed part (200 KiB deep)\n");

    // Nothing else to start yet: the subsystem server and sessions come later.
    Print("onoinit: user mode is working, exiting\n");
    return STATUS_SUCCESS;
}
