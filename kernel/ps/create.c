// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// User-mode process creation.
//
// PsCreateUserProcess builds a process the way ntdll expects to find it:
//   - the executable and every DLL it imports, recursively, mapped as image
//     views at their preferred base when free (otherwise relocated), each
//     section with its own protection (W^X), ntdll always present;
//   - a PEB, a TEB for the first thread and its user stack;
//   - a read-only ONOOS_START_INFO page listing the modules, dependencies
//     first, passed to ntdll!LdrInitializeThunk in RCX.
// The first thread then enters user mode at LdrInitializeThunk, which
// resolves imports and calls the entry points (dll/ntdll/ldr.c).
//
// Until ntdll can open files and map DLLs itself, the kernel does the
// mapping, through image sections: the pages of NTDLL.DLL and of every
// other image are shared by all processes (copy-on-write for writable
// sections).

#include <onoos/ps.h>
#include <onoos/mm.h>
#include <onoos/image.h>
#include <onoos/ob.h>
#include <onoos/se.h>
#include <onoos/sb.h>
#include <onoos/ntversion.h>

#define PS_MIN_STACK        (64ULL << 10)
#define PS_MAX_STACK        (256ULL << 20)
#define PS_MIN_STACK_COMMIT (16ULL << 10)   // room for the start-up frames
#define PS_MAX_NESTING    16

static uint64_t PspNextProcessId = 4;    // ids are multiples of 4, as on Windows

static uint64_t PspAllocateId(void)
{
    return __atomic_fetch_add(&PspNextProcessId, 4, __ATOMIC_RELAXED);
}

typedef struct {
    EPROCESS *Process;
    ONOOS_START_INFO Info;          // kernel copy, written to the process at the end
    const char *Pending[PS_MAX_NESTING];
    unsigned PendingCount;
    uint64_t LdrInitializeThunk;    // user address in ntdll
    uint64_t StackReserve;
    uint64_t StackCommit;
    bool CetCompatible;             // the executable was linked with /CETCOMPAT
    uint16_t Subsystem, SubsystemMajor, SubsystemMinor;   // of the executable
} PSP_BUILD;

// "kernel32" -> "KERNEL32.DLL"; "onoinit.exe" -> "ONOINIT.EXE".
static bool NormalizeName(const char *In, char *Out, size_t OutSize)
{
    size_t n = 0;
    bool Dot = false;
    for (; In[n]; n++) {
        if (n + 1 >= OutSize || In[n] == '\\' || In[n] == '/')
            return false;
        char Ch = In[n];
        Out[n] = (Ch >= 'a' && Ch <= 'z') ? (char)(Ch - 'a' + 'A') : Ch;
        if (Ch == '.')
            Dot = true;
    }
    if (!n)
        return false;
    if (!Dot) {
        if (n + 5 > OutSize)
            return false;
        memcpy(Out + n, ".DLL", 4);
        n += 4;
    }
    Out[n] = 0;
    return true;
}

static NTSTATUS LoadModule(PSP_BUILD *B, const char *Name, bool IsExecutable);

static NTSTATUS LoadImport(void *Context, const char *DllName)
{
    return LoadModule(Context, DllName, false);
}

// Gives every page of a relocated image view its section's protection back:
// headers read-only, then each section (writable sections stay
// copy-on-write, pages with fixups are already private copies).
static NTSTATUS RestoreImageProtection(PSP_BUILD *B, const uint8_t *Image, uint64_t Size, uint64_t Base,
                                       const char *Name)
{
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + ((PE_DOS_HEADER *)Image)->PeHeaderOffset);
    uint32_t Old;
    void *P = (void *)Base;
    size_t S = Size;
    NTSTATUS Status = MmProtectVirtualMemory(&B->Process->Pcb, &P, &S, PAGE_READONLY, &Old);
    if (!NT_SUCCESS(Status))
        return Status;

    PE_SECTION_HEADER *Sec = PeFirstSection(Nt);
    for (unsigned i = 0; i < Nt->FileHeader.NumberOfSections; i++, Sec++) {
        uint64_t VirtualSize = Sec->VirtualSize ? Sec->VirtualSize : Sec->SizeOfRawData;
        if (!VirtualSize)
            continue;
        P = (void *)(Base + Sec->VirtualAddress);
        S = ALIGN_UP(VirtualSize, PAGE_SIZE);
        Status = MmProtectVirtualMemory(&B->Process->Pcb, &P, &S,
                                        MiSectionProtection(Sec->Characteristics, Name), &Old);
        if (!NT_SUCCESS(Status))
            return Status;
    }
    return STATUS_SUCCESS;
}

// Maps one image (and, first, the DLLs it imports) into the process through
// its image section: the pages are shared with every other process that
// maps the same file at the same address.
static NTSTATUS LoadModule(PSP_BUILD *B, const char *RawName, bool IsExecutable)
{
    char Name[sizeof(B->Info.Modules[0].Name)];
    if (!NormalizeName(RawName, Name, sizeof(Name)))
        return STATUS_OBJECT_NAME_INVALID;

    // Already mapped, or being mapped higher up (import cycle): nothing to do,
    // ntdll resolves the imports once everything is in place.
    for (uint32_t i = 0; i < B->Info.ModuleCount; i++)
        if (PspNamesEqual(B->Info.Modules[i].Name, Name))
            return STATUS_SUCCESS;
    for (unsigned i = 0; i < B->PendingCount; i++)
        if (PspNamesEqual(B->Pending[i], Name))
            return STATUS_SUCCESS;
    if (B->PendingCount == PS_MAX_NESTING || B->Info.ModuleCount == ONOOS_START_MAX_MODULES)
        return STATUS_INSUFFICIENT_RESOURCES;

    SECTION *Section;
    NTSTATUS Status = PsOpenSystemImageSection(Name, &Section);
    if (!NT_SUCCESS(Status)) {
        if (Status == STATUS_INVALID_IMAGE_FORMAT || Status == STATUS_INVALID_IMAGE_NOT_MZ) {
            KdPrint("ps: %s: not a valid x86-64 image (0x%08x)\n", Name, (unsigned)Status);
            return Status;
        }
        KdPrint("ps: %s: file not found (0x%08x)\n", Name, (unsigned)Status);
        return IsExecutable ? Status : STATUS_DLL_NOT_FOUND;
    }
    MM_IMAGE_INFORMATION ImageInfo;
    MmGetImageInformation(Section, &ImageInfo);
    bool IsDll = ImageInfo.Characteristics & PE_FILE_DLL;
    if (IsDll == IsExecutable) {
        KdPrint("ps: %s: expected %s\n", Name, IsExecutable ? "an executable" : "a DLL");
        ObDereferenceObject(Section);
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    // NT 10.0 (include/onoos/ntversion.h): an executable that asks for a
    // newer subsystem version than the system's is refused, as NT does.
    if (IsExecutable && (ImageInfo.SubsystemMajorVersion > ONOOS_NT_MAX_SUBSYSTEM_MAJOR ||
                         (ImageInfo.SubsystemMajorVersion == ONOOS_NT_MAX_SUBSYSTEM_MAJOR &&
                          ImageInfo.SubsystemMinorVersion > ONOOS_NT_MAX_SUBSYSTEM_MINOR))) {
        KdPrint("ps: %s: needs subsystem version %u.%u, OnoOS is NT %u.%u\n", Name,
                ImageInfo.SubsystemMajorVersion, ImageInfo.SubsystemMinorVersion, ONOOS_NT_MAJOR_VERSION,
                ONOOS_NT_MINOR_VERSION);
        ObDereferenceObject(Section);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    // A kernel view of the image to read its imports and exports.
    void *View;
    size_t Size;
    Status = MmMapViewInSystemSpace(Section, &View, &Size);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(Section);
        return Status;
    }
    uint8_t *Image = View;

    // Dependencies first, so that the module list is in initialisation order.
    B->Pending[B->PendingCount++] = Name;
    Status = MiEnumerateImports(Image, Size, LoadImport, B);
    B->PendingCount--;
    if (!NT_SUCCESS(Status))
        goto Out;

    // Preferred base if free, otherwise anywhere, relocated in place.
    void *Base = NULL;
    size_t ViewSize = 0;
    Status = MmMapViewOfSection(Section, &B->Process->Pcb, &Base, NULL, &ViewSize, 0, PAGE_EXECUTE_WRITECOPY);
    if (Status == STATUS_IMAGE_NOT_AT_BASE) {
        void *P = Base;
        size_t S = ViewSize;
        uint32_t Old;
        Status = MmProtectVirtualMemory(&B->Process->Pcb, &P, &S, PAGE_WRITECOPY, &Old);
        if (NT_SUCCESS(Status))
            Status = MiRelocateImageView(Image, Size, (uint64_t)Base);
        if (NT_SUCCESS(Status))
            Status = RestoreImageProtection(B, Image, Size, (uint64_t)Base, Name);
        if (!NT_SUCCESS(Status)) {
            KdPrint("ps: %s: cannot be relocated to %p (0x%08x)\n", Name, Base, (unsigned)Status);
            MmUnmapViewOfSection(&B->Process->Pcb, Base);
            goto Out;
        }
        KdPrint("ps: %s relocated to %p\n", Name, Base);
    } else if (!NT_SUCCESS(Status)) {
        goto Out;
    }

    if (PspNamesEqual(Name, "NTDLL.DLL")) {
        uint32_t Rva = MiFindExportRva(Image, Size, "LdrInitializeThunk");
        if (!Rva) {
            KdPrint("ps: NTDLL.DLL has no LdrInitializeThunk export\n");
            Status = STATUS_ENTRYPOINT_NOT_FOUND;
            goto Out;
        }
        B->LdrInitializeThunk = (uint64_t)Base + Rva;
        B->Info.NtdllIndex = B->Info.ModuleCount;
        // User APCs enter user mode here (optional: without it, user APCs
        // are queued but never delivered).
        uint32_t ApcRva = MiFindExportRva(Image, Size, "KiUserApcDispatcher");
        B->Process->Pcb.UserApcDispatcher = ApcRva ? (uint64_t)Base + ApcRva : 0;
    }
    if (IsExecutable) {
        B->Info.ExecutableIndex = B->Info.ModuleCount;
        B->Process->SectionBaseAddress = Base;
        B->StackReserve = ImageInfo.StackReserve;
        B->StackCommit = ImageInfo.StackCommit;
        B->CetCompatible = MiImageIsCetCompatible(Image, Size);
        B->Subsystem = ImageInfo.Subsystem;
        B->SubsystemMajor = ImageInfo.SubsystemMajorVersion;
        B->SubsystemMinor = ImageInfo.SubsystemMinorVersion;
    }

    ONOOS_START_MODULE *M = &B->Info.Modules[B->Info.ModuleCount++];
    M->Base = (uint64_t)Base;
    M->Size = Size;
    memcpy(M->Name, Name, sizeof(M->Name));
    KdPrint("ps:   %-12s %p-%p (image section)\n", Name, Base, (void *)((uint64_t)Base + Size - 1));
    Status = STATUS_SUCCESS;

Out:
    MmUnmapViewInSystemSpace(View);
    ObDereferenceObject(Section);       // the view keeps its own reference
    return Status;
}

static NTSTATUS AllocateUser(EPROCESS *Process, uint64_t Size, uint32_t Protect, void **Base)
{
    *Base = NULL;
    size_t Region = Size;
    return MmAllocateVirtualMemory(&Process->Pcb, Base, &Region, MEM_RESERVE | MEM_COMMIT, Protect);
}

static void PspUserThreadStartup(void *Context)
{
    ETHREAD *Thread = Context;
    KeEnterUserMode(Thread->UserStart, Thread->UserStack, Thread->UserArgument);
}

// Builds the address space of Process (the caller is attached to it).
static NTSTATUS BuildProcess(PSP_BUILD *B, const char *ImageName, ETHREAD *Thread)
{
    EPROCESS *Process = B->Process;
    NTSTATUS Status;

    B->Info.Version = ONOOS_START_INFO_VERSION;
    B->Info.NtdllIndex = B->Info.ExecutableIndex = UINT32_MAX;

    KdPrint("ps: creating process %s\n", ImageName);
    Status = LoadModule(B, "NTDLL.DLL", false);
    if (NT_SUCCESS(Status))
        Status = LoadModule(B, ImageName, true);
    if (!NT_SUCCESS(Status))
        return Status;

    // Environment blocks and the start information.
    void *Peb, *Teb, *StartInfo;
    if (!NT_SUCCESS(Status = AllocateUser(Process, sizeof(ONOOS_PEB), PAGE_READWRITE, &Peb)) ||
        !NT_SUCCESS(Status = AllocateUser(Process, sizeof(ONOOS_TEB), PAGE_READWRITE, &Teb)) ||
        !NT_SUCCESS(Status = AllocateUser(Process, sizeof(ONOOS_START_INFO), PAGE_READWRITE, &StartInfo)))
        return Status;

    // User stack: reserve SizeOfStackReserve, commit SizeOfStackCommit at the
    // top with a guard page below it; the memory manager grows the stack one
    // page at a time on guard-page faults, up to the reservation.
    uint64_t Reserve = ALIGN_UP(B->StackReserve, MM_ALLOCATION_GRANULARITY);
    if (Reserve < PS_MIN_STACK)
        Reserve = PS_MIN_STACK;
    if (Reserve > PS_MAX_STACK)
        Reserve = PS_MAX_STACK;
    uint64_t Commit = ALIGN_UP(B->StackCommit, PAGE_SIZE);
    if (Commit < PS_MIN_STACK_COMMIT)
        Commit = PS_MIN_STACK_COMMIT;
    if (Commit > Reserve - PAGE_SIZE)
        Commit = Reserve - PAGE_SIZE;

    void *Stack = NULL;
    size_t Region = Reserve;
    if (!NT_SUCCESS(Status = MmAllocateVirtualMemory(&Process->Pcb, &Stack, &Region, MEM_RESERVE,
                                                     PAGE_READWRITE)))
        return Status;
    uint64_t StackTop = (uint64_t)Stack + Reserve;
    void *CommitBase = (void *)(StackTop - Commit);
    Region = Commit;
    if (!NT_SUCCESS(Status = MmAllocateVirtualMemory(&Process->Pcb, &CommitBase, &Region, MEM_COMMIT,
                                                     PAGE_READWRITE)))
        return Status;
    void *Guard = (void *)(StackTop - Commit - PAGE_SIZE);
    Region = PAGE_SIZE;
    if (!NT_SUCCESS(Status = MmAllocateVirtualMemory(&Process->Pcb, &Guard, &Region, MEM_COMMIT,
                                                     PAGE_READWRITE | PAGE_GUARD)))
        return Status;
    Thread->UserStackBase = StackTop;
    Thread->UserStackReserveBase = (uint64_t)Stack;

    Process->Peb = Peb;
    B->Info.Peb = Peb;

    static ONOOS_PEB KPeb;     // built here, then copied (serialised by PspCreateMutex)
    static ONOOS_TEB KTeb;
    memset(&KPeb, 0, sizeof(KPeb));
    KPeb.ImageBaseAddress = Process->SectionBaseAddress;
    KPeb.NumberOfProcessors = KeNumberProcessors;
    KPeb.OSMajorVersion = ONOOS_NT_MAJOR_VERSION;
    KPeb.OSMinorVersion = ONOOS_NT_MINOR_VERSION;
    KPeb.OSBuildNumber = (uint16_t)ONOOS_NT_BUILD_NUMBER;
    KPeb.OSCSDVersion = ONOOS_NT_CSD_VERSION;
    KPeb.OSPlatformId = VER_PLATFORM_WIN32_NT;
    KPeb.ImageSubsystem = B->Subsystem;
    KPeb.ImageSubsystemMajorVersion = B->SubsystemMajor;
    KPeb.ImageSubsystemMinorVersion = B->SubsystemMinor;
    memset(&KTeb, 0, sizeof(KTeb));
    KTeb.StackBase = (void *)StackTop;
    KTeb.StackLimit = (void *)(StackTop - Commit);   // lowest committed address
    KTeb.Self = Teb;
    KTeb.UniqueProcess = Process->UniqueProcessId;
    KTeb.UniqueThread = (uint64_t)Thread->Cid.UniqueThread;
    KTeb.ProcessEnvironmentBlock = Peb;

    if (!NT_SUCCESS(Status = MmCopyToUser(Peb, &KPeb, sizeof(KPeb))) ||
        !NT_SUCCESS(Status = MmCopyToUser(Teb, &KTeb, sizeof(KTeb))) ||
        !NT_SUCCESS(Status = MmCopyToUser(StartInfo, &B->Info, sizeof(B->Info))))
        return Status;

    uint32_t Old;
    void *P = StartInfo;
    size_t S = sizeof(ONOOS_START_INFO);
    if (!NT_SUCCESS(Status = MmProtectVirtualMemory(&Process->Pcb, &P, &S, PAGE_READONLY, &Old)))
        return Status;

    // First user context: LdrInitializeThunk(StartInfo), entered as if called
    // (RSP = 8 mod 16, with a home area and a null return address).
    uint64_t Rsp = StackTop - 0x28;
    uint64_t Zero[5] = { 0 };
    if (!NT_SUCCESS(Status = MmCopyToUser((void *)Rsp, Zero, sizeof(Zero))))
        return Status;

    Thread->Teb = Teb;
    Thread->Tcb.Teb = Teb;
    Thread->Tcb.UserGsBase = (uint64_t)Teb;
    Thread->UserStart = B->LdrInitializeThunk;
    Thread->UserStack = Rsp;
    Thread->UserArgument = (uint64_t)StartInfo;
    KdPrint("ps: %s: PEB %p, TEB %p, stack %p-%p (%llu KiB reserved), entry %p\n", ImageName, Peb, Teb,
            Stack, (void *)(StackTop - 1), Reserve >> 10, (void *)B->LdrInitializeThunk);
    return STATUS_SUCCESS;
}

// The build state is static (large): process creations are serialised, as
// several processors may now create processes at the same time.
static KMUTEX PspCreateMutex;

void PspInitializeCreate(void)
{
    KeInitializeMutex(&PspCreateMutex, 0);
}

static NTSTATUS CreateUserProcess(const char *ImageName, SB_SANDBOX *Sandbox, EPROCESS **OutProcess,
                                  ETHREAD **OutThread);

NTSTATUS PsCreateUserProcess(const char *ImageName, EPROCESS **OutProcess, ETHREAD **OutThread)
{
    return PsCreateSandboxedProcess(ImageName, NULL, OutProcess, OutThread);
}

NTSTATUS PsCreateSandboxedProcess(const char *ImageName, SB_SANDBOX *Sandbox, EPROCESS **OutProcess,
                                  ETHREAD **OutThread)
{
    // A sandboxed creator's children stay in its sandbox: a different one
    // would be a way out (docs/APP-SANDBOX.md, "Process tree").
    SB_SANDBOX *Own = SbCurrentSandbox();
    if (Own && Sandbox && Sandbox != Own)
        return STATUS_ACCESS_DENIED;
    if (!Sandbox)
        Sandbox = Own;
    KeWaitForSingleObject(&PspCreateMutex, Executive, KernelMode, false, NULL);
    NTSTATUS Status = CreateUserProcess(ImageName, Sandbox, OutProcess, OutThread);
    KeReleaseMutex(&PspCreateMutex, false);
    return Status;
}

static NTSTATUS CreateUserProcess(const char *ImageName, SB_SANDBOX *Sandbox, EPROCESS **OutProcess,
                                  ETHREAD **OutThread)
{
    static PSP_BUILD Build;   // large; serialised by PspCreateMutex
    EPROCESS *Process = NULL;
    ETHREAD *Thread = NULL;
    NTSTATUS Status;

    // Executive objects: the creator holds one reference on each.
    Status = ObCreateObject(KernelMode, PsProcessType, NULL, sizeof(EPROCESS), (void **)&Process);
    if (!NT_SUCCESS(Status))
        return Status;
    memset(Process, 0, sizeof(*Process));
    size_t n = strlen(ImageName);
    if (n >= sizeof(Process->ImageFileName))
        n = sizeof(Process->ImageFileName) - 1;
    memcpy(Process->ImageFileName, ImageName, n);

    if (!NT_SUCCESS(Status = KeInitializeProcess(&Process->Pcb, KE_DEFAULT_PRIORITY, ImageName)) ||
        !NT_SUCCESS(Status = MmCreateProcessAddressSpace(&Process->Pcb)))
        goto Fail;
    Process->AddressSpaceCreated = true;
    if (!NT_SUCCESS(Status = ObInitProcess(NULL, &Process->Pcb)))
        goto Fail;
    Process->UniqueProcessId = PspAllocateId();

    // Security: the new process runs with a copy of its creator's primary
    // token (never an impersonation token, as documented for
    // CreateProcess); the process object is protected by that token's
    // default DACL. In an app sandbox, the token is the app's own (sb/),
    // and protects itself too, so that only the app and SYSTEM open it.
    TOKEN *Creator = SeReferencePrimaryToken();
    if (Sandbox) {
        SbReferenceSandbox(Sandbox);
        Process->Sandbox = Sandbox;
        Process->SyscallFilter = Sandbox->SyscallFilter;
        Status = SbCreateAppToken(Sandbox, Creator, &Process->Token);
    } else {
        Status = SeDuplicateToken(Creator, TokenPrimary, SecurityAnonymous, false, &Process->Token);
    }
    if (!NT_SUCCESS(Status) ||
        !NT_SUCCESS(Status = ObAssignObjectSecurity(Process->Token, NULL, Sandbox ? Process->Token : Creator,
                                                    KernelMode)) ||
        !NT_SUCCESS(Status = ObAssignObjectSecurity(Process, NULL, Process->Token, KernelMode))) {
        ObDereferenceObject(Creator);
        goto Fail;
    }
    ObDereferenceObject(Creator);

    Status = ObCreateObject(KernelMode, PsThreadType, NULL, sizeof(ETHREAD), (void **)&Thread);
    if (!NT_SUCCESS(Status))
        goto Fail;
    memset(Thread, 0, sizeof(*Thread));
    if (!NT_SUCCESS(Status = ObAssignObjectSecurity(Thread, NULL, Process->Token, KernelMode))) {
        ObDereferenceObject(Thread);
        Thread = NULL;
        goto Fail;
    }
    ObReferenceObject(Process);   // released by the thread's delete procedure
    Thread->Process = Process;
    Thread->Cid.UniqueProcess = (HANDLE)Process->UniqueProcessId;
    Thread->Cid.UniqueThread = (HANDLE)PspAllocateId();

    memset(&Build, 0, sizeof(Build));
    Build.Process = Process;
    KAPC_STATE Apc;
    KeStackAttachProcess(&Process->Pcb, &Apc);
    Status = BuildProcess(&Build, ImageName, Thread);
    KeUnstackDetachProcess(&Apc);
    if (!NT_SUCCESS(Status)) {
        KdPrint("ps: cannot create %s (0x%08x)\n", ImageName, (unsigned)Status);
        goto Fail;
    }

    // CET shadow stack (ke/amd64/cet.c) for executables that declare they
    // work with one, as on Windows; others run as before.
    uint64_t ShadowStackTop = 0;
    if (Build.CetCompatible && KeCetUserShadowStacksAvailable()) {
        Status = KeCetCreateUserShadowStack(&Process->Pcb, Thread->UserStackBase - Thread->UserStackReserveBase,
                                            &ShadowStackTop);
        if (!NT_SUCCESS(Status))
            goto Fail;
        KdPrint("ps: %s: CET shadow stack, top %p\n", ImageName, (void *)ShadowStackTop);
    }

    Status = KeInitializeThread(&Thread->Tcb, &Process->Pcb, PspUserThreadStartup, Thread,
                                KE_DEFAULT_PRIORITY, ImageName);
    if (!NT_SUCCESS(Status))
        goto Fail;
    Thread->Tcb.Teb = Thread->Teb;
    Thread->Tcb.UserGsBase = (uint64_t)Thread->Teb;
    Thread->Tcb.UserStackBase = Thread->UserStackBase;
    Thread->Tcb.UserStackReserveBase = Thread->UserStackReserveBase;

    if (ShadowStackTop) {
        Thread->Tcb.UserSsp = ShadowStackTop;       // loaded on the thread's first switch (ke/sched.c)
        Thread->Tcb.UserShadowStack = true;
    }

    KdPrint("ps: process %s started (pid %llu, tid %llu)\n", ImageName, Process->UniqueProcessId,
            (uint64_t)Thread->Cid.UniqueThread);
    *OutProcess = Process;
    *OutThread = Thread;
    KeReadyThread(&Thread->Tcb);
    return STATUS_SUCCESS;

Fail:
    if (Thread)
        ObDereferenceObject(Thread);
    ObDereferenceObject(Process);
    return Status;
}

// Drops the creator's references (after the thread has terminated).
void PsDeleteProcess(EPROCESS *Process, ETHREAD *Thread)
{
    ObDereferenceObject(Thread);
    ObDereferenceObject(Process);
}
