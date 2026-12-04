// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// User-mode process creation.
//
// PsCreateUserProcess builds a process the way ntdll expects to find it:
//   - the executable and every DLL it imports, recursively, mapped at their
//     preferred base when free (otherwise relocated), each section with its
//     own protection (W^X), ntdll always present;
//   - a PEB, a TEB for the first thread and its user stack;
//   - a read-only ONOOS_START_INFO page listing the modules, dependencies
//     first, passed to ntdll!LdrInitializeThunk in RCX.
// The first thread then enters user mode at LdrInitializeThunk, which
// resolves imports and calls the entry points (dll/ntdll/ldr.c).
//
// Until ntdll can map DLLs itself (NtCreateSection/NtMapViewOfSection),
// the kernel does the mapping; images are private copies for now.

#include <onoos/ps.h>
#include <onoos/mm.h>
#include <onoos/image.h>
#include <onoos/ob.h>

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

// Copies a prepared image into the process (the caller is attached) and sets
// the protection of the headers and of every section.
static NTSTATUS CommitImage(PSP_BUILD *B, uint8_t *Image, uint64_t Size, uint64_t Base, const char *Name)
{
    NTSTATUS Status = MmCopyToUser((void *)Base, Image, Size);
    if (!NT_SUCCESS(Status))
        return Status;

    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + ((PE_DOS_HEADER *)Image)->PeHeaderOffset);
    uint32_t Old;
    void *P = (void *)Base;
    size_t S = Size;
    Status = MmProtectVirtualMemory(&B->Process->Pcb, &P, &S, PAGE_READONLY, &Old);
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

    const void *File;
    uint64_t FileSize;
    NTSTATUS Status = PspReadSystemFile(Name, &File, &FileSize);
    if (!NT_SUCCESS(Status)) {
        KdPrint("ps: %s: file not found\n", Name);
        return IsExecutable ? Status : STATUS_DLL_NOT_FOUND;
    }

    const PE_NT_HEADERS64 *FileNt;
    Status = MiValidateImage(File, FileSize, &FileNt);
    if (!NT_SUCCESS(Status)) {
        KdPrint("ps: %s: not a valid x86-64 image (0x%08x)\n", Name, (unsigned)Status);
        PspReleaseSystemFile(File);
        return Status;
    }
    bool IsDll = FileNt->FileHeader.Characteristics & PE_FILE_DLL;
    if (IsDll == IsExecutable) {
        KdPrint("ps: %s: expected %s\n", Name, IsExecutable ? "an executable" : "a DLL");
        PspReleaseSystemFile(File);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    uint64_t Size = ALIGN_UP(FileNt->OptionalHeader.SizeOfImage, PAGE_SIZE);
    uint8_t *Image = MmAllocateNonPagedMemory(Size);
    if (!Image) {
        PspReleaseSystemFile(File);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MiLayOutImage(File, FileNt, Image);
    PspReleaseSystemFile(File);
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + ((PE_DOS_HEADER *)Image)->PeHeaderOffset);

    // Dependencies first, so that the module list is in initialisation order.
    B->Pending[B->PendingCount++] = Name;
    Status = MiEnumerateImports(Image, Size, LoadImport, B);
    B->PendingCount--;
    if (!NT_SUCCESS(Status))
        goto Out;

    // Preferred base if free, otherwise anywhere (relocations needed).
    void *Base = (void *)Nt->OptionalHeader.ImageBase;
    size_t Region = Size;
    Status = MmAllocateVirtualMemory(&B->Process->Pcb, &Base, &Region, MEM_RESERVE | MEM_COMMIT,
                                     PAGE_READWRITE);
    if (!NT_SUCCESS(Status)) {
        Base = NULL;
        Region = Size;
        Status = MmAllocateVirtualMemory(&B->Process->Pcb, &Base, &Region, MEM_RESERVE | MEM_COMMIT,
                                         PAGE_READWRITE);
        if (!NT_SUCCESS(Status))
            goto Out;
    }
    Status = MiRelocateImage(Image, Size, (uint64_t)Base);
    if (!NT_SUCCESS(Status)) {
        KdPrint("ps: %s: cannot be relocated to %p (0x%08x)\n", Name, Base, (unsigned)Status);
        goto Out;
    }
    if ((uint64_t)Base != FileNt->OptionalHeader.ImageBase)
        KdPrint("ps: %s relocated to %p\n", Name, Base);

    if (PspNamesEqual(Name, "NTDLL.DLL")) {
        uint32_t Rva = MiFindExportRva(Image, Size, "LdrInitializeThunk");
        if (!Rva) {
            KdPrint("ps: NTDLL.DLL has no LdrInitializeThunk export\n");
            Status = STATUS_ENTRYPOINT_NOT_FOUND;
            goto Out;
        }
        B->LdrInitializeThunk = (uint64_t)Base + Rva;
        B->Info.NtdllIndex = B->Info.ModuleCount;
    }
    if (IsExecutable) {
        B->Info.ExecutableIndex = B->Info.ModuleCount;
        B->Process->SectionBaseAddress = Base;
        B->StackReserve = Nt->OptionalHeader.SizeOfStackReserve;
        B->StackCommit = Nt->OptionalHeader.SizeOfStackCommit;
    }

    Status = CommitImage(B, Image, Size, (uint64_t)Base, Name);
    if (!NT_SUCCESS(Status))
        goto Out;

    ONOOS_START_MODULE *M = &B->Info.Modules[B->Info.ModuleCount++];
    M->Base = (uint64_t)Base;
    M->Size = Size;
    memcpy(M->Name, Name, sizeof(M->Name));
    KdPrint("ps:   %-12s %p-%p\n", Name, Base, (void *)((uint64_t)Base + Size - 1));

Out:
    MmFreeNonPagedMemory(Image, Size);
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

    static ONOOS_PEB KPeb;     // built here, then copied (callers are serialised)
    static ONOOS_TEB KTeb;
    memset(&KPeb, 0, sizeof(KPeb));
    KPeb.ImageBaseAddress = Process->SectionBaseAddress;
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

NTSTATUS PsCreateUserProcess(const char *ImageName, EPROCESS **OutProcess, ETHREAD **OutThread)
{
    static PSP_BUILD Build;   // large; process creation is serialised by the caller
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

    Status = ObCreateObject(KernelMode, PsThreadType, NULL, sizeof(ETHREAD), (void **)&Thread);
    if (!NT_SUCCESS(Status))
        goto Fail;
    memset(Thread, 0, sizeof(*Thread));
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

    Status = KeInitializeThread(&Thread->Tcb, &Process->Pcb, PspUserThreadStartup, Thread,
                                KE_DEFAULT_PRIORITY, ImageName);
    if (!NT_SUCCESS(Status))
        goto Fail;
    Thread->Tcb.Teb = Thread->Teb;
    Thread->Tcb.UserGsBase = (uint64_t)Thread->Teb;
    Thread->Tcb.UserStackBase = Thread->UserStackBase;
    Thread->Tcb.UserStackReserveBase = Thread->UserStackReserveBase;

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
