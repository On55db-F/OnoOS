// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// User-mode image loader: process start-up.
//
// The kernel starts the first thread of every process at LdrInitializeThunk
// with RCX = ONOOS_START_INFO (see <onoos/peb.h>). At that point the
// executable and every DLL it needs are already mapped, with relocations
// applied, by the kernel image mapper. This file:
//   1. resolves the imports of every module against the exports of the
//      others (by name or ordinal, following export forwarders);
//   2. calls the DLL entry points (DLL_PROCESS_ATTACH), dependencies first;
//   3. calls the entry point of the executable and terminates the process
//      with its return value.
// Written from the Microsoft "PE Format" specification.

#include "ntdllp.h"

#define DLL_PROCESS_ATTACH 1

typedef int (*PDLL_ENTRY)(void *DllBase, ULONG Reason, void *Reserved);

static ONOOS_START_INFO *LdrpStartInfo;

// --- Helpers ----------------------------------------------------------------

void LdrpDisplay(const char *Format, ...)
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

static char ToUpper(char Ch)
{
    return (Ch >= 'a' && Ch <= 'z') ? (char)(Ch - 'a' + 'A') : Ch;
}

// Case-insensitive comparison of two DLL names, the first one of Length1
// characters (not necessarily NUL terminated).
static bool NamesEqual(const char *A, size_t LengthA, const char *B)
{
    size_t LengthB = strlen(B);
    if (LengthA != LengthB)
        return false;
    for (size_t i = 0; i < LengthA; i++)
        if (ToUpper(A[i]) != ToUpper(B[i]))
            return false;
    return true;
}

static PE_NT_HEADERS64 *ImageNtHeaders(void *Base)
{
    PE_DOS_HEADER *Dos = Base;
    return (PE_NT_HEADERS64 *)((uint8_t *)Base + Dos->PeHeaderOffset);
}

static void *ImageDirectory(void *Base, unsigned Index, uint32_t *Size)
{
    PE_NT_HEADERS64 *Nt = ImageNtHeaders(Base);
    if (Index >= Nt->OptionalHeader.NumberOfRvaAndSizes)
        return NULL;
    PE_DATA_DIRECTORY *Dir = &Nt->OptionalHeader.DataDirectory[Index];
    if (!Dir->VirtualAddress || !Dir->Size)
        return NULL;
    if (Size)
        *Size = Dir->Size;
    return (uint8_t *)Base + Dir->VirtualAddress;
}

static ONOOS_START_MODULE *FindModule(const char *Name, size_t Length)
{
    // Accept "ntdll" for "NTDLL.DLL", as Windows does for names without an extension.
    char WithExtension[64];
    bool HasDot = false;
    for (size_t i = 0; i < Length; i++)
        if (Name[i] == '.')
            HasDot = true;
    if (!HasDot && Length + 4 < sizeof(WithExtension)) {
        memcpy(WithExtension, Name, Length);
        memcpy(WithExtension + Length, ".DLL", 4);
        Name = WithExtension;
        Length += 4;
    }

    for (uint32_t i = 0; i < LdrpStartInfo->ModuleCount; i++)
        if (NamesEqual(Name, Length, LdrpStartInfo->Modules[i].Name))
            return &LdrpStartInfo->Modules[i];
    return NULL;
}

// --- Exports ----------------------------------------------------------------

static NTSTATUS LookupExport(void *DllBase, const char *Name, size_t NameLength, ULONG Ordinal,
                             void **Address, unsigned Depth)
{
    uint32_t DirSize = 0;
    PE_EXPORT_DIRECTORY *Exports = ImageDirectory(DllBase, PE_DIR_EXPORT, &DirSize);
    if (!Exports)
        return Name ? STATUS_ENTRYPOINT_NOT_FOUND : STATUS_ORDINAL_NOT_FOUND;

    uint8_t *Base = DllBase;
    uint32_t *Functions = (uint32_t *)(Base + Exports->AddressOfFunctions);
    uint32_t Index;

    if (Name) {
        // AddressOfNames is sorted (lexical byte order): binary search.
        uint32_t *Names = (uint32_t *)(Base + Exports->AddressOfNames);
        uint16_t *Ordinals = (uint16_t *)(Base + Exports->AddressOfNameOrdinals);
        int64_t Low = 0, High = (int64_t)Exports->NumberOfNames - 1;
        int64_t Found = -1;
        while (Low <= High) {
            int64_t Mid = (Low + High) / 2;
            const char *Candidate = (const char *)(Base + Names[Mid]);
            int Cmp = 0;
            size_t i = 0;
            for (; i < NameLength; i++) {
                if ((uint8_t)Name[i] != (uint8_t)Candidate[i]) {
                    Cmp = (uint8_t)Name[i] < (uint8_t)Candidate[i] ? -1 : 1;
                    break;
                }
            }
            if (!Cmp && Candidate[i])
                Cmp = -1;   // Name is a prefix of Candidate
            if (!Cmp) {
                Found = Mid;
                break;
            }
            if (Cmp < 0)
                High = Mid - 1;
            else
                Low = Mid + 1;
        }
        if (Found < 0)
            return STATUS_ENTRYPOINT_NOT_FOUND;
        Index = Ordinals[Found];
    } else {
        if (Ordinal < Exports->Base)
            return STATUS_ORDINAL_NOT_FOUND;
        Index = Ordinal - Exports->Base;
    }

    if (Index >= Exports->NumberOfFunctions || !Functions[Index])
        return Name ? STATUS_ENTRYPOINT_NOT_FOUND : STATUS_ORDINAL_NOT_FOUND;

    uint32_t Rva = Functions[Index];
    uint32_t DirRva = (uint32_t)((uint8_t *)Exports - Base);
    if (Rva >= DirRva && Rva < DirRva + DirSize) {
        // Forwarder: "OTHERDLL.Function" or "OTHERDLL.#Ordinal".
        const char *Forward = (const char *)(Base + Rva);
        const char *Dot = Forward;
        while (*Dot && *Dot != '.')
            Dot++;
        if (!*Dot || Depth > 8)
            return STATUS_INVALID_IMAGE_FORMAT;
        ONOOS_START_MODULE *Target = FindModule(Forward, (size_t)(Dot - Forward));
        if (!Target)
            return STATUS_DLL_NOT_FOUND;
        const char *Function = Dot + 1;
        if (*Function == '#') {
            ULONG Number = 0;
            for (Function++; *Function >= '0' && *Function <= '9'; Function++)
                Number = Number * 10 + (ULONG)(*Function - '0');
            return LookupExport((void *)Target->Base, NULL, 0, Number, Address, Depth + 1);
        }
        return LookupExport((void *)Target->Base, Function, strlen(Function), 0, Address, Depth + 1);
    }

    *Address = Base + Rva;
    return STATUS_SUCCESS;
}

NTSTATUS LdrGetProcedureAddress(void *DllBase, const ANSI_STRING *Name, ULONG Ordinal, void **Address)
{
    if (!DllBase || !Address)
        return STATUS_INVALID_PARAMETER;
    if (Name && Name->Buffer)
        return LookupExport(DllBase, Name->Buffer, Name->Length, 0, Address, 0);
    return LookupExport(DllBase, NULL, 0, Ordinal, Address, 0);
}

// --- Imports ----------------------------------------------------------------

static NTSTATUS SnapImports(ONOOS_START_MODULE *Module)
{
    uint8_t *Base = (uint8_t *)Module->Base;
    PE_IMPORT_DESCRIPTOR *Desc = ImageDirectory(Base, PE_DIR_IMPORT, NULL);
    if (!Desc)
        return STATUS_SUCCESS;

    for (; Desc->Name; Desc++) {
        const char *DllName = (const char *)(Base + Desc->Name);
        ONOOS_START_MODULE *Dll = FindModule(DllName, strlen(DllName));
        if (!Dll) {
            LdrpDisplay("ntdll: %s needs %s, which was not loaded\n", Module->Name, DllName);
            return STATUS_DLL_NOT_FOUND;
        }

        uint64_t *Lookup = (uint64_t *)(Base + (Desc->OriginalFirstThunk ? Desc->OriginalFirstThunk
                                                                          : Desc->FirstThunk));
        uint64_t *Iat = (uint64_t *)(Base + Desc->FirstThunk);
        SIZE_T Count = 0;
        while (Lookup[Count])
            Count++;
        if (!Count)
            continue;

        // The import address table is usually in a read-only section: make
        // it writable for the time of the update, then restore it.
        void *ProtectBase = Iat;
        SIZE_T ProtectSize = Count * sizeof(uint64_t);
        ULONG OldProtect = 0;
        NTSTATUS Status = NtProtectVirtualMemory(NtCurrentProcess(), &ProtectBase, &ProtectSize,
                                                 PAGE_READWRITE, &OldProtect);
        if (!NT_SUCCESS(Status))
            return Status;

        for (SIZE_T i = 0; i < Count && NT_SUCCESS(Status); i++) {
            void *Address = NULL;
            uint64_t Entry = Lookup[i];
            if (Entry & PE_IMPORT_BY_ORDINAL64) {
                Status = LookupExport((void *)Dll->Base, NULL, 0, (ULONG)(Entry & 0xFFFF), &Address, 0);
                if (!NT_SUCCESS(Status))
                    LdrpDisplay("ntdll: %s: ordinal %u not found in %s\n", Module->Name,
                                (unsigned)(Entry & 0xFFFF), Dll->Name);
            } else {
                PE_IMPORT_BY_NAME *ByName = (PE_IMPORT_BY_NAME *)(Base + (uint32_t)Entry);
                Status = LookupExport((void *)Dll->Base, ByName->Name, strlen(ByName->Name), 0, &Address, 0);
                if (!NT_SUCCESS(Status))
                    LdrpDisplay("ntdll: %s: %s not found in %s\n", Module->Name, ByName->Name, Dll->Name);
            }
            Iat[i] = (uint64_t)Address;
        }

        ULONG Ignored;
        NtProtectVirtualMemory(NtCurrentProcess(), &ProtectBase, &ProtectSize, OldProtect, &Ignored);
        if (!NT_SUCCESS(Status))
            return Status;
    }
    return STATUS_SUCCESS;
}

// --- Process start-up -------------------------------------------------------

static NORETURN void Fail(const char *What, NTSTATUS Status)
{
    LdrpDisplay("ntdll: process initialisation failed: %s (status 0x%08X)\n", What, (unsigned)Status);
    NtTerminateProcess(NtCurrentProcess(), Status);
    for (;;)
        ;
}

// --- Stack cookies (/GS) -------------------------------------------------------

// 64 random bits: RDRAND when the processor has it, mixed with the time
// stamp counter and this process's random stack address (ASLR).
__attribute__((no_stack_protector)) static uint64_t LdrpRandom64(void)
{
    static uint64_t State;
    uint32_t Eax, Ebx, Ecx, Edx;
    __asm__ volatile("cpuid" : "=a"(Eax), "=b"(Ebx), "=c"(Ecx), "=d"(Edx) : "a"(1), "c"(0));
    uint64_t Hardware = 0;
    if (Ecx & (1u << 30)) {
        for (int Try = 0; Try < 10; Try++) {
            unsigned char Ok;
            __asm__ volatile("rdrand %0; setc %1" : "=r"(Hardware), "=qm"(Ok) : : "cc");
            if (Ok)
                break;
        }
    }
    State += 0x9E3779B97F4A7C15ULL ^ __builtin_ia32_rdtsc() ^ (uint64_t)__builtin_frame_address(0);
    uint64_t Z = State ^ Hardware;
    Z = (Z ^ (Z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    Z = (Z ^ (Z >> 27)) * 0x94D049BB133111EBULL;
    return Z ^ (Z >> 31);
}

// Gives the /GS cookie of a module (published in its load configuration) a
// random value for this process, before any of the module's code runs.
// Images without a load configuration, or whose cookie is not the linker's
// default, are left alone.
__attribute__((no_stack_protector)) static void LdrpInitializeSecurityCookie(const ONOOS_START_MODULE *Module)
{
    uint8_t *Base = (uint8_t *)Module->Base;
    uint32_t Size = 0;
    const PE_LOAD_CONFIG_DIRECTORY64 *Config = ImageDirectory(Base, PE_DIR_LOAD_CONFIG, &Size);
    if (!Config || Size < __builtin_offsetof(PE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) + 8 ||
        (uint64_t)((const uint8_t *)Config - Base) + __builtin_offsetof(PE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) + 8 >
            Module->Size ||
        Config->Size < __builtin_offsetof(PE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) + 8)
        return;
    uint64_t CookieVa = Config->SecurityCookie;
    if (!CookieVa || CookieVa < (uint64_t)Base || CookieVa - (uint64_t)Base > Module->Size - 8 || (CookieVa & 7))
        return;
    uint64_t *Cookie = (uint64_t *)CookieVa;
    if (*Cookie != PE_DEFAULT_SECURITY_COOKIE)
        return;
    uint64_t Value;
    do {
        // The top 16 bits zero, as other NT systems do.
        Value = LdrpRandom64() & 0x0000FFFFFFFFFFFFULL;
    } while (!Value || Value == PE_DEFAULT_SECURITY_COOKIE);
    *Cookie = Value;
}

// The first code of every process. It runs on the default cookie of ntdll
// and replaces it, so it carries no stack check itself.
__attribute__((no_stack_protector)) NORETURN void LdrInitializeThunk(ONOOS_START_INFO *Info)
{
    if (!Info || Info->Version != ONOOS_START_INFO_VERSION || !Info->ModuleCount ||
        Info->ModuleCount > ONOOS_START_MAX_MODULES || Info->ExecutableIndex >= Info->ModuleCount)
        Fail("bad start information", STATUS_INVALID_PARAMETER);
    LdrpStartInfo = Info;

    // Stack cookies before any other code of the modules runs.
    for (uint32_t i = 0; i < Info->ModuleCount; i++)
        LdrpInitializeSecurityCookie(&Info->Modules[i]);

    // Imports first, for every module (ntdll itself imports nothing).
    for (uint32_t i = 0; i < Info->ModuleCount; i++) {
        NTSTATUS Status = SnapImports(&Info->Modules[i]);
        if (!NT_SUCCESS(Status))
            Fail("unresolved imports", Status);
    }

    // DLL entry points, dependencies first (the kernel lists them that way).
    for (uint32_t i = 0; i < Info->ModuleCount; i++) {
        if (i == Info->ExecutableIndex || i == Info->NtdllIndex)
            continue;
        uint8_t *Base = (uint8_t *)Info->Modules[i].Base;
        uint32_t Entry = ImageNtHeaders(Base)->OptionalHeader.AddressOfEntryPoint;
        if (Entry && !((PDLL_ENTRY)(Base + Entry))(Base, DLL_PROCESS_ATTACH, (void *)1))
            Fail(Info->Modules[i].Name, STATUS_DLL_INIT_FAILED);
    }

    // The executable. Native programs get the PEB and return their exit status.
    uint8_t *ExeBase = (uint8_t *)Info->Modules[Info->ExecutableIndex].Base;
    uint32_t Entry = ImageNtHeaders(ExeBase)->OptionalHeader.AddressOfEntryPoint;
    if (!Entry)
        Fail("the executable has no entry point", STATUS_INVALID_IMAGE_FORMAT);
    NTSTATUS ExitStatus = ((PNATIVE_PROCESS_STARTUP)(ExeBase + Entry))(Info->Peb);

    NtTerminateProcess(NtCurrentProcess(), ExitStatus);
    for (;;)
        ;
}
