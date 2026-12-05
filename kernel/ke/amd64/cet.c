// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Control-flow enforcement technology (CET), Intel SDM vol. 1 chapter 17 and
// vol. 3A "Control-flow Enforcement Technology". Two independent parts, each
// used only when the processor has it (CPUID.(7,0):EDX[20] IBT,
// CPUID.(7,0):ECX[7] shadow stacks); without them nothing changes and the
// cost is zero:
//
//   - Indirect branch tracking in the kernel (IA32_S_CET.ENDBR_EN): every
//     indirect call or jump in ring 0 must land on an ENDBR64 instruction,
//     or the processor raises #CP. The kernel is compiled with
//     -fcf-protection=branch (ENDBR64 at each function whose address can be
//     taken) and -fno-jump-tables (switch tables would need NOTRACK jumps,
//     which OnoOS never allows: IA32_S_CET.NO_TRACK_EN stays clear). The
//     IDT stubs and the SYSCALL entry start with ENDBR64 too. Complements
//     control-flow guard (ke/guard.c): the guard picks which functions may
//     be called, IBT stops jumps into the middle of code that bypass it.
//     A driver without ENDBR64 landing pads (any driver built for Windows)
//     cannot run under kernel IBT: by default IBT is then turned off on all
//     processors when it loads (compatibility first; logged), with "cet=strict"
//     on the command line the driver is refused instead.
//
//   - Shadow stacks for user-mode programs marked CET-compatible
//     (/CETCOMPAT: the IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT flag of the
//     executable's extended DLL characteristics), as Windows does
//     ("hardware-enforced stack protection"). Each thread of such a process
//     gets a second, hardware-managed stack of return addresses
//     (MmCreateUserShadowStack): a RET whose address on the ordinary stack
//     was overwritten raises #CP, and the thread ends with
//     STATUS_STACK_BUFFER_OVERRUN. Programs without the flag run as before,
//     so old programs keep working.
//
// Kernel shadow stacks (supervisor SSP, IST tokens, context switch with
// SAVEPREVSSP/RSTORSSP) are not done yet: docs/HARDENING.md.
//
// Command line: cet=off (no CET at all), cet=on (default), cet=strict
// (refuse drivers that would turn kernel IBT off).
//
// Testing: QEMU's TCG emulator has no CET, so the boot tests there check the
// fallback path. tools/cet-test.sh boots the ISO in Bochs 3.1 (CET emulated,
// UEFI through OVMF), where the self-tests below and onoinit's shadow stack
// test must see #CP; tools/check-endbr.py checks the landing pads of the
// built images statically on every build.

#include <onoos/ke.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>
#include <onoos/pe.h>

enum { KI_CET_OFF, KI_CET_ON, KI_CET_STRICT };

static uint8_t KiCetPolicy = KI_CET_ON;
static bool KiCetIbtSupported, KiCetShadowStackSupported;
static bool KiCetUserShadowStacks;      // offered to CET-compatible programs
static const char *KiCetIbtOffReason;
uint64_t KiCetSupervisorControls;        // IA32_S_CET of every processor

extern uint64_t KiCr4Features;

// Parses "cet=off|on|strict" from the boot command line (before
// KeInitializeProcessor).
void KiCetParseCommandLine(const char *CommandLine)
{
    for (const char *P = CommandLine; P && *P; P++) {
        if ((P != CommandLine && P[-1] != ' ') || memcmp(P, "cet=", 4) != 0)
            continue;
        const char *V = P + 4;
        size_t n = 0;
        while (V[n] && V[n] != ' ')
            n++;
        if (n == 3 && !memcmp(V, "off", 3))
            KiCetPolicy = KI_CET_OFF;
        else if (n == 2 && !memcmp(V, "on", 2))
            KiCetPolicy = KI_CET_ON;
        else if (n == 6 && !memcmp(V, "strict", 6))
            KiCetPolicy = KI_CET_STRICT;
    }
}

// Called by EnableFeatures (ke/amd64/cpu.c) on every processor, after CR0.WP
// is set (CR4.CET requires it). Boot: detects the features and returns the
// CR4 bits to add; the others copy the boot processor's choice.
uint64_t KiCetInitializeProcessor(bool Boot)
{
    if (Boot) {
        uint32_t R[4];
        KeCpuid(0, 0, R);
        if (R[0] >= 7) {
            KeCpuid(7, 0, R);
            KiCetIbtSupported = R[3] & CPUID7_EDX_CET_IBT;
            KiCetShadowStackSupported = R[2] & CPUID7_ECX_CET_SS;
        }
        if (KiCetPolicy == KI_CET_OFF || !(KiCetIbtSupported || KiCetShadowStackSupported))
            return 0;
        KiCetSupervisorControls = KiCetIbtSupported ? CET_ENDBR_EN : 0;
        KiCetUserShadowStacks = KiCetShadowStackSupported;
        KiCr4Features |= CR4_CET;
    }
    if (!(KiCr4Features & CR4_CET))
        return 0;
    KeWriteCr4(KeReadCr4() | CR4_CET);
    KeWriteMsr(MSR_U_CET, 0);           // set per thread on context switch (ke/sched.c)
    KeWriteMsr(MSR_PL3_SSP, 0);
    KeWriteMsr(MSR_S_CET, KiCetSupervisorControls);
    return CR4_CET;
}

void KiCetPrintStatus(void)
{
    if (!(KiCr4Features & CR4_CET)) {
        KdPrint("ke: CET off (%s)\n", KiCetPolicy == KI_CET_OFF ? "cet=off on the command line"
                                                                : "not supported by this processor");
        return;
    }
    KdPrint("ke: CET on: kernel indirect branch tracking %s, user shadow stacks %s%s\n",
            (KiCetSupervisorControls & CET_ENDBR_EN) ? "on" : "off (no CPU support)",
            KiCetUserShadowStacks ? "for CET-compatible programs" : "off (no CPU support)",
            KiCetPolicy == KI_CET_STRICT ? " (strict: drivers without ENDBR64 are refused)" : "");
}

bool KeCetUserShadowStacksAvailable(void)
{
    return KiCetUserShadowStacks;
}

const char *KiCetViolationName(uint64_t ErrorCode)
{
    switch (ErrorCode & 0x7FFF) {
    case CP_NEAR_RET:     return "shadow stack (return address mismatch)";
    case CP_FAR_RET_IRET: return "shadow stack (far return)";
    case CP_ENDBRANCH:    return "indirect branch tracking (no ENDBR64 at the target)";
    case CP_RSTORSSP:     return "shadow stack (RSTORSSP token)";
    case CP_SETSSBSY:     return "shadow stack (SETSSBSY token)";
    default:              return "control protection";
    }
}

// --- Kernel IBT and driver images ----------------------------------------------

static void KiCetWriteSupervisorControls(void *Context)
{
    KeWriteMsr(MSR_S_CET, KiCetSupervisorControls);
}

static void KiCetDisableKernelIbt(const char *Reason)
{
    KiCetSupervisorControls &= ~CET_ENDBR_EN;
    KiCetIbtOffReason = Reason;
    KeIpiGenericCall(KeActiveProcessors, KiCetWriteSupervisorControls, NULL);
}

static bool HasEndbr64(const uint8_t *Code)
{
    return Code[0] == 0xF3 && Code[1] == 0x0F && Code[2] == 0x1E && Code[3] == 0xFA;
}

// Can Base (a relocated driver image, not yet run) work with kernel IBT?
// Its entry point and every entry of its control-flow guard function table
// (the targets of the kernel's calls into it) must start with ENDBR64, and
// its code must not use NOTRACK indirect jumps or calls (3E [REX] FF /2 or
// /4, as compilers emit for switch tables). The byte scan may also match
// inside other instructions: that only makes the answer more cautious.
static bool KiCetImageHasLandingPads(const uint8_t *Base, uint64_t Size, const char **Why)
{
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)Base;
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(Base + Dos->PeHeaderOffset);
    uint32_t Entry = Nt->OptionalHeader.AddressOfEntryPoint;
    if (Entry && (Entry > Size - 4 || !HasEndbr64(Base + Entry))) {
        *Why = "its entry point has no ENDBR64";
        return false;
    }

    // Function table (ke/guard.c reads the same fields, already checked).
    const PE_DATA_DIRECTORY *Dir = Nt->OptionalHeader.NumberOfRvaAndSizes > PE_DIR_LOAD_CONFIG
                                       ? &Nt->OptionalHeader.DataDirectory[PE_DIR_LOAD_CONFIG] : NULL;
    uint64_t TableVa = 0, Count = 0;
    uint32_t Flags = 0;
    if (Dir && Dir->VirtualAddress && Dir->Size >= PE_LOAD_CONFIG_GUARD_END &&
        (uint64_t)Dir->VirtualAddress + PE_LOAD_CONFIG_GUARD_END <= Size) {
        const uint8_t *Config = Base + Dir->VirtualAddress;
        memcpy(&TableVa, Config + PE_LOAD_CONFIG_GUARD_FUNCTION_TABLE, 8);
        memcpy(&Count, Config + PE_LOAD_CONFIG_GUARD_FUNCTION_COUNT, 8);
        memcpy(&Flags, Config + PE_LOAD_CONFIG_GUARD_FLAGS, 4);
    }
    if (!(Flags & PE_GUARD_CF_FUNCTION_TABLE_PRESENT) || !TableVa) {
        *Why = "it has no control-flow guard function table to check";
        return false;
    }
    uint64_t Stride = 4 + (Flags >> PE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT);
    uint64_t Table = TableVa - (uint64_t)Base;
    if (TableVa < (uint64_t)Base || Table > Size || Count > (Size - Table) / Stride) {
        *Why = "its function table is malformed";
        return false;
    }
    for (uint64_t i = 0; i < Count; i++) {
        uint32_t Rva;
        memcpy(&Rva, Base + Table + i * Stride, 4);
        if (Rva > Size - 4 || !HasEndbr64(Base + Rva)) {
            *Why = "a function its function table lists has no ENDBR64";
            return false;
        }
    }

    const PE_SECTION_HEADER *S = (const PE_SECTION_HEADER *)((const uint8_t *)&Nt->OptionalHeader +
                                                             Nt->FileHeader.SizeOfOptionalHeader);
    for (unsigned i = 0; i < Nt->FileHeader.NumberOfSections; i++, S++) {
        if (!(S->Characteristics & PE_SCN_MEM_EXECUTE))
            continue;
        uint64_t Start = S->VirtualAddress, Length = S->VirtualSize ? S->VirtualSize : S->SizeOfRawData;
        if (Start > Size || Length > Size - Start)
            continue;
        const uint8_t *C = Base + Start;
        for (uint64_t k = 0; k + 2 < Length; k++) {
            if (C[k] != 0x3E)
                continue;
            uint64_t j = k + 1;
            if ((C[j] & 0xF0) == 0x40 && j + 2 < Length)
                j++;
            unsigned Reg = (C[j + 1] >> 3) & 7;
            if (C[j] == 0xFF && (Reg == 2 || Reg == 4)) {
                *Why = "its code uses NOTRACK indirect branches";
                return false;
            }
        }
    }
    return true;
}

// Called by the driver loader (mm/sysload.c) before the driver runs.
NTSTATUS KiCetCheckDriverImage(const uint8_t *Base, uint64_t Size, const char *Name)
{
    if (!(KiCetSupervisorControls & CET_ENDBR_EN))
        return STATUS_SUCCESS;
    const char *Why = NULL;
    if (KiCetImageHasLandingPads(Base, Size, &Why))
        return STATUS_SUCCESS;
    if (KiCetPolicy == KI_CET_STRICT) {
        KdPrint("ke: CET: driver %s refused (cet=strict): %s\n", Name, Why);
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    KdPrint("ke: CET: kernel indirect branch tracking turned off for driver %s: %s\n", Name, Why);
    KiCetDisableKernelIbt(Why);
    return STATUS_SUCCESS;
}

// --- User shadow stacks ---------------------------------------------------------

// Shadow stack of the first thread of a process whose executable is
// CET-compatible: half the size of its stack reservation (a call uses at
// least 16 bytes of stack and 8 of shadow stack), filled on demand.
NTSTATUS KeCetCreateUserShadowStack(KPROCESS *Process, uint64_t StackReserve, uint64_t *Top)
{
    if (!KiCetUserShadowStacks)
        return STATUS_NOT_SUPPORTED;
    uint64_t Size = ALIGN_UP(StackReserve / 2, PAGE_SIZE);
    if (Size < 0x10000)
        Size = 0x10000;
    return MmCreateUserShadowStack(Process, Size, Top);
}

// NtContinue (ke/apc.c) replaces the user context and never returns to its
// caller, whose CALL pushed a return address on the shadow stack too. Pop
// it, so that the shadow stack matches the resumed stack again (the user APC
// dispatcher calls NtContinue that way). Only when the top of the shadow
// stack is that same return address: anything else is left to #CP.
void KiCetDiscardServiceReturn(const KTRAP_FRAME *Frame)
{
    KTHREAD *Thread = KeGetCurrentThread();
    if (!Thread->UserShadowStack)
        return;
    uint64_t Ssp = KeReadMsr(MSR_PL3_SSP), OnShadow, OnStack;
    if (NT_SUCCESS(MmCopyFromUser(&OnShadow, (const void *)Ssp, 8)) &&
        NT_SUCCESS(MmCopyFromUser(&OnStack, (const void *)Frame->Rsp, 8)) && OnShadow == OnStack)
        KeWriteMsr(MSR_PL3_SSP, Ssp + 8);
}

// --- Self-test -----------------------------------------------------------------

// Two tiny routines reached through KiCallUnchecked's indirect jump: one
// with a landing pad, one without.
__asm__(".text\n"
        ".p2align 4\n"
        "KiCetEndbrTarget:\n"
        "    endbr64\n"
        "    ret\n"
        ".p2align 4\n"
        "KiCetNoEndbrTarget:\n"
        "    nop\n"
        "    ret\n");
extern const uint8_t KiCetEndbrTarget[], KiCetNoEndbrTarget[];

// Landing pads of the entries the processor branches to (checked on every
// processor model, CET or not): the IDT handlers and the SYSCALL target.
static bool KiCetEntriesHaveEndbr(void)
{
    struct PACKED { uint16_t Limit; uint64_t Base; } Idtr;
    __asm__ volatile("sidt %0" : "=m"(Idtr));
    const uint8_t *Idt = (const uint8_t *)Idtr.Base;
    for (unsigned v = 0; v < (Idtr.Limit + 1u) / 16; v++) {
        const uint8_t *G = Idt + v * 16;
        if (!(G[5] & 0x80))
            continue;           // not present
        uint64_t Handler = (uint64_t)(G[0] | G[1] << 8) | (uint64_t)(G[6] | G[7] << 8) << 16 |
                           (uint64_t)(G[8] | G[9] << 8 | G[10] << 16 | (uint32_t)G[11] << 24) << 32;
        if (!HasEndbr64((const uint8_t *)Handler))
            return false;
    }
    return HasEndbr64((const uint8_t *)KeReadMsr(0xC0000082u));    // IA32_LSTAR
}

// User shadow stacks: runs Program in ring 3 of a new process, on a thread
// with a shadow stack, until it faults. Returns the thread's exit status
// and the top entry of its shadow stack.
static uint64_t KiCetUserCode, KiCetUserStack;

static void KiCetUserThread(void *Context)
{
    KeEnterUserMode(KiCetUserCode, KiCetUserStack, 0);
}

static NTSTATUS KiCetRunUserProgram(const uint8_t *Program, size_t Length, uint64_t *TopEntry,
                                    NTSTATUS *WriteStatus)
{
    NTSTATUS Exit = STATUS_UNSUCCESSFUL;
    KPROCESS *P = ExAllocatePoolZero(sizeof(KPROCESS), POOL_TAG('C', 'e', 't', 'T'));
    KTHREAD *T = ExAllocatePoolZero(sizeof(KTHREAD), POOL_TAG('C', 'e', 't', 'T'));
    if (!P || !T)
        goto Out;
    KeInitializeProcess(P, KE_DEFAULT_PRIORITY, "CetTest");
    if (!NT_SUCCESS(MmCreateProcessAddressSpace(P)))
        goto Out;

    KAPC_STATE Apc;
    KeStackAttachProcess(P, &Apc);
    void *Code = NULL, *Stack = NULL;
    size_t CodeSize = PAGE_SIZE, StackSize = 4 * PAGE_SIZE;
    uint32_t Old;
    uint64_t Top = 0;
    bool Ready = NT_SUCCESS(MmAllocateVirtualMemory(NULL, &Code, &CodeSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) &&
                 NT_SUCCESS(MmAllocateVirtualMemory(NULL, &Stack, &StackSize, MEM_RESERVE | MEM_COMMIT,
                                                    PAGE_READWRITE)) &&
                 NT_SUCCESS(MmCopyToUser(Code, Program, Length)) &&
                 NT_SUCCESS(MmProtectVirtualMemory(NULL, &Code, &CodeSize, PAGE_EXECUTE_READ, &Old)) &&
                 NT_SUCCESS(MmCreateUserShadowStack(P, 0x10000, &Top));
    KeUnstackDetachProcess(&Apc);
    if (!Ready)
        goto Delete;
    KiCetUserCode = (uint64_t)Code;
    KiCetUserStack = (uint64_t)Stack + StackSize - 0x40;

    if (!NT_SUCCESS(KeInitializeThread(T, P, KiCetUserThread, NULL, KE_DEFAULT_PRIORITY, "CetUser")))
        goto Delete;
    T->UserSsp = Top;
    T->UserShadowStack = true;
    KeReadyThread(T);
    LARGE_INTEGER Timeout = { .QuadPart = -10LL * 10000000 };
    if (KeWaitForSingleObject(T, Executive, KernelMode, false, &Timeout) == STATUS_WAIT_0)
        Exit = T->ExitStatus;

    KeStackAttachProcess(P, &Apc);
    *TopEntry = 0;
    MmCopyFromUser(TopEntry, (const void *)(Top - 8), 8);
    uint64_t Junk = 0;
    *WriteStatus = MmCopyToUser((void *)(Top - 8), &Junk, 8);   // the kernel cannot write it either
    KeUnstackDetachProcess(&Apc);
Delete:
    MmDeleteProcessAddressSpace(P);
Out:
    ExFreePoolWithTag(T, 0);
    ExFreePoolWithTag(P, 0);
    return Exit;
}

static void KiCetUserShadowStackSelfTest(void (*Check)(bool Ok, const char *What))
{
    if (!KiCetUserShadowStacks) {
        KdPrint("  [SKIP] cet: user shadow stacks not active (%s)\n",
                KiCetPolicy == KI_CET_OFF ? "cet=off" : "no CPU support");
        return;
    }
    // call f; ud2; f: ret -- the return matches: back at UD2 (#UD).
    static const uint8_t Balanced[] = { 0xE8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x0B, 0xC3 };
    // call f; ud2; f: add qword [rsp], 1; ret -- return address overwritten.
    static const uint8_t Smashed[] = { 0xE8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x0B,
                                       0x48, 0x83, 0x04, 0x24, 0x01, 0xC3 };
    uint64_t Entry = 0;
    NTSTATUS Write = STATUS_SUCCESS;
    NTSTATUS S = KiCetRunUserProgram(Balanced, sizeof(Balanced), &Entry, &Write);
    Check(S == STATUS_ILLEGAL_INSTRUCTION && Entry == KiCetUserCode + 5,
          "cet: user CALL/RET on a shadow stack: the return address is pushed on it and the return matches");
    Check(Write == STATUS_ACCESS_VIOLATION, "cet: a user shadow stack page cannot be written by ordinary stores");
    S = KiCetRunUserProgram(Smashed, sizeof(Smashed), &Entry, &Write);
    Check(S == STATUS_STACK_BUFFER_OVERRUN,
          "cet: a user return to an overwritten return address raises #CP (thread ends, 0xC0000409)");
}

void KiCetSelfTest(void (*Check)(bool Ok, const char *What))
{
    KiCetUserShadowStackSelfTest(Check);
    Check(KiCetEntriesHaveEndbr(), "cet: every IDT handler and the SYSCALL entry start with ENDBR64");
    if (!(KiCetSupervisorControls & CET_ENDBR_EN)) {
        KdPrint("  [SKIP] cet: kernel indirect branch tracking not active (%s)\n",
                KiCetIbtOffReason ? KiCetIbtOffReason : KiCetPolicy == KI_CET_OFF ? "cet=off" : "no CPU support");
        return;
    }
    Check((KeReadCr4() & CR4_CET) && (KeReadMsr(MSR_S_CET) & CET_ENDBR_EN) &&
          !(KeReadMsr(MSR_S_CET) & (CET_NO_TRACK_EN | CET_WR_SHSTK_EN)),
          "cet: CR4.CET and IA32_S_CET.ENDBR_EN set, NOTRACK and WRSS not allowed");
    Check(KiCr4Pinned & CR4_CET, "cet: CR4.CET is pinned");

    KiFaultProbe.Faulted = false;
    KiFaultProbe.Armed = true;
    KiCallUnchecked((void *)KiCetEndbrTarget);
    KiFaultProbe.Armed = false;
    Check(!KiFaultProbe.Faulted, "cet: an indirect jump to ENDBR64 goes through");

    KiFaultProbe.Faulted = false;
    KiFaultProbe.Armed = true;
    KiCallUnchecked((void *)KiCetNoEndbrTarget);
    KiFaultProbe.Armed = false;
    Check(KiFaultProbe.Faulted && KiFaultProbe.Vector == 21 &&
          (KiFaultProbe.ErrorCode & 0x7FFF) == CP_ENDBRANCH &&
          KiFaultProbe.Address == (uint64_t)KiCetNoEndbrTarget,
          "cet: an indirect jump to code without ENDBR64 raises #CP");
}
