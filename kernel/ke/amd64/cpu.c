// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Processor initialisation: required CPU features,
// NX enable, write protection, SSE for user mode, SMEP/SMAP, GDT + TSS, the
// IDT (exceptions and interrupt vectors) and the processor control region
// (KPCR) reached through GS. The boot processor uses static tables; each
// application processor gets its own GDT, TSS, IST stacks and KPCR (see
// ke/mp.c), and all share the IDT.

#include <onoos/ke.h>
#include <onoos/amd64.h>
#include <onoos/mm.h>

typedef struct PACKED {
    uint32_t Reserved0;
    uint64_t Rsp[3];
    uint64_t Reserved1;
    uint64_t Ist[7];
    uint64_t Reserved2;
    uint16_t Reserved3;
    uint16_t IoMapBase;
} KTSS64;

typedef struct PACKED {
    uint16_t OffsetLow;
    uint16_t Selector;
    uint8_t  Ist;
    uint8_t  TypeAttributes;
    uint16_t OffsetMiddle;
    uint32_t OffsetHigh;
    uint32_t Reserved;
} KIDT_ENTRY;

typedef struct PACKED {
    uint16_t Limit;
    uint64_t Base;
} KDESCRIPTOR;

#define IST_DOUBLE_FAULT 1
#define IST_NMI          2
#define IST_MACHINE_CHECK 3
#define IST_STACK_SIZE   0x4000
#define KI_GDT_ENTRIES   10

__attribute__((aligned(16))) uint8_t KiBootStack[0x10000];
static __attribute__((aligned(16))) uint8_t KiBootIstStacks[3][IST_STACK_SIZE];

// Boot processor tables. Application processors get theirs from the pool
// (KiAllocateProcessorTables); the IDT is shared by all processors.
static __attribute__((aligned(16))) uint64_t KiBootGdt[KI_GDT_ENTRIES];
static __attribute__((aligned(16))) KTSS64 KiBootTss;
static __attribute__((aligned(16))) KIDT_ENTRY KiIdt[256];

static KPCR KiBootPcr;
bool KiSmapEnabled;
bool KiUmipEnabled;
uint64_t KiCr0Pinned, KiCr4Pinned;     // see KeWriteCr0 / KeWriteCr4 (amd64.h)
extern bool KiPcrReady;
uint64_t KiCr4Features;    // CR4 bits enabled on the boot processor, copied to the others

extern const uint64_t KiTrapTable[32];
extern const uint8_t KiInterruptStubs[];

static void CheckProcessorFeatures(void)
{
    uint32_t R[4];

    KeCpuid(0x80000000, 0, R);
    uint32_t MaxExt = R[0];
    if (MaxExt < 0x80000001)
        KeBugCheck(KE_STOP_NO_NX_SUPPORT, 0, 0, 0, 0);

    KeCpuid(0x80000001, 0, R);
    if (!(R[3] & (1u << 20)))        // EDX.NX
        KeBugCheck(KE_STOP_NO_NX_SUPPORT, R[3], 0, 0, 0);

    // The documented Windows 10/11 x64 baseline also needs CMPXCHG16B and
    // LAHF/SAHF in 64-bit mode. Not used by the kernel yet; report only.
    bool Lahf = R[2] & 1u;
    KeCpuid(1, 0, R);
    bool Cx16 = R[2] & (1u << 13);
    if (!Lahf || !Cx16)
        KdPrint("ke: warning: CPU lacks %s%s (required by the OnoOS baseline)\n",
                Cx16 ? "" : "CMPXCHG16B ", Lahf ? "" : "LAHF/SAHF");
}

static void SetIdtEntry(unsigned Vector, uint64_t Handler, uint8_t Ist)
{
    KIDT_ENTRY *E = &KiIdt[Vector];
    E->OffsetLow = (uint16_t)Handler;
    E->Selector = KGDT_R0_CODE;
    E->Ist = Ist;
    E->TypeAttributes = 0x8E;   // present, DPL 0, 64-bit interrupt gate
    E->OffsetMiddle = (uint16_t)(Handler >> 16);
    E->OffsetHigh = (uint32_t)(Handler >> 32);
    E->Reserved = 0;
}

// Fills and loads a processor's GDT and TSS. IstTops: tops of the double
// fault, NMI and machine check stacks.
static void InitializeGdt(uint64_t *Gdt, KTSS64 *Tss, const uint64_t IstTops[3])
{
    Gdt[0] = 0;
    Gdt[1] = 0;
    Gdt[KGDT_R0_CODE / 8]   = 0x00209A0000000000ULL;  // P, DPL0, code, L
    Gdt[KGDT_R0_DATA / 8]   = 0x0000920000000000ULL;  // P, DPL0, data, writable
    Gdt[KGDT_R3_CMCODE / 8] = 0;                      // future 32-bit compat code
    Gdt[KGDT_R3_DATA / 8]   = 0x0000F20000000000ULL;  // P, DPL3, data, writable
    Gdt[KGDT_R3_CODE / 8]   = 0x0020FA0000000000ULL;  // P, DPL3, code, L
    Gdt[7] = 0;

    memset(Tss, 0, sizeof(*Tss));
    Tss->Ist[IST_DOUBLE_FAULT - 1] = IstTops[0];
    Tss->Ist[IST_NMI - 1] = IstTops[1];
    Tss->Ist[IST_MACHINE_CHECK - 1] = IstTops[2];
    Tss->IoMapBase = sizeof(KTSS64);   // no I/O permission bitmap

    uint64_t Base = (uint64_t)Tss;
    uint64_t Limit = sizeof(KTSS64) - 1;
    Gdt[KGDT_TSS / 8] = (Limit & 0xFFFF) |
                        ((Base & 0xFFFFFF) << 16) |
                        (0x89ULL << 40) |              // present, 64-bit available TSS
                        (((Limit >> 16) & 0xF) << 48) |
                        (((Base >> 24) & 0xFF) << 56);
    Gdt[KGDT_TSS / 8 + 1] = Base >> 32;

    KDESCRIPTOR Gdtr = { KI_GDT_ENTRIES * 8 - 1, (uint64_t)Gdt };
    __asm__ volatile(
        "lgdt %0\n\t"
        "pushq %1\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "pushq %%rax\n\t"
        "lretq\n"
        "1:\n\t"
        "movw %w2, %%ax\n\t"
        "movw %%ax, %%ds\n\t"
        "movw %%ax, %%es\n\t"
        "movw %%ax, %%ss\n\t"
        "xorl %%eax, %%eax\n\t"
        "movw %%ax, %%fs\n\t"
        "movw %%ax, %%gs\n\t"
        "movw %w3, %%ax\n\t"
        "ltr %%ax\n\t"
        :
        : "m"(Gdtr), "i"((uint64_t)KGDT_R0_CODE), "r"((uint64_t)KGDT_R0_DATA), "r"((uint64_t)KGDT_TSS)
        : "rax", "memory");
}

static void LoadIdt(void)
{
    KDESCRIPTOR Idtr = { sizeof(KiIdt) - 1, (uint64_t)KiIdt };
    __asm__ volatile("lidt %0" : : "m"(Idtr) : "memory");
}

static void InitializeIdt(void)
{
    for (unsigned v = 0; v < 32; v++) {
        uint8_t Ist = 0;
        if (v == 8) Ist = IST_DOUBLE_FAULT;
        else if (v == 2) Ist = IST_NMI;
        else if (v == 18) Ist = IST_MACHINE_CHECK;
        SetIdtEntry(v, KiTrapTable[v], Ist);
    }
    for (unsigned v = 32; v < 256; v++)
        SetIdtEntry(v, (uint64_t)(KiInterruptStubs + (v - 32) * 16), 0);
    LoadIdt();
}

// Kernel stack used on the next entry from user mode (TSS.Rsp0, and
// KPCR.KernelRsp for the SYSCALL entry) on the current processor.
void KiSetKernelStack(uint64_t InitialStack)
{
    KPCR *Pcr = KeGetPcr();
    ((KTSS64 *)Pcr->Tss)->Rsp[0] = InitialStack;
    Pcr->KernelRsp = InitialStack;
}

// GS points to the KPCR in kernel mode. KERNEL_GS_BASE holds the user GS
// base (the TEB) and is exchanged by SWAPGS on every user/kernel transition.
void KiInitializePcr(KPCR *Pcr, uint32_t Number)
{
    Pcr->Self = Pcr;
    Pcr->Number = Number;
    Pcr->SetMember = AFFINITY_MASK(Number);
    InitializeListHead(&Pcr->DpcListHead);
    KeWriteMsr(MSR_GS_BASE, (uint64_t)Pcr);
    KeWriteMsr(MSR_KERNEL_GS_BASE, 0);
    KeWriteMsr(MSR_FS_BASE, 0);
    KeWriteMsr(MSR_TSC_AUX, Number);   // RDTSCP / RDPID report the processor number
}

// Per-processor tables of an application processor, allocated by the boot
// processor before the processor is started.
typedef struct {
    KPCR Pcr;
    __attribute__((aligned(16))) uint64_t Gdt[KI_GDT_ENTRIES];
    __attribute__((aligned(16))) KTSS64 Tss;
    uint64_t IstTops[3];
} KI_PROCESSOR_TABLES;

KPCR *KiAllocateProcessorTables(uint32_t Number)
{
    KI_PROCESSOR_TABLES *T = ExAllocatePoolZero(sizeof(*T), POOL_TAG('P', 'r', 'c', 'b'));
    if (!T)
        return NULL;
    for (int i = 0; i < 3; i++) {
        uint64_t Limit;
        T->IstTops[i] = MmCreateKernelStack(IST_STACK_SIZE, &Limit);
        if (!T->IstTops[i])
            return NULL;   // leaked; only at boot when memory is exhausted
    }
    T->Pcr.Number = Number;
    T->Pcr.Gdt = T->Gdt;
    T->Pcr.Tss = &T->Tss;
    return &T->Pcr;
}

// Loads the GDT, TSS, IDT and KPCR of an application processor (called on
// that processor, early in its start-up). Pcr was allocated by
// KiAllocateProcessorTables.
void KiInitializeProcessorTables(KPCR *Pcr)
{
    KI_PROCESSOR_TABLES *T = CONTAINING_RECORD(Pcr, KI_PROCESSOR_TABLES, Pcr);
    InitializeGdt(T->Gdt, &T->Tss, T->IstTops);
    LoadIdt();
    KiInitializePcr(Pcr, Pcr->Number);
}

uint64_t KiCetInitializeProcessor(bool Boot);
void KiCetPrintStatus(void);

static void EnableFeatures(bool Boot)
{
    // x87/SSE for user mode (x64 code always uses SSE). The kernel itself is
    // built without SSE; the user state (with AVX and later: ke/xstate.c) is
    // saved on thread switch.
    uint64_t Cr0 = KeReadCr0();
    Cr0 = (Cr0 | CR0_MP | CR0_NE | CR0_WP) & ~(CR0_EM | CR0_TS);
    KeWriteCr0(Cr0);
    uint64_t Cr4 = KeReadCr4() | CR4_OSFXSR | CR4_OSXMMEXCPT;
    __asm__ volatile("fninit");

    if (!Boot) {
        // Same features as the boot processor (processors of one system
        // are assumed to be identical; the MmCopy* routines rely on it).
        KeWriteCr4(Cr4 | KiCr4Features);
        KiXStateInitializeProcessor(false);
        KiCetInitializeProcessor(false);
        return;
    }
    uint32_t R[4];
    KeCpuid(0, 0, R);
    if (R[0] >= 7) {
        KeCpuid(7, 0, R);
        if (R[1] & (1u << 7))
            KiCr4Features |= CR4_SMEP;    // never execute user pages in ring 0
        if (R[1] & (1u << 20)) {
            KiCr4Features |= CR4_SMAP;    // never touch user pages in ring 0 outside MmCopy*
            KiSmapEnabled = true;
        }
        if (R[2] & (1u << 2)) {
            // SGDT, SIDT, SLDT, SMSW and STR fault in user mode instead of
            // revealing kernel table addresses (they would defeat address
            // randomisation). The #GP handler emulates them with fixed
            // values for the programs that use them (KiEmulateUmip).
            KiCr4Features |= CR4_UMIP;
            KiUmipEnabled = true;
        }
    }
    KeWriteCr4(Cr4 | KiCr4Features);
    // XSAVE state for AVX, AVX-512 and AMX (ke/xstate.c).
    KiXStateInitializeProcessor(true);
    // CET (ke/amd64/cet.c): CR0.WP is set, as CR4.CET requires.
    KiCetInitializeProcessor(true);
    // From now on these bits cannot be cleared through KeWriteCr0/Cr4.
    KiCr0Pinned = CR0_WP;
    KiCr4Pinned = KiCr4Features & (CR4_SMEP | CR4_SMAP | CR4_UMIP | CR4_CET);
}

// Processor state of an application processor (CR0, CR4, EFER, PAT),
// called on that processor. Its GDT/IDT/KPCR come next.
void KiInitializeApplicationProcessorState(void)
{
    KeWriteMsr(MSR_EFER, KeReadMsr(MSR_EFER) | EFER_NXE);
    EnableFeatures(false);
}

void KeInitializeProcessor(void)
{
    CheckProcessorFeatures();

    KeWriteMsr(MSR_EFER, KeReadMsr(MSR_EFER) | EFER_NXE);
    EnableFeatures(true);

    uint64_t IstTops[3];
    for (int i = 0; i < 3; i++)
        IstTops[i] = (uint64_t)(KiBootIstStacks[i] + IST_STACK_SIZE);
    InitializeGdt(KiBootGdt, &KiBootTss, IstTops);
    InitializeIdt();
    KPCR *Pcr = &KiBootPcr;
    memset(Pcr, 0, sizeof(*Pcr));
    Pcr->Gdt = KiBootGdt;
    Pcr->Tss = &KiBootTss;
    KiInitializePcr(Pcr, 0);
    KiProcessorBlock[0] = Pcr;
    KiPcrReady = true;
    KiSetKernelStack((uint64_t)(KiBootStack + sizeof(KiBootStack)));

    uint64_t Cr4 = KeReadCr4();
    KdPrint("ke: SSE for user mode on; SMEP %s, SMAP %s, UMIP %s\n", (Cr4 & CR4_SMEP) ? "on" : "off (no CPU support)",
            (Cr4 & CR4_SMAP) ? "on" : "off (no CPU support)", (Cr4 & CR4_UMIP) ? "on" : "off (no CPU support)");
    KiCetPrintStatus();
}

// --- UMIP emulation -------------------------------------------------------------
//
// With CR4.UMIP set, SGDT, SIDT, SLDT, SMSW and STR raise #GP(0) in user
// mode (Intel SDM vol. 3A, "User-Mode Instruction Prevention"). Some old
// programs and protection schemes still run them (for instance to detect a
// virtual machine), so the instruction is emulated with constant, harmless
// results and the program goes on: compatibility is kept, and no kernel
// address is revealed. Only the 64-bit forms are decoded (OnoOS runs 64-bit
// code only): legacy prefixes, REX, ModRM, SIB, displacements and
// RIP-relative operands.

#define UMIP_FAKE_TABLE_BASE  0xFFFFFFFFFFFE0000ULL   // what every program sees
#define UMIP_FAKE_GDT_LIMIT   0x007F
#define UMIP_FAKE_IDT_LIMIT   0x0FFF
#define UMIP_FAKE_MSW         0x0033                  // PE, MP, ET, NE
#define UMIP_FAKE_TR          0x0040

static uint64_t *FrameRegister(KTRAP_FRAME *F, unsigned Index)
{
    switch (Index) {
    case 0: return &F->Rax;  case 1: return &F->Rcx;  case 2: return &F->Rdx;  case 3: return &F->Rbx;
    case 4: return &F->Rsp;  case 5: return &F->Rbp;  case 6: return &F->Rsi;  case 7: return &F->Rdi;
    case 8: return &F->R8;   case 9: return &F->R9;   case 10: return &F->R10; case 11: return &F->R11;
    case 12: return &F->R12; case 13: return &F->R13; case 14: return &F->R14; default: return &F->R15;
    }
}

// Returns true if the #GP at Frame->Rip was a UMIP instruction that is now
// emulated (Rip moved past it).
bool KiEmulateUmip(KTRAP_FRAME *Frame)
{
    if (!KiUmipEnabled || Frame->ErrorCode != 0)
        return false;
    uint8_t Code[15];
    if (!NT_SUCCESS(MmCopyFromUser(Code, (const void *)Frame->Rip, sizeof(Code)))) {
        // The instruction may end close to the end of a mapping: read less.
        if (!NT_SUCCESS(MmCopyFromUser(Code, (const void *)Frame->Rip, 8)))
            return false;
    }
    unsigned i = 0;
    bool OperandSize16 = false;
    uint64_t SegmentBase = 0;
    for (; i < 4; i++) {
        if (Code[i] == 0x66) OperandSize16 = true;
        else if (Code[i] == 0x64) SegmentBase = KeReadMsr(MSR_FS_BASE);
        else if (Code[i] == 0x65) SegmentBase = KeReadMsr(MSR_KERNEL_GS_BASE);   // user GS while in the kernel
        else if (Code[i] == 0x26 || Code[i] == 0x2E || Code[i] == 0x36 || Code[i] == 0x3E || Code[i] == 0xF2 ||
                 Code[i] == 0xF3 || Code[i] == 0x67) continue;
        else break;
    }
    uint8_t Rex = 0;
    if ((Code[i] & 0xF0) == 0x40)
        Rex = Code[i++];
    if (Code[i] != 0x0F)
        return false;
    uint8_t Op = Code[i + 1];
    uint8_t ModRm = Code[i + 2];
    unsigned Mod = ModRm >> 6, Reg = (ModRm >> 3) & 7, Rm = ModRm & 7;
    enum { SGDT, SIDT, SMSW, SLDT, STR } Kind;
    if (Op == 0x01 && Reg == 0 && Mod != 3) Kind = SGDT;
    else if (Op == 0x01 && Reg == 1 && Mod != 3) Kind = SIDT;
    else if (Op == 0x01 && Reg == 4) Kind = SMSW;
    else if (Op == 0x00 && Reg == 0) Kind = SLDT;
    else if (Op == 0x00 && Reg == 1) Kind = STR;
    else return false;
    i += 3;

    uint64_t Value = Kind == SMSW ? UMIP_FAKE_MSW : Kind == STR ? UMIP_FAKE_TR : 0;
    if (Mod == 3) {
        // Register destination: 16 bits with 66h, else zero-extended.
        uint64_t *R = FrameRegister(Frame, Rm | ((Rex & 1) << 3));
        if (OperandSize16)
            *R = (*R & ~0xFFFFULL) | Value;
        else
            *R = Value;
        Frame->Rip += i;
        return true;
    }

    // Memory destination: effective address.
    uint64_t Address = 0;
    if (Rm == 4) {
        uint8_t Sib = Code[i++];
        unsigned Scale = Sib >> 6, Index = ((Sib >> 3) & 7) | ((Rex & 2) << 2), Base = (Sib & 7) | ((Rex & 1) << 3);
        if (Index != 4)
            Address += *FrameRegister(Frame, Index) << Scale;
        if ((Base & 7) == 5 && Mod == 0) {
            int32_t D;
            memcpy(&D, &Code[i], 4);
            i += 4;
            Address += (int64_t)D;
        } else {
            Address += *FrameRegister(Frame, Base);
        }
    } else if (Rm == 5 && Mod == 0) {
        int32_t D;
        memcpy(&D, &Code[i], 4);
        i += 4;
        Address = Frame->Rip + i + (int64_t)D;    // RIP-relative: from the next instruction
    } else {
        Address = *FrameRegister(Frame, Rm | ((Rex & 1) << 3));
    }
    if (Mod == 1) {
        Address += (int64_t)(int8_t)Code[i++];
    } else if (Mod == 2) {
        int32_t D;
        memcpy(&D, &Code[i], 4);
        i += 4;
        Address += (int64_t)D;
    }
    if (i > sizeof(Code))
        return false;
    Address += SegmentBase;

    uint8_t Out[10];
    size_t Length;
    if (Kind == SGDT || Kind == SIDT) {
        uint16_t Limit = Kind == SGDT ? UMIP_FAKE_GDT_LIMIT : UMIP_FAKE_IDT_LIMIT;
        uint64_t Base = UMIP_FAKE_TABLE_BASE;
        memcpy(Out, &Limit, 2);
        memcpy(Out + 2, &Base, 8);
        Length = 10;
    } else {
        uint16_t V = (uint16_t)Value;   // memory forms always store 16 bits
        memcpy(Out, &V, 2);
        Length = 2;
    }
    if (!NT_SUCCESS(MmCopyToUser((void *)Address, Out, Length)))
        return false;   // a bad address: the program gets the access violation as an exception
    Frame->Rip += i;
    return true;
}
