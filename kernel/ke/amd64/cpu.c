// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Processor initialisation for the boot processor: required CPU features,
// NX enable, write protection, SSE for user mode, SMEP/SMAP, GDT + TSS, the
// IDT (exceptions and interrupt vectors) and the processor control region
// (KPCR) reached through GS.

#include <onoos/ke.h>
#include <onoos/amd64.h>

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

__attribute__((aligned(16))) uint8_t KiBootStack[0x10000];
static __attribute__((aligned(16))) uint8_t KiIstStacks[3][IST_STACK_SIZE];

static __attribute__((aligned(16))) uint64_t KiGdt[10];
static __attribute__((aligned(16))) KTSS64 KiTss;
static __attribute__((aligned(16))) KIDT_ENTRY KiIdt[256];

static KPCR KiBootPcr;
bool KiSmapEnabled;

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

static void InitializeGdt(void)
{
    KiGdt[0] = 0;
    KiGdt[1] = 0;
    KiGdt[KGDT_R0_CODE / 8]   = 0x00209A0000000000ULL;  // P, DPL0, code, L
    KiGdt[KGDT_R0_DATA / 8]   = 0x0000920000000000ULL;  // P, DPL0, data, writable
    KiGdt[KGDT_R3_CMCODE / 8] = 0;                      // future 32-bit compat code
    KiGdt[KGDT_R3_DATA / 8]   = 0x0000F20000000000ULL;  // P, DPL3, data, writable
    KiGdt[KGDT_R3_CODE / 8]   = 0x0020FA0000000000ULL;  // P, DPL3, code, L
    KiGdt[7] = 0;

    KiTss.Ist[IST_DOUBLE_FAULT - 1] = (uint64_t)(KiIstStacks[0] + IST_STACK_SIZE);
    KiTss.Ist[IST_NMI - 1] = (uint64_t)(KiIstStacks[1] + IST_STACK_SIZE);
    KiTss.Ist[IST_MACHINE_CHECK - 1] = (uint64_t)(KiIstStacks[2] + IST_STACK_SIZE);
    KiTss.IoMapBase = sizeof(KTSS64);   // no I/O permission bitmap

    uint64_t Base = (uint64_t)&KiTss;
    uint64_t Limit = sizeof(KTSS64) - 1;
    KiGdt[KGDT_TSS / 8] = (Limit & 0xFFFF) |
                          ((Base & 0xFFFFFF) << 16) |
                          (0x89ULL << 40) |              // present, 64-bit available TSS
                          (((Limit >> 16) & 0xF) << 48) |
                          (((Base >> 24) & 0xFF) << 56);
    KiGdt[KGDT_TSS / 8 + 1] = Base >> 32;

    KDESCRIPTOR Gdtr = { sizeof(KiGdt) - 1, (uint64_t)KiGdt };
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
    KDESCRIPTOR Idtr = { sizeof(KiIdt) - 1, (uint64_t)KiIdt };
    __asm__ volatile("lidt %0" : : "m"(Idtr) : "memory");
}

// Kernel stack used on the next entry from user mode (TSS.Rsp0, and
// KPCR.KernelRsp for the SYSCALL entry).
void KiSetKernelStack(uint64_t InitialStack)
{
    KiTss.Rsp[0] = InitialStack;
    KeGetPcr()->KernelRsp = InitialStack;
}

// GS points to the KPCR in kernel mode. KERNEL_GS_BASE holds the user GS
// base (the TEB) and is exchanged by SWAPGS on every user/kernel transition.
void KiInitializePcr(void)
{
    KPCR *Pcr = &KiBootPcr;
    memset(Pcr, 0, sizeof(*Pcr));
    Pcr->Self = Pcr;
    Pcr->Number = 0;
    Pcr->Tss = &KiTss;
    InitializeListHead(&Pcr->DpcListHead);
    KeWriteMsr(MSR_GS_BASE, (uint64_t)Pcr);
    KeWriteMsr(MSR_KERNEL_GS_BASE, 0);
    KeWriteMsr(MSR_FS_BASE, 0);
    KiSetKernelStack((uint64_t)(KiBootStack + sizeof(KiBootStack)));
}

static void EnableFeatures(void)
{
    // x87/SSE for user mode (x64 code always uses SSE). The kernel itself is
    // built without SSE; the user state is saved with FXSAVE on thread switch.
    uint64_t Cr0 = KeReadCr0();
    Cr0 = (Cr0 | CR0_MP | CR0_NE | CR0_WP) & ~(CR0_EM | CR0_TS);
    KeWriteCr0(Cr0);
    uint64_t Cr4 = KeReadCr4() | CR4_OSFXSR | CR4_OSXMMEXCPT;
    __asm__ volatile("fninit");

    uint32_t R[4];
    KeCpuid(0, 0, R);
    if (R[0] >= 7) {
        KeCpuid(7, 0, R);
        if (R[1] & (1u << 7))
            Cr4 |= CR4_SMEP;          // never execute user pages in ring 0
        if (R[1] & (1u << 20)) {
            Cr4 |= CR4_SMAP;          // never touch user pages in ring 0 outside MmCopy*
            KiSmapEnabled = true;
        }
    }
    KeWriteCr4(Cr4);
}

void KeInitializeProcessor(void)
{
    CheckProcessorFeatures();

    KeWriteMsr(MSR_EFER, KeReadMsr(MSR_EFER) | EFER_NXE);
    EnableFeatures();

    InitializeGdt();
    InitializeIdt();
    KiInitializePcr();

    uint64_t Cr4 = KeReadCr4();
    KdPrint("ke: SSE for user mode on; SMEP %s, SMAP %s\n", (Cr4 & CR4_SMEP) ? "on" : "off (no CPU support)",
            (Cr4 & CR4_SMAP) ? "on" : "off (no CPU support)");
}
