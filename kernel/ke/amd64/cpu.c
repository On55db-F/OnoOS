// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Processor initialisation for the boot processor: required CPU features,
// NX enable, write protection, GDT + TSS and the exception IDT.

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

extern const uint64_t KiTrapTable[32];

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
    KDESCRIPTOR Idtr = { sizeof(KiIdt) - 1, (uint64_t)KiIdt };
    __asm__ volatile("lidt %0" : : "m"(Idtr) : "memory");
}

void KeInitializeProcessor(void)
{
    CheckProcessorFeatures();

    KeWriteMsr(MSR_EFER, KeReadMsr(MSR_EFER) | EFER_NXE);
    KeWriteCr0(KeReadCr0() | CR0_WP);   // honour read-only pages in ring 0

    InitializeGdt();
    InitializeIdt();
}
