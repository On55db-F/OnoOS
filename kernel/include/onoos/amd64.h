// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// x86-64 CPU helpers. Register and bit definitions come from the Intel 64 and
// IA-32 Architectures Software Developer's Manual and the AMD64 Architecture
// Programmer's Manual.

#ifndef ONOOS_AMD64_H
#define ONOOS_AMD64_H

#include <stdint.h>

#define MSR_EFER        0xC0000080u
#define EFER_SCE        (1ULL << 0)
#define EFER_LME        (1ULL << 8)
#define EFER_LMA        (1ULL << 10)
#define EFER_NXE        (1ULL << 11)

#define MSR_APIC_BASE       0x0000001Bu
#define MSR_PAT             0x00000277u
#define MSR_FS_BASE         0xC0000100u
#define MSR_GS_BASE         0xC0000101u
#define MSR_KERNEL_GS_BASE  0xC0000102u
#define MSR_TSC_AUX         0xC0000103u

#define CR0_MP          (1ULL << 1)
#define CR0_EM          (1ULL << 2)
#define CR0_TS          (1ULL << 3)
#define CR0_NE          (1ULL << 5)
#define CR0_WP          (1ULL << 16)
#define CR4_PGE         (1ULL << 7)
#define CR4_OSFXSR      (1ULL << 9)
#define CR4_OSXMMEXCPT  (1ULL << 10)
#define CR4_SMEP        (1ULL << 20)
#define CR4_SMAP        (1ULL << 21)
#define CR4_UMIP        (1ULL << 11)
#define CR4_CET         (1ULL << 23)   // control-flow enforcement (needs CR0.WP)
#define CR4_OSXSAVE     (1ULL << 18)   // XSAVE/XRSTOR and XGETBV/XSETBV, XCR0 (AVX and later)

// Extended processor state (XSAVE): Intel SDM vol. 1, chapter 13, and AMD
// APM vol. 2, "XSAVE/XRSTOR". XCR0 selects the user state components the
// processor lets software use; IA32_XFD arms a #NM on first use of a
// component (extended feature disable) and IA32_XFD_ERR says which one.
#define XSTATE_X87          (1ULL << 0)
#define XSTATE_SSE          (1ULL << 1)
#define XSTATE_AVX          (1ULL << 2)    // upper halves of YMM0-15
#define XSTATE_OPMASK       (1ULL << 5)    // AVX-512 k0-k7
#define XSTATE_ZMM_HI256    (1ULL << 6)    // upper halves of ZMM0-15
#define XSTATE_HI16_ZMM     (1ULL << 7)    // ZMM16-31
#define XSTATE_TILECFG      (1ULL << 17)   // AMX tile configuration
#define XSTATE_TILEDATA     (1ULL << 18)   // AMX tiles (8 KiB)
#define XSTATE_AVX512       (XSTATE_OPMASK | XSTATE_ZMM_HI256 | XSTATE_HI16_ZMM)
#define XSTATE_AMX          (XSTATE_TILECFG | XSTATE_TILEDATA)
#define MSR_XFD             0x000001C4u
#define MSR_XFD_ERR         0x000001C5u

// Control-flow enforcement technology (CET): Intel SDM vol. 1, chapter 17,
// and vol. 3A, "Control-flow Enforcement Technology". U_CET / S_CET hold the
// user / supervisor controls; PLn_SSP the shadow stack pointer that a
// transition to privilege level n loads (PL3_SSP: the user SSP while the
// processor is in the kernel).
#define MSR_U_CET           0x000006A0u
#define MSR_S_CET           0x000006A2u
#define MSR_PL0_SSP         0x000006A4u
#define MSR_PL3_SSP         0x000006A7u
#define CET_SH_STK_EN       (1ULL << 0)    // shadow stack
#define CET_WR_SHSTK_EN     (1ULL << 1)    // WRSS allowed (never set by OnoOS)
#define CET_ENDBR_EN        (1ULL << 2)    // indirect branch tracking
#define CET_NO_TRACK_EN     (1ULL << 4)    // honour the NOTRACK prefix (never set by OnoOS)
// CPUID.(EAX=7,ECX=0)
#define CPUID7_ECX_CET_SS   (1u << 7)
#define CPUID7_EDX_CET_IBT  (1u << 20)
// #CP error codes
#define CP_NEAR_RET         1
#define CP_FAR_RET_IRET     2
#define CP_ENDBRANCH        3
#define CP_RSTORSSP         4
#define CP_SETSSBSY         5

#define RFLAGS_IF       (1ULL << 9)
#define RFLAGS_AC       (1ULL << 18)

static inline void KeOutByte(uint16_t Port, uint8_t Value)
{
    __asm__ volatile("outb %0, %1" : : "a"(Value), "Nd"(Port));
}

static inline uint8_t KeInByte(uint16_t Port)
{
    uint8_t Value;
    __asm__ volatile("inb %1, %0" : "=a"(Value) : "Nd"(Port));
    return Value;
}

static inline uint64_t KeReadMsr(uint32_t Msr)
{
    uint32_t Lo, Hi;
    __asm__ volatile("rdmsr" : "=a"(Lo), "=d"(Hi) : "c"(Msr));
    return ((uint64_t)Hi << 32) | Lo;
}

static inline void KeWriteMsr(uint32_t Msr, uint64_t Value)
{
    __asm__ volatile("wrmsr" : : "c"(Msr), "a"((uint32_t)Value), "d"((uint32_t)(Value >> 32)));
}

static inline void KeCpuid(uint32_t Leaf, uint32_t Sub, uint32_t Regs[4])
{
    __asm__ volatile("cpuid"
                     : "=a"(Regs[0]), "=b"(Regs[1]), "=c"(Regs[2]), "=d"(Regs[3])
                     : "a"(Leaf), "c"(Sub));
}

#define KE_READ_CR(n)                                                   \
    static inline uint64_t KeReadCr##n(void)                            \
    {                                                                   \
        uint64_t Value;                                                 \
        __asm__ volatile("mov %%cr" #n ", %0" : "=r"(Value));           \
        return Value;                                                   \
    }
#define KE_WRITE_CR(n)                                                  \
    static inline void KeWriteCr##n(uint64_t Value)                     \
    {                                                                   \
        __asm__ volatile("mov %0, %%cr" #n : : "r"(Value) : "memory");  \
    }
KE_READ_CR(0)
KE_READ_CR(2)
KE_READ_CR(3) KE_WRITE_CR(3)
KE_READ_CR(4)

// Control register bits pinned once set at boot (ke/amd64/cpu.c): CR0.WP,
// CR4.SMEP, SMAP and UMIP. Writes through these helpers always keep them,
// so code that only reaches KeWriteCr0/KeWriteCr4 (a corrupted call, a
// gadget chain through them) cannot turn the protections off.
extern uint64_t KiCr0Pinned, KiCr4Pinned;

static inline void KeWriteCr0(uint64_t Value)
{
    Value |= KiCr0Pinned;
    __asm__ volatile("mov %0, %%cr0" : : "r"(Value) : "memory");
}

static inline void KeWriteCr4(uint64_t Value)
{
    Value |= KiCr4Pinned;
    __asm__ volatile("mov %0, %%cr4" : : "r"(Value) : "memory");
}

static inline uint64_t KeReadTsc(void)
{
    uint32_t Lo, Hi;
    __asm__ volatile("rdtsc" : "=a"(Lo), "=d"(Hi));
    return ((uint64_t)Hi << 32) | Lo;
}

static inline void KePause(void) { __asm__ volatile("pause" ::: "memory"); }

static inline void KeDisableInterrupts(void) { __asm__ volatile("cli" ::: "memory"); }
static inline void KeHalt(void) { __asm__ volatile("hlt"); }
static inline void KeInvalidatePage(uint64_t Va) { __asm__ volatile("invlpg (%0)" : : "r"(Va) : "memory"); }

#endif
