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

#define CR0_WP          (1ULL << 16)
#define CR4_PGE         (1ULL << 7)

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
KE_READ_CR(0) KE_WRITE_CR(0)
KE_READ_CR(2)
KE_READ_CR(3) KE_WRITE_CR(3)
KE_READ_CR(4) KE_WRITE_CR(4)

static inline void KeDisableInterrupts(void) { __asm__ volatile("cli" ::: "memory"); }
static inline void KeHalt(void) { __asm__ volatile("hlt"); }
static inline void KeInvalidatePage(uint64_t Va) { __asm__ volatile("invlpg (%0)" : : "r"(Va) : "memory"); }

#endif
