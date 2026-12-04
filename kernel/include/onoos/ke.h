// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel core (Ke) internal definitions for x86-64.

#ifndef ONOOS_KE_H
#define ONOOS_KE_H

#include <onoos/kernel.h>

// Segment selectors. The layout matches the documented selector values that
// existing x86-64 Windows software expects (user CS = 0x33, user SS = 0x2B).
#define KGDT_R0_CODE    0x10
#define KGDT_R0_DATA    0x18
#define KGDT_R3_CMCODE  0x20   // reserved for a future WoW64-like layer (null for now)
#define KGDT_R3_DATA    0x28
#define KGDT_R3_CODE    0x30
#define KGDT_TSS        0x40

// Register state saved by the exception stubs (lowest address first).
typedef struct {
    uint64_t R15, R14, R13, R12, R11, R10, R9, R8;
    uint64_t Rbp, Rdi, Rsi, Rdx, Rcx, Rbx, Rax;
    uint64_t Vector;
    uint64_t ErrorCode;
    // Pushed by the CPU.
    uint64_t Rip, SegCs, RFlags, Rsp, SegSs;
} KTRAP_FRAME;

// Boot self-test support: while armed, a page fault raised by an indirect
// call is recovered by "returning" from the faulting call. Used to prove that
// NX is enforced.
typedef struct {
    volatile bool Armed;
    volatile bool Faulted;
    volatile uint64_t ErrorCode;
    volatile uint64_t Address;
} KI_FAULT_PROBE;

extern KI_FAULT_PROBE KiFaultProbe;

#endif
