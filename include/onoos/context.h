// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// x64 thread context record (CONTEXT), shared by the kernel and ntdll. The
// layout is the documented one of the CONTEXT structure for x64 processors
// (Microsoft Learn, "CONTEXT structure (winnt.h)"), so that programs that
// look at a context record find the registers where they expect them.

#ifndef ONOOS_CONTEXT_H
#define ONOOS_CONTEXT_H

#include <stdint.h>

#define CONTEXT_AMD64            0x00100000u
#define CONTEXT_CONTROL          (CONTEXT_AMD64 | 0x01u)   // RIP, RSP, RFLAGS, CS, SS
#define CONTEXT_INTEGER          (CONTEXT_AMD64 | 0x02u)   // general registers
#define CONTEXT_SEGMENTS         (CONTEXT_AMD64 | 0x04u)
#define CONTEXT_FLOATING_POINT   (CONTEXT_AMD64 | 0x08u)   // x87, SSE (FltSave, MxCsr)
#define CONTEXT_DEBUG_REGISTERS  (CONTEXT_AMD64 | 0x10u)
#define CONTEXT_FULL             (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)
#define CONTEXT_ALL              (CONTEXT_FULL | CONTEXT_SEGMENTS | CONTEXT_DEBUG_REGISTERS)

typedef struct __attribute__((aligned(16))) _M128A {
    uint64_t Low;
    int64_t High;
} M128A;

// FXSAVE image (512 bytes).
typedef struct __attribute__((aligned(16))) _XSAVE_FORMAT {
    uint16_t ControlWord;
    uint16_t StatusWord;
    uint8_t TagWord;
    uint8_t Reserved1;
    uint16_t ErrorOpcode;
    uint32_t ErrorOffset;
    uint16_t ErrorSelector;
    uint16_t Reserved2;
    uint32_t DataOffset;
    uint16_t DataSelector;
    uint16_t Reserved3;
    uint32_t MxCsr;
    uint32_t MxCsr_Mask;
    M128A FloatRegisters[8];
    M128A XmmRegisters[16];
    uint8_t Reserved4[96];
} XSAVE_FORMAT, XMM_SAVE_AREA32;

typedef struct __attribute__((aligned(16))) _CONTEXT {
    uint64_t P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    uint32_t ContextFlags;
    uint32_t MxCsr;
    uint16_t SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    uint32_t EFlags;
    uint64_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    uint64_t Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    uint64_t R8, R9, R10, R11, R12, R13, R14, R15;
    uint64_t Rip;
    XMM_SAVE_AREA32 FltSave;
    M128A VectorRegister[26];
    uint64_t VectorControl;
    uint64_t DebugControl;
    uint64_t LastBranchToRip;
    uint64_t LastBranchFromRip;
    uint64_t LastExceptionToRip;
    uint64_t LastExceptionFromRip;
} CONTEXT;

_Static_assert(sizeof(XMM_SAVE_AREA32) == 512, "FXSAVE image is 512 bytes");
_Static_assert(__builtin_offsetof(CONTEXT, ContextFlags) == 0x30, "documented x64 CONTEXT layout");
_Static_assert(__builtin_offsetof(CONTEXT, Rax) == 0x78, "documented x64 CONTEXT layout");
_Static_assert(__builtin_offsetof(CONTEXT, Rip) == 0xF8, "documented x64 CONTEXT layout");
_Static_assert(__builtin_offsetof(CONTEXT, FltSave) == 0x100, "documented x64 CONTEXT layout");
_Static_assert(sizeof(CONTEXT) == 0x4D0, "documented x64 CONTEXT size");

#endif
