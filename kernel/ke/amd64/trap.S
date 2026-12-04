// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// CPU exception entry stubs (vectors 0-31). Each stub pushes a dummy error
// code when the CPU does not push one, then the vector number, and jumps to
// the common path, which saves the general registers into a KTRAP_FRAME and
// calls KiDispatchTrap(frame).

    .text

.macro TRAP_NOERR vec
    .globl KiTrap\vec
KiTrap\vec:
    pushq   $0
    pushq   $\vec
    jmp     KiTrapCommon
.endm

.macro TRAP_ERR vec
    .globl KiTrap\vec
KiTrap\vec:
    pushq   $\vec
    jmp     KiTrapCommon
.endm

TRAP_NOERR 0
TRAP_NOERR 1
TRAP_NOERR 2
TRAP_NOERR 3
TRAP_NOERR 4
TRAP_NOERR 5
TRAP_NOERR 6
TRAP_NOERR 7
TRAP_ERR   8
TRAP_NOERR 9
TRAP_ERR   10
TRAP_ERR   11
TRAP_ERR   12
TRAP_ERR   13
TRAP_ERR   14
TRAP_NOERR 15
TRAP_NOERR 16
TRAP_ERR   17
TRAP_NOERR 18
TRAP_NOERR 19
TRAP_NOERR 20
TRAP_ERR   21
TRAP_NOERR 22
TRAP_NOERR 23
TRAP_NOERR 24
TRAP_NOERR 25
TRAP_NOERR 26
TRAP_NOERR 27
TRAP_NOERR 28
TRAP_ERR   29
TRAP_ERR   30
TRAP_NOERR 31

KiTrapCommon:
    pushq   %rax
    pushq   %rbx
    pushq   %rcx
    pushq   %rdx
    pushq   %rsi
    pushq   %rdi
    pushq   %rbp
    pushq   %r8
    pushq   %r9
    pushq   %r10
    pushq   %r11
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15
    cld
    movq    %rsp, %rcx                // KTRAP_FRAME *
    subq    $40, %rsp                 // shadow space + keep RSP 16-byte aligned
    call    KiDispatchTrap
    addq    $40, %rsp
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %r11
    popq    %r10
    popq    %r9
    popq    %r8
    popq    %rbp
    popq    %rdi
    popq    %rsi
    popq    %rdx
    popq    %rcx
    popq    %rbx
    popq    %rax
    addq    $16, %rsp                 // vector + error code
    iretq

    .section .rdata,"dr"
    .balign 8
    .globl KiTrapTable
KiTrapTable:
    .quad KiTrap0,  KiTrap1,  KiTrap2,  KiTrap3,  KiTrap4,  KiTrap5,  KiTrap6,  KiTrap7
    .quad KiTrap8,  KiTrap9,  KiTrap10, KiTrap11, KiTrap12, KiTrap13, KiTrap14, KiTrap15
    .quad KiTrap16, KiTrap17, KiTrap18, KiTrap19, KiTrap20, KiTrap21, KiTrap22, KiTrap23
    .quad KiTrap24, KiTrap25, KiTrap26, KiTrap27, KiTrap28, KiTrap29, KiTrap30, KiTrap31
