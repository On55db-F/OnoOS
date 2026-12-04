// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Trap and interrupt entry, context switch and the first entry to user mode.
//
// Exception stubs (vectors 0-31) push a dummy error code when the CPU does
// not push one, then the vector number. Interrupt stubs (vectors 32-255) are
// 16 bytes apart starting at KiInterruptStubs. All of them join
// KiTrapCommon, which swaps GS when coming from user mode, saves the general
// registers as a KTRAP_FRAME and calls KiDispatchTrap(frame).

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

// Interrupt stubs for vectors 32-255, 16 bytes each.
    .balign 16
    .globl KiInterruptStubs
KiInterruptStubs:
    .set vec, 32
    .rept 224
    .balign 16
    pushq   $0
    pushq   $vec
    jmp     KiTrapCommon
    .set vec, vec + 1
    .endr

// Stack on entry: vector, error code, RIP, CS, RFLAGS, RSP, SS.
    .globl KiTrapCommon
KiTrapCommon:
    testb   $3, 24(%rsp)              // CS.RPL: from user mode?
    jz      1f
    swapgs
    pushfq                            // SMAP: never inherit RFLAGS.AC from user mode
    andq    $~0x40000, (%rsp)
    popfq
1:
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
    subq    $32, %rsp                 // shadow space; RSP stays 16-byte aligned
    call    KiDispatchTrap
    addq    $32, %rsp

    .globl KiTrapExit
KiTrapExit:                           // RSP = KTRAP_FRAME
    cli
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
    testb   $3, 8(%rsp)               // returning to user mode?
    jz      2f
    swapgs
2:
    iretq

// void KiSwapContext(KTHREAD *Old, KTHREAD *New)
// Saves the callee-saved registers and RFLAGS of Old on its stack, stores
// its RSP in Old->KernelRsp (offset 0x18), and resumes New the same way.
    .globl KiSwapContext
KiSwapContext:
    pushfq
    pushq   %rbp
    pushq   %rbx
    pushq   %rsi
    pushq   %rdi
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15
    movq    %rsp, 0x18(%rcx)
    movq    0x18(%rdx), %rsp
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rdi
    popq    %rsi
    popq    %rbx
    popq    %rbp
    popfq
    ret

// First code run by a new thread: KiSwapContext "returns" here with
// R12 = the KTHREAD. Calls KiThreadMain(Thread), which never returns.
    .globl KiThreadStartup
KiThreadStartup:
    movq    %r12, %rcx
    andq    $-16, %rsp
    subq    $32, %rsp
    call    KiThreadMain
    ud2

// NORETURN void KiEnterUserModeAsm(uint64_t Rip, uint64_t Rsp, uint64_t Arg1)
// Called with interrupts disabled at PASSIVE_LEVEL.
    .globl KiEnterUserModeAsm
KiEnterUserModeAsm:
    pushq   $0x2B                     // SS  = KGDT_R3_DATA | 3
    pushq   %rdx                      // RSP
    pushq   $0x202                    // RFLAGS: IF
    pushq   $0x33                     // CS  = KGDT_R3_CODE | 3
    pushq   %rcx                      // RIP
    movq    %r8, %rcx
    movl    $0x2B, %eax
    movw    %ax, %ds
    movw    %ax, %es
    xorl    %eax, %eax
    xorl    %ebx, %ebx
    xorl    %edx, %edx
    xorl    %esi, %esi
    xorl    %edi, %edi
    xorl    %ebp, %ebp
    xorl    %r8d, %r8d
    xorl    %r9d, %r9d
    xorl    %r10d, %r10d
    xorl    %r11d, %r11d
    xorl    %r12d, %r12d
    xorl    %r13d, %r13d
    xorl    %r14d, %r14d
    xorl    %r15d, %r15d
    swapgs
    iretq

    .section .rdata,"dr"
    .balign 8
    .globl KiTrapTable
KiTrapTable:
    .quad KiTrap0,  KiTrap1,  KiTrap2,  KiTrap3,  KiTrap4,  KiTrap5,  KiTrap6,  KiTrap7
    .quad KiTrap8,  KiTrap9,  KiTrap10, KiTrap11, KiTrap12, KiTrap13, KiTrap14, KiTrap15
    .quad KiTrap16, KiTrap17, KiTrap18, KiTrap19, KiTrap20, KiTrap21, KiTrap22, KiTrap23
    .quad KiTrap24, KiTrap25, KiTrap26, KiTrap27, KiTrap28, KiTrap29, KiTrap30, KiTrap31
