// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// SYSCALL entry point (IA32_LSTAR). See <onoos/syscall.h> for the ABI.
//
// On entry (Intel SDM vol. 2, SYSCALL): RCX = user RIP, R11 = user RFLAGS,
// CS/SS = kernel selectors from IA32_STAR, RFLAGS masked by IA32_FMASK (IF,
// TF, DF, AC and NT clear), RSP still the user stack, GS still the user GS.
//
// The entry builds a KTRAP_FRAME on the thread's kernel stack, in the same
// layout as the exception stubs of trap.S, so that the dispatcher, the
// debugger and (later) user APC and exception delivery can treat both alike.
// Vector = KI_SYSCALL_VECTOR marks a system-call frame.
//
// Return: SYSRET when the return address is canonical and below the user
// limit (the usual case), otherwise IRETQ, because SYSRET with a
// non-canonical RCX faults in ring 0 on the user stack on Intel CPUs. A
// frame whose ErrorCode is KI_FRAME_FULL_RESTORE (set by NtContinue) also
// returns with IRETQ, which restores RCX and R11 too.

#define KPCR_KERNEL_RSP   0x10
#define KPCR_USER_RSP     0x18
#define KGDT_R3_DATA      0x28
#define KGDT_R3_CODE      0x30
#define KI_SYSCALL_VECTOR 0x1FF
#define MM_USER_RIP_LIMIT 0x00007FFFFFFFF000

    .text
    .globl KiSystemCall64
    .p2align 4
KiSystemCall64:
    endbr64                             // SYSCALL is an indirect branch for CET (ke/amd64/cet.c)
    swapgs
    movq    %rsp, %gs:KPCR_USER_RSP
    movq    %gs:KPCR_KERNEL_RSP, %rsp

    // Hardware part of the frame, as an interrupt from ring 3 would push it.
    pushq   $(KGDT_R3_DATA | 3)         // SegSs
    pushq   %gs:KPCR_USER_RSP           // Rsp
    pushq   %r11                        // RFlags
    pushq   $(KGDT_R3_CODE | 3)         // SegCs
    pushq   %rcx                        // Rip
    pushq   $0                          // ErrorCode
    pushq   $KI_SYSCALL_VECTOR          // Vector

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

    sti                                 // system services run with interrupts on
    movq    %rsp, %rcx                  // KTRAP_FRAME *
    subq    $32, %rsp                   // home area; RSP stays 16-byte aligned at the call
    call    KiSystemServiceDispatch     // result in Frame->Rax
    addq    $32, %rsp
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
    cmpq    $0, 8(%rsp)                 // ErrorCode != 0: full restore (NtContinue)
    leaq    16(%rsp), %rsp              // Vector, ErrorCode (LEA keeps the flags)
    jne     1f

    // RSP -> Rip, SegCs, RFlags, Rsp, SegSs. The dispatcher may have changed
    // the frame (e.g. to start a thread elsewhere): validate before SYSRET.
    movq    (%rsp), %rcx
    movq    $MM_USER_RIP_LIMIT, %r11
    cmpq    %r11, %rcx
    jae     1f
    cmpq    $(KGDT_R3_CODE | 3), 8(%rsp)
    jne     1f
    movq    16(%rsp), %r11              // RFLAGS for SYSRET
    movq    24(%rsp), %rsp              // user stack
    swapgs
    sysretq

1:  swapgs
    iretq
