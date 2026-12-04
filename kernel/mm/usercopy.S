// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fault-safe access to user memory. RFLAGS.AC is set for the duration of the
// copy (SMAP allows supervisor access to user pages only then; setting AC
// through POPFQ works on every x86-64 CPU, unlike STAC). If the single
// access instruction faults and the page fault cannot be resolved, the trap
// handler resumes at MiUserAccessFault, which returns STATUS_ACCESS_VIOLATION.
// Both routines share the same stack layout so they share the fault exit.

    .text

// NTSTATUS MiCopyUser(void *Dest, const void *Src, size_t Length)
    .globl MiCopyUser
MiCopyUser:
    pushq   %rdi
    pushq   %rsi
    pushfq
    pushfq
    orq     $0x40000, (%rsp)
    popfq
    movq    %rcx, %rdi
    movq    %rdx, %rsi
    movq    %r8, %rcx
    .globl MiCopyUserInsn
MiCopyUserInsn:
    rep movsb
    popfq
    popq    %rsi
    popq    %rdi
    xorl    %eax, %eax
    ret

// NTSTATUS MiZeroUser(void *Dest, size_t Length)
    .globl MiZeroUser
MiZeroUser:
    pushq   %rdi
    pushq   %rsi
    pushfq
    pushfq
    orq     $0x40000, (%rsp)
    popfq
    movq    %rcx, %rdi
    movq    %rdx, %rcx
    xorl    %eax, %eax
    .globl MiZeroUserInsn
MiZeroUserInsn:
    rep stosb
    popfq
    popq    %rsi
    popq    %rdi
    xorl    %eax, %eax
    ret

    .globl MiUserAccessFault
MiUserAccessFault:
    popfq
    popq    %rsi
    popq    %rdi
    movl    $0xC0000005, %eax
    ret
