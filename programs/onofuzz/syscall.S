// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Raw system calls for the fuzzer, with any number and any arguments,
// following the ABI of <onoos/syscall.h> (arguments 5+ at RSP+0x28 when the
// SYSCALL instruction runs, as the ntdll stubs leave them).

    .text

// NTSTATUS FuzzSyscall(uint32_t Number, const uint64_t Args[16])
    .globl FuzzSyscall
FuzzSyscall:
    pushq   %rsi
    pushq   %rdi
    subq    $0x88, %rsp             // 0x28 + 12 arguments; RSP stays 16-byte aligned
    movl    %ecx, %eax
    movq    %rdx, %r11
    leaq    32(%rdx), %rsi
    leaq    0x28(%rsp), %rdi
    movl    $12, %ecx
    cld
    rep movsq
    movq    0(%r11), %r10
    movq    8(%r11), %rdx
    movq    16(%r11), %r8
    movq    24(%r11), %r9
    syscall
    addq    $0x88, %rsp
    popq    %rdi
    popq    %rsi
    ret

// uint64_t FuzzContinue(CONTEXT *Context, uint32_t Number, uint32_t Flags)
// Fills Context with the current non-volatile registers, RSP and a return
// address (label 1 below), then calls NtContinue(Context, FALSE) by number.
// Returns the value NtContinue put in RAX (Context->Rax) when the kernel
// resumed at label 1, or NtContinue's error status when it refused. The
// caller may already have put hostile values in the other fields (segments,
// EFlags, debug registers); Flags is passed to the kernel's TestAlert.
// CONTEXT offsets: Rax 0x78, Rbx 0x90, Rsp 0x98, Rbp 0xA0, Rsi 0xA8, Rdi 0xB0,
// R12-R15 0xD8-0xF0, Rip 0xF8.
    .globl FuzzContinue
FuzzContinue:
    pushq   %rbx
    pushq   %rbp
    pushq   %rsi
    pushq   %rdi
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15
    subq    $8, %rsp                // 16-byte alignment
    movq    %rbx, 0x90(%rcx)
    movq    %rsp, 0x98(%rcx)
    movq    %rbp, 0xA0(%rcx)
    movq    %rsi, 0xA8(%rcx)
    movq    %rdi, 0xB0(%rcx)
    movq    %r12, 0xD8(%rcx)
    movq    %r13, 0xE0(%rcx)
    movq    %r14, 0xE8(%rcx)
    movq    %r15, 0xF0(%rcx)
    leaq    1f(%rip), %rax
    movq    %rax, 0xF8(%rcx)
    movl    %edx, %eax              // service number
    movq    %rcx, %r10              // Context
    movl    %r8d, %edx              // TestAlert
    syscall
    // Only reached when NtContinue failed: RAX = its status.
1:
    addq    $8, %rsp
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rdi
    popq    %rsi
    popq    %rbp
    popq    %rbx
    ret

// Code segment selector, RFLAGS and stack segment as seen right now.
    .globl FuzzReadCs
FuzzReadCs:
    movw    %cs, %ax
    movzwl  %ax, %eax
    ret

    .globl FuzzReadSs
FuzzReadSs:
    movw    %ss, %ax
    movzwl  %ax, %eax
    ret

    .globl FuzzReadFlags
FuzzReadFlags:
    pushfq
    popq    %rax
    ret
