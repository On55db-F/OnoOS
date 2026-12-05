// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Control-flow guard for the kernel's indirect calls (see ke/guard.c and
// docs/HARDENING.md).
//
// The kernel is compiled with Clang's -cfguard: every indirect call or jump
// in C goes through __guard_dispatch_icall_fptr with the target in RAX and
// the arguments still in RCX, RDX, R8, R9 and on the stack. KiGuardDispatch
// checks the target against a bitmap of the kernel's valid call targets
// (built by the linker's /guard:cf function table) and jumps to it. Targets
// outside the kernel image take the slow path in C (driver images). An
// invalid target stops the system: KERNEL_SECURITY_CHECK_FAILURE, type 10.
//
// Only RAX, R10, R11 and the flags may change on the fast path: the
// arguments must reach the target untouched.

    .text

// Fields of KiGuardState (ke/guard.c).
#define GUARD_BITMAP      0
#define GUARD_IMAGE_BASE  8
#define GUARD_IMAGE_SIZE  16

    .globl KiGuardDispatch
    .p2align 4
KiGuardDispatch:
    endbr64                             // reached by indirect calls (CET IBT)
    movq    KiGuardState+GUARD_BITMAP(%rip), %r11
    testq   %r11, %r11
    jz      1f                          // early boot: the bitmap does not exist yet
    movq    %rax, %r10
    subq    KiGuardState+GUARD_IMAGE_BASE(%rip), %r10
    cmpq    KiGuardState+GUARD_IMAGE_SIZE(%rip), %r10
    jae     2f                          // not in the kernel image
    movq    %r10, %rax                  // byte offset -> bit in the bitmap
    shrq    $3, %rax
    movzbl  (%r11,%rax), %r11d
    movl    %r10d, %eax
    andl    $7, %eax
    btl     %eax, %r11d
    jnc     2f
    movq    %r10, %rax                  // back to the target
    addq    KiGuardState+GUARD_IMAGE_BASE(%rip), %rax
1:  jmp     *%rax
2:  // Slow path. R10 holds the target's offset from the kernel base:
    // rebuild the target, keep the argument registers, ask the C code.
    movq    %r10, %rax
    addq    KiGuardState+GUARD_IMAGE_BASE(%rip), %rax
    pushq   %rcx
    pushq   %rdx
    pushq   %r8
    pushq   %r9
    pushq   %rax
    subq    $32, %rsp                   // shadow space; RSP is 16-byte aligned here
    movq    %rax, %rcx
    call    KiGuardCheckTarget          // returns where to jump, or stops the system
    addq    $32, %rsp
    addq    $8, %rsp                    // the saved target
    popq    %r9
    popq    %r8
    popq    %rdx
    popq    %rcx
    jmp     *%rax

// Check mode (__guard_check_icall_fptr): target in RCX, returns if valid.
// Clang uses the dispatch mode on x86-64; this is for other compilers'
// objects. Keeps every argument register.
    .globl KiGuardCheck
    .p2align 4
KiGuardCheck:
    endbr64                             // reached by indirect calls (CET IBT)
    pushq   %rax
    pushq   %rcx
    pushq   %rdx
    pushq   %r8
    pushq   %r9
    pushq   %r10
    pushq   %r11
    subq    $32, %rsp
    call    KiGuardCheckTarget          // RCX = target
    addq    $32, %rsp
    popq    %r11
    popq    %r10
    popq    %r9
    popq    %r8
    popq    %rdx
    popq    %rcx
    popq    %rax
    ret

// void KiCallUnchecked(void *Target): a call the compiler does not see as
// indirect, for the self-tests that must fault on NX or unmapped pages.
    .globl KiCallUnchecked
    .p2align 4
KiCallUnchecked:
    endbr64                             // reached by indirect calls (CET IBT)
    jmp     *%rcx

// The guard's function pointers: read-only, set at link time.
    .section .rdata,"dr"
    .p2align 3
    .globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr:
    .quad   KiGuardDispatch
    .globl __guard_check_icall_fptr
__guard_check_icall_fptr:
    .quad   KiGuardCheck

// Load configuration of the kernel image (PE/COFF specification). The
// linker fills the guard table fields from __guard_* (with /guard:cf).
    .globl _load_config_used
    .p2align 3
_load_config_used:
    .long   0x148                       // Size
    .fill   0x54, 1, 0                  // up to SecurityCookie
    .quad   __security_cookie           // 0x58 SecurityCookie
    .quad   0, 0                        // 0x60 SEHandlerTable, SEHandlerCount
    .quad   __guard_check_icall_fptr    // 0x70 GuardCFCheckFunctionPointer
    .quad   __guard_dispatch_icall_fptr // 0x78 GuardCFDispatchFunctionPointer
    .quad   __guard_fids_table          // 0x80 GuardCFFunctionTable
    .quad   __guard_fids_count          // 0x88 GuardCFFunctionCount
    .long   __guard_flags               // 0x90 GuardFlags
    .fill   12, 1, 0                    // 0x94 CodeIntegrity
    .quad   __guard_iat_table           // 0xA0 GuardAddressTakenIatEntryTable
    .quad   __guard_iat_count           // 0xA8 GuardAddressTakenIatEntryCount
    .quad   __guard_longjmp_table       // 0xB0 GuardLongJumpTargetTable
    .quad   __guard_longjmp_count       // 0xB8 GuardLongJumpTargetCount
    .fill   0x148 - 0xC0, 1, 0
