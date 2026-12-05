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
//
// Every IDT entry starts with ENDBR64: with CET indirect branch tracking on
// in kernel mode (ke/amd64/cet.c), interrupt and exception delivery expects
// one there. On processors without CET it is a NOP.

    .text

.macro TRAP_NOERR vec
    .globl KiTrap\vec
KiTrap\vec:
    endbr64
    pushq   $0
    pushq   $\vec
    jmp     KiTrapCommon
.endm

.macro TRAP_ERR vec
    .globl KiTrap\vec
KiTrap\vec:
    endbr64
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

// Interrupt stubs for vectors 32-255, 16 bytes each: ENDBR64 (4 bytes),
// PUSH imm8 (2), PUSH imm8 or imm32 (5 at most), JMP rel32 (5). The
// assembler stops if a stub grows past 16 bytes (the IDT is built with a 16-byte stride).
    .balign 16
    .globl KiInterruptStubs
KiInterruptStubs:
    .set vec, 32
    .rept 224
    .balign 16
1:  endbr64
    pushq   $0
    pushq   $vec
    .byte   0xE9                      // JMP rel32 to KiTrapCommon, never relaxed
    .long   KiTrapCommon - (. + 4)
    .if (. - 1b) > 16
    .error "interrupt stub longer than 16 bytes"
    .endif
    .set vec, vec + 1
    .endr

// Stack on entry: vector, error code, RIP, CS, RFLAGS, RSP, SS.
    .globl KiTrapCommon
KiTrapCommon:
    testb   $3, 24(%rsp)              // CS.RPL: from user mode?
    jz      3f
    swapgs
    lfence                            // no speculative GS-relative load with the wrong base (Spectre v1, SWAPGS)
    jmp     1f
3:  // From kernel mode. NMI, #DF and #MC can arrive between the SWAPGS and
    // the stack switch of the SYSCALL entry, or between the SWAPGS and the
    // SYSRET/IRETQ of an exit: CS is the kernel's but GS still holds the
    // user base, which user mode controls. Ask the MSR instead of trusting
    // CS, and mark the frame (error code bit 63: these three vectors have
    // none, or always 0) so that the exit swaps back.
    cmpq    $2, (%rsp)
    je      4f
    cmpq    $8, (%rsp)
    je      4f
    cmpq    $18, (%rsp)
    je      4f
    lfence
    jmp     1f
4:  pushq   %rax
    pushq   %rcx
    pushq   %rdx
    movl    $0xC0000101, %ecx         // IA32_GS_BASE
    rdmsr
    testl   %edx, %edx                // upper half (kernel address): already right
    js      5f
    swapgs
    btsq    $63, 32(%rsp)             // the frame's error code
5:  popq    %rdx
    popq    %rcx
    popq    %rax
    lfence
1:  // SMAP: never inherit RFLAGS.AC, neither from user mode nor from a
    // kernel user-memory copy that was interrupted (its AC comes back with
    // the IRETQ). IF is 0 here, so POPFQ keeps interrupts off.
    pushfq
    andq    $~0x40000, (%rsp)
    popfq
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
    btq     $63, 8(%rsp)              // entered with the user GS in kernel mode (see KiTrapCommon)
    jc      3f
    addq    $16, %rsp                 // vector + error code
    testb   $3, 8(%rsp)               // returning to user mode?
    jz      2f
    swapgs
2:
    iretq
3:  addq    $16, %rsp
    swapgs                            // give back the user GS the interrupted code had
    iretq

// void KiSwapContext(KTHREAD *Old, KTHREAD *New)
// Saves the callee-saved registers and RFLAGS of Old on its stack, stores
// its RSP in Old->KernelRsp (offset 0x18), and resumes New the same way.
    .globl KiSwapContext
KiSwapContext:
    endbr64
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
    endbr64                           // address taken: in the guard function table
    movq    %r12, %rcx
    andq    $-16, %rsp
    subq    $32, %rsp
    call    KiThreadMain
    ud2

// NORETURN void KiEnterUserModeAsm(uint64_t Rip, uint64_t Rsp, uint64_t Arg1)
// Called with interrupts disabled at PASSIVE_LEVEL.
    .globl KiEnterUserModeAsm
KiEnterUserModeAsm:
    endbr64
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
