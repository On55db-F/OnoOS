// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Start-up trampoline of the application processors.
//
// A STARTUP IPI starts a processor in real mode at CS:IP = (page << 8):0000
// (Intel SDM vol. 3, 9.4 "Multiple-Processor (MP) Initialization"). The
// boot processor copies the code between KiApTrampolineStart and
// KiApTrampolineEnd to a 4 KiB page below 1 MiB and fills the data block
// (KiApTrampolineData) with physical addresses before each start. The code
// goes real mode -> 32-bit protected mode -> long mode (SDM vol. 3, 10.8.5
// "Initializing IA-32e Mode") with a temporary PML4 that maps this page at
// its physical address and shares the kernel half of the kernel's PML4, then
// calls Entry(Argument) on Stack at the kernel's virtual addresses.

#define DATA_CR3        0x00    // physical address of the temporary PML4 (< 4 GiB)
#define DATA_ENTRY      0x08    // kernel virtual address of the C entry point
#define DATA_STACK      0x10    // initial RSP (kernel virtual)
#define DATA_ARGUMENT   0x18    // RCX for the entry point
#define DATA_GDTR       0x20    // limit (2 bytes) + base (4 bytes), patched
#define DATA_PM_JUMP    0x28    // far pointer to the 32-bit code, patched
#define DATA_LM_JUMP    0x30    // far pointer to the 64-bit code, patched
#define DATA_GDT        0x38    // temporary GDT (4 descriptors)

#define SEL_CODE32      0x08
#define SEL_DATA32      0x10
#define SEL_CODE64      0x18

    .text
    .p2align 4
    .globl KiApTrampolineStart
KiApTrampolineStart:
    .code16
    cli
    cld
    movw    %cs, %ax
    movw    %ax, %ds
    movzwl  %ax, %ebx
    shll    $4, %ebx                            // EBX = physical base of the page
    lgdtl   (KiApTrampolineData - KiApTrampolineStart + DATA_GDTR)
    movl    %cr0, %eax
    orl     $1, %eax                            // CR0.PE
    movl    %eax, %cr0
    ljmpl   *(KiApTrampolineData - KiApTrampolineStart + DATA_PM_JUMP)

    .code32
    .globl KiApTrampolineProtected
KiApTrampolineProtected:
    movw    $SEL_DATA32, %ax
    movw    %ax, %ds
    movw    %ax, %es
    movw    %ax, %ss
    leal    (KiApTrampolineData - KiApTrampolineStart)(%ebx), %esi
    movl    %cr4, %eax
    orl     $0x20, %eax                         // CR4.PAE
    movl    %eax, %cr4
    movl    DATA_CR3(%esi), %eax
    movl    %eax, %cr3
    movl    $0xC0000080, %ecx                   // IA32_EFER
    rdmsr
    orl     $0x900, %eax                        // LME | NXE (the kernel's PTEs use NX)
    wrmsr
    movl    %cr0, %eax
    orl     $0x80010001, %eax                   // PG | WP | PE
    movl    %eax, %cr0
    ljmpl   *DATA_LM_JUMP(%esi)

    .code64
    .globl KiApTrampolineLong
KiApTrampolineLong:
    movl    %esi, %esi                          // upper halves are undefined after the switch
    movq    DATA_STACK(%rsi), %rsp
    movq    DATA_ARGUMENT(%rsi), %rcx
    movq    DATA_ENTRY(%rsi), %rax
    xorl    %ebp, %ebp
    andq    $-16, %rsp
    subq    $32, %rsp                           // home area (Microsoft x64 ABI)
    callq   *%rax
1:  cli
    hlt
    jmp     1b

    .p2align 3
    .globl KiApTrampolineData
KiApTrampolineData:
    .quad   0                                   // DATA_CR3
    .quad   0                                   // DATA_ENTRY
    .quad   0                                   // DATA_STACK
    .quad   0                                   // DATA_ARGUMENT
    .word   4 * 8 - 1                           // DATA_GDTR: limit
    .long   0                                   //            base (patched)
    .word   0
    .long   0                                   // DATA_PM_JUMP: offset (patched)
    .word   SEL_CODE32
    .word   0
    .long   0                                   // DATA_LM_JUMP: offset (patched)
    .word   SEL_CODE64
    .word   0
    .quad   0                                   // DATA_GDT: null
    .quad   0x00CF9A000000FFFF                  // 0x08: 32-bit code, flat
    .quad   0x00CF92000000FFFF                  // 0x10: 32-bit data, flat
    .quad   0x00209A0000000000                  // 0x18: 64-bit code
    .globl KiApTrampolineEnd
KiApTrampolineEnd:
