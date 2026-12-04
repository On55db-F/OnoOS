// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel entry point. The loader jumps here with interrupts disabled, the
// loader's page tables active and RCX = physical address of the LOADER_BLOCK.
// We move to the kernel's own boot stack and call KiInitializeKernel(RCX).

    .text
    .globl KiSystemStartup
KiSystemStartup:
    cli
    cld
    leaq    KiBootStack(%rip), %rsp
    addq    $0x10000, %rsp            // top of the 64 KiB boot stack
    andq    $-16, %rsp
    xorl    %ebp, %ebp
    subq    $32, %rsp                 // shadow space (Microsoft x64 ABI)
    call    KiInitializeKernel
1:  cli
    hlt
    jmp     1b
