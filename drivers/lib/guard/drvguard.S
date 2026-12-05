// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Control-flow guard support linked into OnoOS drivers built with -cfguard
// (static library onoos_drvguard): the driver's guard function pointers and
// its load configuration. The pointers start at local stubs that do no
// check; the kernel's loader points them at the kernel's checks
// (KiGuardRegisterImage) before the driver's code runs, as other NT systems
// do for their drivers.

    .text
    .p2align 4
DrvGuardDispatchNop:
    endbr64
    jmp     *%rax
    .p2align 4
DrvGuardCheckNop:
    endbr64
    ret

    .data
    .p2align 3
    .globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr:
    .quad   DrvGuardDispatchNop
    .globl __guard_check_icall_fptr
__guard_check_icall_fptr:
    .quad   DrvGuardCheckNop

    .section .rdata,"dr"
    .globl _load_config_used
    .p2align 3
_load_config_used:
    .long   0x148                       // Size
    .fill   0x54, 1, 0                  // up to SecurityCookie
    .quad   0                           // 0x58 SecurityCookie (drivers: none yet)
    .quad   0, 0                        // 0x60 SEHandlerTable, SEHandlerCount
    .quad   __guard_check_icall_fptr    // 0x70 GuardCFCheckFunctionPointer
    .quad   __guard_dispatch_icall_fptr // 0x78 GuardCFDispatchFunctionPointer
    .quad   __guard_fids_table          // 0x80 GuardCFFunctionTable
    .quad   __guard_fids_count          // 0x88 GuardCFFunctionCount
    .long   __guard_flags               // 0x90 GuardFlags
    .fill   12, 1, 0                    // 0x94 CodeIntegrity
    .quad   __guard_iat_table           // 0xA0
    .quad   __guard_iat_count           // 0xA8
    .quad   __guard_longjmp_table       // 0xB0
    .quad   __guard_longjmp_count       // 0xB8
    .fill   0x148 - 0xC0, 1, 0
