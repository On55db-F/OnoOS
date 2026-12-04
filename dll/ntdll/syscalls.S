// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// System-call stubs, generated from the service list in <onoos/syscall.h>.
// Each Nt* routine moves its first argument from RCX to R10 (SYSCALL
// overwrites RCX with the return address), loads the service number into EAX
// and enters the kernel. The Zw* names are aliases (see ntdll.def).

#include <onoos/syscall.h>

    .text

#define ONOOS_STUB(Number, Name, Args)  \
    .globl Name;                        \
    .p2align 4;                         \
Name:                                   \
    movq    %rcx, %r10;                 \
    movl    $Number, %eax;              \
    syscall;                            \
    ret;

ONOOS_SYSTEM_SERVICES(ONOOS_STUB)
