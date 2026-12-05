// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Run-time support of the compiler mitigations the kernel is built with
// (see the kernel flags in kernel/CMakeLists.txt):
//
//   - Stack protector (-fstack-protector-strong, Microsoft x64 convention as
//     Clang emits it for Windows targets): functions with arrays or
//     address-taken locals store __security_cookie XOR RSP below their
//     return address and call __security_check_cookie(value XOR RSP) before
//     returning. The cookie is chosen at boot (KiInitializeSecurityCookie).
//     A mismatch means a stack buffer overflow reached the return address:
//     STOP KERNEL_SECURITY_CHECK_FAILURE.
//
// This file itself must not be built with the stack protector checks it
// implements in a way that recurses: the functions are tiny and carry the
// no_stack_protector attribute.

#include <onoos/ke.h>

// Initial value, used until the boot code replaces it (only functions that
// return before that point ever see it). Not zero: a cookie of zero would
// let string overflows of NUL bytes pass.
uint64_t __security_cookie = 0x2B992DDFA232ULL ^ 0x4F6E6F4F53ULL;

__attribute__((no_stack_protector)) void KiInitializeSecurityCookie(void)
{
    uint64_t Cookie;
    do {
        // The top 16 bits stay zero, as on Windows, so that a cookie is
        // never a valid canonical kernel address either.
        Cookie = KeGetRandom64() & 0x0000FFFFFFFFFFFFULL;
    } while (Cookie == 0 || Cookie == __security_cookie);
    __security_cookie = Cookie;
}

__attribute__((no_stack_protector)) void __security_check_cookie(uint64_t Value)
{
    if (__builtin_expect(Value == __security_cookie, 1))
        return;
    KeBugCheck(KE_STOP_SECURITY_CHECK_FAILURE, KE_SECURITY_CHECK_STACK_COOKIE,
               (uint64_t)__builtin_return_address(0), Value, 0);
}
