// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Stack protector support linked into every user-mode image of OnoOS
// (static library onoos_gs). Images are compiled with
// -fstack-protector-strong, which follows the Microsoft x64 /GS convention:
// a function with arrays or address-taken locals stores __security_cookie
// XOR RSP below its return address and calls __security_check_cookie with
// that value XOR RSP before returning.
//
// The cookie is per image and per process. Its address is published in the
// image's load configuration (_load_config_used, found by the linker), and
// the ntdll loader replaces the file's default value with a random one
// before any code of the image runs. Programs built with Microsoft's tools
// carry the same structure, so their cookies are set up the same way.
//
// A mismatch means a buffer overflow reached a return address: the process
// ends at once with STATUS_STACK_BUFFER_OVERRUN, through a direct system
// call that relies on nothing the overflow may have damaged (no unwinding,
// no exception handlers).

#include <onoos/pe.h>

#define STATUS_STACK_BUFFER_OVERRUN 0xC0000409u
#define NT_TERMINATE_PROCESS 0x0000     // service number (include/onoos/syscall.h)

uint64_t __security_cookie = PE_DEFAULT_SECURITY_COOKIE;

__attribute__((used)) const PE_LOAD_CONFIG_DIRECTORY64 _load_config_used = {
    .Size = sizeof(PE_LOAD_CONFIG_DIRECTORY64),
    .SecurityCookie = (uint64_t)&__security_cookie,
};

__attribute__((no_stack_protector, noreturn)) static void GsFailure(void)
{
    for (;;) {
        uint64_t Rax = NT_TERMINATE_PROCESS;
        __asm__ volatile("movq $-1, %%r10\n\t"
                         "syscall"
                         : "+a"(Rax)
                         : "d"((uint64_t)STATUS_STACK_BUFFER_OVERRUN)
                         : "rcx", "r10", "r11", "memory");
    }
}

__attribute__((no_stack_protector)) void __security_check_cookie(uint64_t Value)
{
    if (__builtin_expect(Value == __security_cookie, 1))
        return;
    GsFailure();
}
