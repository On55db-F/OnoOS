// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// KiUserApcDispatcher: where the kernel resumes a thread to run a user APC.
//
// On entry RSP points to a CONTEXT record (16-byte aligned) holding the
// state the thread was in; its home area carries the call (OnoOS's private
// kernel/ntdll convention, mirroring the documented x64 CONTEXT fields):
//   P1Home = NormalContext, P2Home = SystemArgument1,
//   P3Home = SystemArgument2, P4Home = the APC routine.
// The routine is called as Routine(NormalContext, Argument1, Argument2);
// NtContinue(Context, TRUE) then resumes the saved state and delivers the
// next queued user APC, if any.

    .text
    .globl KiUserApcDispatcher
    .p2align 4
KiUserApcDispatcher:
    movq    0x00(%rsp), %rcx
    movq    0x08(%rsp), %rdx
    movq    0x10(%rsp), %r8
    movq    0x18(%rsp), %rax
    callq   *%rax                       // RSP is 16-byte aligned here, as a call needs
    movq    %rsp, %rcx                  // the CONTEXT record
    movl    $1, %edx                    // TestAlert
    callq   NtContinue
    // NtContinue only returns on a bad context: end the thread.
    movq    $-2, %rcx                   // NtCurrentThread()
    movl    %eax, %edx
    callq   NtTerminateThread
    ud2
