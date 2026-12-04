// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Exception dispatch. For now every exception except the breakpoint is fatal.

#include <onoos/ke.h>
#include <onoos/amd64.h>

KI_FAULT_PROBE KiFaultProbe;
static const KTRAP_FRAME *KiLastTrapFrame;

static const char *const TrapNames[32] = {
    "#DE divide error", "#DB debug", "NMI", "#BP breakpoint",
    "#OF overflow", "#BR bound range", "#UD invalid opcode", "#NM device not available",
    "#DF double fault", "coprocessor segment overrun", "#TS invalid TSS", "#NP segment not present",
    "#SS stack fault", "#GP general protection", "#PF page fault", "reserved",
    "#MF x87 floating point", "#AC alignment check", "#MC machine check", "#XM SIMD floating point",
    "#VE virtualization", "#CP control protection", "reserved", "reserved",
    "reserved", "reserved", "reserved", "reserved",
    "#HV hypervisor injection", "#VC VMM communication", "#SX security", "reserved",
};

// Called by KeBugCheck after the stop header, so the dump stays on screen.
void KiDumpLastTrapFrame(void)
{
    const KTRAP_FRAME *F = KiLastTrapFrame;
    if (!F)
        return;
    KdPrint("\nException %u (%s), error code 0x%llx\n", (unsigned)F->Vector,
            TrapNames[F->Vector & 31], F->ErrorCode);
    KdPrint("RIP=%p CS=%04llx RFLAGS=%08llx\n", (void *)F->Rip, F->SegCs, F->RFlags);
    KdPrint("RSP=%p SS=%04llx CR2=%p\n", (void *)F->Rsp, F->SegSs, (void *)KeReadCr2());
    KdPrint("RAX=%p RBX=%p RCX=%p\n", (void *)F->Rax, (void *)F->Rbx, (void *)F->Rcx);
    KdPrint("RDX=%p RSI=%p RDI=%p\n", (void *)F->Rdx, (void *)F->Rsi, (void *)F->Rdi);
    KdPrint("RBP=%p R8 =%p R9 =%p\n", (void *)F->Rbp, (void *)F->R8, (void *)F->R9);
    KdPrint("R10=%p R11=%p R12=%p\n", (void *)F->R10, (void *)F->R11, (void *)F->R12);
    KdPrint("R13=%p R14=%p R15=%p\n", (void *)F->R13, (void *)F->R14, (void *)F->R15);
}

void KiDispatchTrap(KTRAP_FRAME *Frame)
{
    if (Frame->Vector == 3) {
        KdPrint("ke: breakpoint at %p, resuming\n", (void *)Frame->Rip);
        return;
    }

    if (Frame->Vector == 14 && KiFaultProbe.Armed) {
        // Recover as if the faulting call had returned immediately: the
        // return address is on top of the interrupted stack.
        KiFaultProbe.Armed = false;
        KiFaultProbe.Faulted = true;
        KiFaultProbe.ErrorCode = Frame->ErrorCode;
        KiFaultProbe.Address = KeReadCr2();
        Frame->Rip = *(uint64_t *)Frame->Rsp;
        Frame->Rsp += 8;
        return;
    }

    KiLastTrapFrame = Frame;
    if (Frame->Vector == 14)
        KeBugCheck(KE_STOP_PAGE_FAULT, KeReadCr2(), Frame->ErrorCode, Frame->Rip, 0);
    KeBugCheck(KE_STOP_UNEXPECTED_TRAP, Frame->Vector, Frame->ErrorCode, Frame->Rip, Frame->Rsp);
}
