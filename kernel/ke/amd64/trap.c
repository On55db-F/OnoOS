// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Trap dispatch: CPU exceptions (vectors 0-31) and interrupts (32-255).
//
// Page faults go to the memory manager first (demand-zero pages, guard
// pages). Faults in the fault-safe user copy routines resume at their fixup
// address. Exceptions raised in user mode go to KeUserExceptionHandler (set by
// ps/); without one the thread is terminated. Any other exception in kernel
// mode is fatal.

#include <onoos/ke.h>
#include <onoos/hal.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>

KI_FAULT_PROBE KiFaultProbe;
KUSER_EXCEPTION_HANDLER KeUserExceptionHandler;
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
    KdPrint("IRQL=%u thread=%p\n", KeGetCurrentIrql(), (void *)KeGetCurrentThread());
}

static NTSTATUS ExceptionCode(uint64_t Vector)
{
    switch (Vector) {
    case 0:  return STATUS_INTEGER_DIVIDE_BY_ZERO;
    case 1:  return STATUS_SINGLE_STEP;
    case 3:  return STATUS_BREAKPOINT;
    case 6:  return STATUS_ILLEGAL_INSTRUCTION;
    case 13: return STATUS_PRIVILEGED_INSTRUCTION;
    case 14: return STATUS_ACCESS_VIOLATION;
    case 17: return STATUS_DATATYPE_MISALIGNMENT;
    case 21: return STATUS_STACK_BUFFER_OVERRUN;   // CET violation, as Windows reports it
    default: return STATUS_UNSUCCESSFUL;
    }
}

static void UserException(KTRAP_FRAME *Frame, NTSTATUS Code, uint64_t Address)
{
    if (KeUserExceptionHandler && KeUserExceptionHandler(Frame, Code, Address))
        return;
    KTHREAD *Thread = KeGetCurrentThread();
    KdPrint("ke: unhandled user-mode exception 0x%08X at %p (address %p) in thread %s, terminating it\n",
            (unsigned)Code, (void *)Frame->Rip, (void *)Address, Thread->Name);
    KeLowerIrql(PASSIVE_LEVEL);
    KeEnableInterrupts();
    KeTerminateThread(Code);
}

bool KiIsFrozen(void);
bool KiEmulateUmip(KTRAP_FRAME *Frame);
const char *KiCetViolationName(uint64_t ErrorCode);

static void DispatchException(KTRAP_FRAME *Frame)
{
    KPROCESSOR_MODE Mode = KiFrameMode(Frame);

    // Vector 0x1F is never raised by the processor (reserved): it is the
    // APC_LEVEL software interrupt, sent by the local APIC.
    if (Frame->Vector == KI_APC_VECTOR) {
        KiApcInterrupt(Frame);
        return;
    }
    // NMI sent by a processor that is stopping the system (bug check).
    if (Frame->Vector == 2 && KiIsFrozen()) {
        for (;;)
            KeHalt();
    }

    if (Frame->Vector == 3 && Mode == KernelMode) {
        KdPrint("ke: breakpoint at %p, resuming\n", (void *)Frame->Rip);
        return;
    }

    if (Frame->Vector == 14) {
        uint64_t Address = KeReadCr2();
        if (KiFaultProbe.Armed) {
            // Recover as if the faulting call had returned immediately: the
            // return address is on top of the interrupted stack.
            KiFaultProbe.Armed = false;
            KiFaultProbe.Faulted = true;
            KiFaultProbe.Vector = 14;
            KiFaultProbe.ErrorCode = Frame->ErrorCode;
            KiFaultProbe.Address = Address;
            Frame->Rip = *(uint64_t *)Frame->Rsp;
            Frame->Rsp += 8;
            return;
        }

        // Re-enable interrupts if the faulting code had them: resolving a
        // fault may allocate memory and take locks.
        if (Frame->RFlags & RFLAGS_IF)
            KeEnableInterrupts();
        NTSTATUS Status = MmAccessFault(Frame->ErrorCode, Address, Mode, Frame);
        if (NT_SUCCESS(Status))
            return;
        if (Mode == KernelMode && MiFixupUserAccess(Frame))
            return;
        if (Mode == UserMode) {
            UserException(Frame, Status, Address);
            return;
        }
        KeDisableInterrupts();
        KiLastTrapFrame = Frame;
        KeBugCheck(KE_STOP_PAGE_FAULT, Address, Frame->ErrorCode, Frame->Rip, (uint64_t)Status);
    }

    if (Frame->Vector == 21) {
        // Control protection fault (CET, ke/amd64/cet.c): a return that does
        // not match the shadow stack, or an indirect branch to an
        // instruction other than ENDBR64.
        if (Mode == KernelMode && KiFaultProbe.Armed) {
            KiFaultProbe.Armed = false;
            KiFaultProbe.Faulted = true;
            KiFaultProbe.Vector = 21;
            KiFaultProbe.ErrorCode = Frame->ErrorCode;
            KiFaultProbe.Address = Frame->Rip;
            Frame->Rip = *(uint64_t *)Frame->Rsp;
            Frame->Rsp += 8;
            return;
        }
        if (Mode == UserMode) {
            KdPrint("ke: CET %s violation at %p in thread %s (shadow stack pointer %p)\n",
                    KiCetViolationName(Frame->ErrorCode), (void *)Frame->Rip, KeGetCurrentThread()->Name,
                    (void *)KeReadMsr(MSR_PL3_SSP));
        } else {
            KiLastTrapFrame = Frame;
            KeBugCheck(KE_STOP_SECURITY_CHECK_FAILURE, KE_SECURITY_CHECK_CONTROL_PROTECTION, Frame->ErrorCode,
                       Frame->Rip, Frame->Rsp);
        }
    }

    // #NM: a thread's first AMX instruction (IA32_XFD, ke/xstate.c).
    if (Frame->Vector == 7 && Mode == UserMode && KiXStateDeviceNotAvailable())
        return;

    if (Mode == UserMode && Frame->Vector != 2 && Frame->Vector != 8 && Frame->Vector != 18) {
        KeEnableInterrupts();
        if (Frame->Vector == 13 && KiEmulateUmip(Frame))
            return;     // SGDT/SIDT/SLDT/SMSW/STR with UMIP on: emulated
        UserException(Frame, ExceptionCode(Frame->Vector), Frame->Rip);
        return;
    }

    if (Frame->Vector == 13 && MiFixupUserAccess(Frame))
        return;     // non-canonical user pointer in a copy routine

    KiLastTrapFrame = Frame;
    KeBugCheck(KE_STOP_UNEXPECTED_TRAP, Frame->Vector, Frame->ErrorCode, Frame->Rip, Frame->Rsp);
}

void KiInterruptDispatch(KTRAP_FRAME *Frame);

void KiDispatchTrap(KTRAP_FRAME *Frame)
{
    if (Frame->Vector < 32)
        DispatchException(Frame);
    else
        KiInterruptDispatch(Frame);
}
