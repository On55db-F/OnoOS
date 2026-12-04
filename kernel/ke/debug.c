// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel debug output (COM1 + boot video console) and the stop screen.

#include <onoos/kernel.h>
#include <onoos/amd64.h>

static void KdPutc(void *Context, char Ch)
{
    HalSerialPutChar(Ch);
    VidPutChar(Ch);
}

void KdPrintV(const char *Format, va_list Args)
{
    RtlFormatV(KdPutc, NULL, Format, Args);
}

void KdPrint(const char *Format, ...)
{
    va_list Args;
    va_start(Args, Format);
    KdPrintV(Format, Args);
    va_end(Args);
}

NORETURN void KeHaltSystem(void)
{
    KeDisableInterrupts();
    for (;;)
        KeHalt();
}

static const char *StopCodeName(uint32_t Code)
{
    switch (Code) {
    case KE_STOP_UNEXPECTED_TRAP:  return "UNEXPECTED_KERNEL_TRAP";
    case KE_STOP_NO_NX_SUPPORT:    return "UNSUPPORTED_PROCESSOR (no NX/XD bit)";
    case KE_STOP_BAD_LOADER_BLOCK: return "INVALID_LOADER_BLOCK";
    case KE_STOP_SESSION_INIT_FAILED: return "SESSION_INITIALIZATION_FAILED (onoinit)";
    case KE_STOP_NO_MEMORY:        return "INSUFFICIENT_MEMORY";
    case KE_STOP_PAGE_FAULT:       return "PAGE_FAULT_IN_KERNEL";
    case KE_STOP_POOL_CORRUPTION:  return "POOL_CORRUPTION";
    case KE_STOP_SELF_TEST_FAILED: return "BOOT_SELF_TEST_FAILED";
    case KE_STOP_IRQL_NOT_LESS_OR_EQUAL: return "IRQL_NOT_LESS_OR_EQUAL";
    case KE_STOP_SPIN_LOCK_ERROR:  return "SPIN_LOCK_ERROR";
    case KE_STOP_INVALID_WAIT:     return "INVALID_WAIT";
    case KE_STOP_MUTEX_NOT_OWNED:  return "MUTEX_NOT_OWNED";
    case KE_STOP_SEMAPHORE_LIMIT:  return "SEMAPHORE_LIMIT_EXCEEDED";
    case KE_STOP_SCHEDULER_ERROR:  return "SCHEDULER_ERROR";
    case KE_STOP_HAL_INITIALIZATION: return "HAL_INITIALIZATION_FAILED";
    case KE_STOP_OBJECT_MANAGER:   return "OBJECT_MANAGER_ERROR";
    case KE_STOP_MEMORY_MANAGEMENT: return "MEMORY_MANAGEMENT";
    default:                       return "UNKNOWN";
    }
}

void KiDumpLastTrapFrame(void);

static volatile int BugCheckActive;

NORETURN void KeBugCheck(uint32_t Code, uint64_t P1, uint64_t P2, uint64_t P3, uint64_t P4)
{
    KeDisableInterrupts();
    if (BugCheckActive++)
        KeHaltSystem();   // a fault while reporting a fault

    if (VidIsAvailable()) {
        VidSetColor(VID_COLOR_TITLE, VID_COLOR_STOP_BG);
        VidClear();
    }
    KdPrint("\n*** OnoOS STOP 0x%08X: %s\n", Code, StopCodeName(Code));
    KdPrint("    Parameters: %p %p\n                %p %p\n\n", (void *)P1, (void *)P2, (void *)P3, (void *)P4);
    KiDumpLastTrapFrame();
    KdPrint("\n");
    KdPrint("The system has been halted. This is a development build for virtual\n"
            "machines only. Please report the message above with the serial log.\n");
    KeHaltSystem();
}
