// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// DISPATCH_LEVEL software interrupt. Scheduler to follow.

#include <onoos/ke.h>

void KiRetireDpcList(void);

void KiTimerExpiration(void) {}

void KiDispatchInterrupt(void)
{
    KPCR *Pcr = KeGetPcr();
    KiRetireDpcList();
    if (Pcr->TimerExpiryPending) {
        Pcr->TimerExpiryPending = false;
        KiTimerExpiration();
    }
    Pcr->QuantumEnd = false;
}

NORETURN void KiThreadMain(KTHREAD *Thread)
{
    KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)Thread, 0, 0, 0);
}

NORETURN void KeTerminateThread(NTSTATUS ExitStatus)
{
    KeBugCheck(KE_STOP_SCHEDULER_ERROR, (uint64_t)ExitStatus, 1, 0, 0);
}
