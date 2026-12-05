// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// IRQL changes and spin locks.
//
// The IRQL lives in CR8 (the local APIC task priority), so raising it masks
// device interrupts in hardware, and lowering it below DISPATCH_LEVEL lets a
// pending DISPATCH_LEVEL software interrupt (DPCs, rescheduling) fire at
// once. KeLowerIrql also checks for that pending work in software, because
// not every hypervisor delivers the held-back self-IPI on the CR8 write
// (see KiDeliverPendingSoftwareInterrupts). Spin locks are
// test-and-test-and-set locks taken at DISPATCH_LEVEL or above; on one
// processor they only check for recursion.

#include <onoos/ke.h>
#include <onoos/amd64.h>

void KeRaiseIrql(KIRQL NewIrql, KIRQL *OldIrql)
{
    KIRQL Current = KeGetCurrentIrql();
    if (NewIrql < Current)
        KeBugCheck(KE_STOP_IRQL_NOT_LESS_OR_EQUAL, Current, NewIrql, 1, 0);
    KiSetIrql(NewIrql);
    *OldIrql = Current;
}

void KeLowerIrql(KIRQL NewIrql)
{
    KIRQL Current = KeGetCurrentIrql();
    if (NewIrql > Current)
        KeBugCheck(KE_STOP_IRQL_NOT_LESS_OR_EQUAL, Current, NewIrql, 2, 0);
    KiSetIrql(NewIrql);
    if (NewIrql < DISPATCH_LEVEL && Current >= APC_LEVEL)
        KiDeliverPendingSoftwareInterrupts(NewIrql);
}

KIRQL KeRaiseIrqlToDpcLevel(void)
{
    KIRQL Old;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    return Old;
}

void KeInitializeSpinLock(KSPIN_LOCK *Lock)
{
    *Lock = 0;
}

// The lock value is the owning thread (or 1 before threads exist), which
// catches recursive acquisition.
static inline uint64_t LockOwnerTag(void)
{
    uint64_t Gs = KeReadMsr(MSR_GS_BASE);
    uint64_t Thread = Gs ? (uint64_t)KeGetCurrentThread() : 0;
    return Thread ? Thread : 1;
}

void KeAcquireSpinLockAtDpcLevel(KSPIN_LOCK *Lock)
{
    uint64_t Tag = LockOwnerTag();
    for (;;) {
        uint64_t Expected = 0;
        if (__atomic_compare_exchange_n(Lock, &Expected, Tag, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        if (Expected == Tag && Tag != 1)
            KeBugCheck(KE_STOP_SPIN_LOCK_ERROR, (uint64_t)Lock, Tag, 1, 0);
        while (__atomic_load_n(Lock, __ATOMIC_RELAXED))
            KePause();
    }
}

bool KeTryToAcquireSpinLockAtDpcLevel(KSPIN_LOCK *Lock)
{
    uint64_t Expected = 0;
    return __atomic_compare_exchange_n(Lock, &Expected, LockOwnerTag(), false, __ATOMIC_ACQUIRE,
                                       __ATOMIC_RELAXED);
}

void KeReleaseSpinLockFromDpcLevel(KSPIN_LOCK *Lock)
{
    if (!*Lock)
        KeBugCheck(KE_STOP_SPIN_LOCK_ERROR, (uint64_t)Lock, 0, 2, 0);
    __atomic_store_n(Lock, 0, __ATOMIC_RELEASE);
}

void KeAcquireSpinLock(KSPIN_LOCK *Lock, KIRQL *OldIrql)
{
    KeRaiseIrql(DISPATCH_LEVEL, OldIrql);
    KeAcquireSpinLockAtDpcLevel(Lock);
}

void KeReleaseSpinLock(KSPIN_LOCK *Lock, KIRQL OldIrql)
{
    KeReleaseSpinLockFromDpcLevel(Lock);
    KeLowerIrql(OldIrql);
}

KIRQL KeAcquireSpinLockRaiseToIrql(KSPIN_LOCK *Lock, KIRQL Irql)
{
    KIRQL Old;
    KeRaiseIrql(Irql, &Old);
    KeAcquireSpinLockAtDpcLevel(Lock);
    return Old;
}
