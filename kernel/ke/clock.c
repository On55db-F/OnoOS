// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Clock interrupt and time keeping. The local APIC timer interrupts every
// 1/KE_CLOCK_HZ second at CLOCK_LEVEL: it counts ticks, charges the running
// thread, ends its quantum and requests the DISPATCH_LEVEL interrupt when a
// timer is due. Interrupt time is derived from the tick count; the
// performance counter and short stalls use the calibrated TSC.

#include <onoos/ke.h>
#include <onoos/hal.h>
#include <onoos/amd64.h>

volatile uint64_t KeTickCount;
volatile uint64_t KiNextTimerDue = ~0ULL;   // interrupt time of the first timer
static uint64_t KiBootSystemTime;           // 100 ns since 1601 at tick 0

uint64_t KeQueryInterruptTime(void)
{
    return KeTickCount * KE_100NS_PER_TICK;
}

void KeQuerySystemTime(LARGE_INTEGER *CurrentTime)
{
    CurrentTime->QuadPart = (int64_t)(KiBootSystemTime + KeQueryInterruptTime());
}

uint64_t KeQueryPerformanceCounter(uint64_t *Frequency)
{
    if (Frequency)
        *Frequency = HalTscFrequency();
    return KeReadTsc();
}

void KeStallExecutionProcessor(uint32_t Microseconds)
{
    uint64_t Hz = HalTscFrequency();
    if (!Hz) {
        // Before calibration: about 1 us per port 0x80 write.
        for (uint32_t i = 0; i < Microseconds; i++)
            KeOutByte(0x80, 0);
        return;
    }
    uint64_t End = KeReadTsc() + Hz / 1000000 * Microseconds;
    while ((int64_t)(KeReadTsc() - End) < 0)
        KePause();
}

void KiClockInterrupt(KTRAP_FRAME *Frame)
{
    KPCR *Pcr = KeGetPcr();
    uint64_t Tick = __atomic_add_fetch(&KeTickCount, 1, __ATOMIC_RELAXED);
    bool Request = false;

    KTHREAD *Thread = Pcr->CurrentThread;
    if (Thread) {
        if (Thread == Pcr->IdleThread) {
            Pcr->IdleTicks++;
        } else {
            if (KiFrameMode(Frame) == UserMode) {
                Thread->UserTime++;
                Thread->Process->UserTime++;
            } else {
                Thread->KernelTime++;
                Thread->Process->KernelTime++;
            }
            if (--Thread->Quantum <= 0) {
                Pcr->QuantumEnd = true;
                Request = true;
            }
        }
    }

    if (Tick * KE_100NS_PER_TICK >= KiNextTimerDue) {
        Pcr->TimerExpiryPending = true;
        Request = true;
    }
    if (Request)
        KiRequestDispatchInterrupt();
}

void KiInitializeClock(void)
{
    KiBootSystemTime = HalReadRealTimeClock();
    HalStartClock(KE_CLOCK_HZ);
    KdPrint("ke: clock interrupt at %u Hz on vector 0x%02X\n", KE_CLOCK_HZ, KI_CLOCK_VECTOR);
}
