// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Local APIC (xAPIC through MMIO, or x2APIC through MSRs when the firmware
// enabled it), timer calibration against the 8254 PIT, and the local APIC
// timer as the periodic clock interrupt.
// References: Intel SDM vol. 3, chapter 11 (APIC) and 11.5.4 (APIC timer);
// Intel 8254 datasheet; the IBM PC/AT port 0x61 (PIT gate 2) convention.

#include <onoos/hal.h>
#include <onoos/mm.h>
#include <onoos/amd64.h>
#include <onoos/ke.h>

#define APIC_ID          0x020
#define APIC_VERSION     0x030
#define APIC_TPR         0x080
#define APIC_EOI         0x0B0
#define APIC_SVR         0x0F0
#define APIC_ESR         0x280
#define APIC_ICR_LOW     0x300
#define APIC_ICR_HIGH    0x310
#define APIC_LVT_TIMER   0x320
#define APIC_LVT_THERMAL 0x330
#define APIC_LVT_PERF    0x340
#define APIC_LVT_LINT0   0x350
#define APIC_LVT_LINT1   0x360
#define APIC_LVT_ERROR   0x370
#define APIC_TIMER_INIT  0x380
#define APIC_TIMER_CUR   0x390
#define APIC_TIMER_DIV   0x3E0

#define APIC_BASE_X2APIC (1ULL << 10)
#define APIC_BASE_ENABLE (1ULL << 11)
#define LVT_MASKED       (1u << 16)
#define LVT_PERIODIC     (1u << 17)
#define LVT_NMI          (4u << 8)
#define X2APIC_MSR_BASE  0x800u
#define X2APIC_SELF_IPI  0x83Fu

static volatile uint32_t *ApicMmio;
static bool X2Apic;
static uint64_t TscHz;
static uint32_t ApicTimerHz;

static uint32_t ApicRead(uint32_t Reg)
{
    if (X2Apic)
        return (uint32_t)KeReadMsr(X2APIC_MSR_BASE + (Reg >> 4));
    return ApicMmio[Reg / 4];
}

static void ApicWrite(uint32_t Reg, uint32_t Value)
{
    if (X2Apic)
        KeWriteMsr(X2APIC_MSR_BASE + (Reg >> 4), Value);
    else
        ApicMmio[Reg / 4] = Value;
}

bool HalIsX2Apic(void) { return X2Apic; }

uint32_t HalApicId(void)
{
    uint32_t Id = ApicRead(APIC_ID);
    return X2Apic ? Id : Id >> 24;
}

void HalApicEoi(void)
{
    ApicWrite(APIC_EOI, 0);
}

#define ICR_FIXED         (0u << 8)
#define ICR_NMI           (4u << 8)
#define ICR_INIT          (5u << 8)
#define ICR_STARTUP       (6u << 8)
#define ICR_SEND_PENDING  (1u << 12)
#define ICR_ASSERT        (1u << 14)
#define ICR_LEVEL         (1u << 15)
#define ICR_SELF          (1u << 18)
#define ICR_ALL_BUT_SELF  (3u << 18)

// Writes the interrupt command register. Interrupts are disabled around the
// two xAPIC writes: an interrupt handler sending its own IPI in between would
// change the destination.
static void ApicSendIcr(uint32_t Destination, uint32_t Low)
{
    bool Enabled = KeDisableInterruptsSave();
    if (X2Apic) {
        // x2APIC: one 64-bit write, destination in bits 63:32 (SDM 11.12.9).
        KeWriteMsr(X2APIC_MSR_BASE + (APIC_ICR_LOW >> 4), ((uint64_t)Destination << 32) | Low);
    } else {
        while (ApicRead(APIC_ICR_LOW) & ICR_SEND_PENDING)
            KePause();
        ApicWrite(APIC_ICR_HIGH, Destination << 24);
        ApicWrite(APIC_ICR_LOW, Low);
        while (ApicRead(APIC_ICR_LOW) & ICR_SEND_PENDING)
            KePause();
    }
    KeRestoreInterrupts(Enabled);
}

#ifdef ONOOS_DEBUG_LAZY_SELF_IPI
// Test kernels only (cmake -DONOOS_DEBUG_LAZY_SELF_IPI=ON): DISPATCH_LEVEL
// and APC_LEVEL self-IPIs are only sent at the next interrupt of this
// processor, like VirtualBox on Hyper-V, which notices a lower task priority
// only at its next VM exit. The kernel must not depend on prompter delivery
// (KiDeliverPendingSoftwareInterrupts).
static volatile uint8_t LazySelfIpis[MAXIMUM_PROCESSORS];
static void ApicSendSelfIpi(uint8_t Vector);

void HalFlushLazySelfIpis(void)
{
    uint32_t Cpu = KeGetCurrentProcessorNumber();
    uint8_t Pending = LazySelfIpis[Cpu];
    LazySelfIpis[Cpu] = 0;
    if (Pending & 1)
        ApicSendSelfIpi(KI_DISPATCH_VECTOR);
    if (Pending & 2)
        ApicSendSelfIpi(KI_APC_VECTOR);
}

void HalApicSelfIpi(uint8_t Vector)
{
    if (Vector == KI_DISPATCH_VECTOR || Vector == KI_APC_VECTOR) {
        bool Enabled = KeDisableInterruptsSave();
        LazySelfIpis[KeGetCurrentProcessorNumber()] |= Vector == KI_DISPATCH_VECTOR ? 1 : 2;
        KeRestoreInterrupts(Enabled);
        return;
    }
    ApicSendSelfIpi(Vector);
}

static void ApicSendSelfIpi(uint8_t Vector)
#else
void HalApicSelfIpi(uint8_t Vector)
#endif
{
    if (X2Apic) {
        KeWriteMsr(X2APIC_SELF_IPI, Vector);
        return;
    }
    ApicSendIcr(0, Vector | ICR_FIXED | ICR_SELF);
}

void HalSendIpi(uint32_t ApicId, uint8_t Vector)
{
    ApicSendIcr(ApicId, Vector | ICR_FIXED | ICR_ASSERT);
}

void HalSendNmiAllButSelf(void)
{
    ApicSendIcr(0, ICR_NMI | ICR_ASSERT | ICR_ALL_BUT_SELF);
}

// INIT-SIPI-SIPI start-up sequence (Intel SDM vol. 3, 9.4.4 "MP
// Initialization Example"): INIT, 10 ms, STARTUP, 200 us, STARTUP. The
// processor starts in real mode at TrampolinePa (4 KiB aligned, below 1 MiB).
// Started() is polled between the steps so that a processor that is already
// running does not get the second STARTUP.
void HalStartProcessor(uint32_t ApicId, uint64_t TrampolinePa, bool (*Started)(void *), void *Context)
{
    if (!X2Apic) {
        ApicWrite(APIC_ESR, 0);
        ApicWrite(APIC_ESR, 0);
    }
    ApicSendIcr(ApicId, ICR_INIT | ICR_ASSERT | ICR_LEVEL);
    KeStallExecutionProcessor(200);
    if (!X2Apic)
        ApicSendIcr(ApicId, ICR_INIT | ICR_LEVEL);       // de-assert (older processors)
    KeStallExecutionProcessor(10000);
    for (int i = 0; i < 2; i++) {
        ApicSendIcr(ApicId, ICR_STARTUP | (uint32_t)(TrampolinePa >> 12));
        for (int Us = 0; Us < 200; Us += 10) {
            if (Started(Context))
                return;
            KeStallExecutionProcessor(10);
        }
    }
}

// Local APIC set-up shared by every processor.
static void ProgramLocalApic(void)
{
    KiSetIrql(HIGH_LEVEL);
    ApicWrite(APIC_TPR, 0);
    ApicWrite(APIC_LVT_TIMER, LVT_MASKED);
    ApicWrite(APIC_LVT_LINT0, LVT_MASKED);            // the 8259 is not used
    if (KeGetCurrentProcessorNumber() == 0)
        ApicWrite(APIC_LVT_LINT1, LVT_NMI);           // LINT1 = NMI (virtual wire)
    else
        ApicWrite(APIC_LVT_LINT1, LVT_MASKED);
    if (((ApicRead(APIC_VERSION) >> 16) & 0xFF) >= 4)
        ApicWrite(APIC_LVT_PERF, LVT_MASKED);
    if (((ApicRead(APIC_VERSION) >> 16) & 0xFF) >= 5)
        ApicWrite(APIC_LVT_THERMAL, LVT_MASKED);
    ApicWrite(APIC_LVT_ERROR, KI_APIC_ERROR_VECTOR);
    ApicWrite(APIC_ESR, 0);
    ApicWrite(APIC_ESR, 0);
    ApicWrite(APIC_SVR, 0x100 | KI_SPURIOUS_VECTOR);  // software enable
    HalApicEoi();
    KeGetPcr()->ApicId = HalApicId();
}

// Called on each application processor. The boot processor decided the mode
// (xAPIC or x2APIC); application processors follow it.
void HalInitializeLocalApicProcessor(void)
{
    uint64_t Base = KeReadMsr(MSR_APIC_BASE);
    if (!(Base & APIC_BASE_ENABLE))
        KeWriteMsr(MSR_APIC_BASE, Base |= APIC_BASE_ENABLE);
    if (X2Apic && !(Base & APIC_BASE_X2APIC))
        KeWriteMsr(MSR_APIC_BASE, Base | APIC_BASE_X2APIC);
    ProgramLocalApic();
}

void HalInitializeLocalApic(void)
{
    uint32_t R[4];
    KeCpuid(1, 0, R);
    if (!(R[3] & (1u << 9)))
        KeBugCheck(KE_STOP_HAL_INITIALIZATION, 1, 0, 0, 0);   // no local APIC

    uint64_t Base = KeReadMsr(MSR_APIC_BASE);
    X2Apic = (Base & APIC_BASE_X2APIC) != 0;
    if (!(Base & APIC_BASE_ENABLE))
        KeWriteMsr(MSR_APIC_BASE, Base | APIC_BASE_ENABLE);
    if (!X2Apic) {
        ApicMmio = MmMapIoSpace(Base & 0xFFFFFF000ULL, PAGE_SIZE, MmNonCached);
        if (!ApicMmio)
            KeBugCheck(KE_STOP_HAL_INITIALIZATION, 2, Base, 0, 0);
    }

    ProgramLocalApic();
    KdPrint("hal: local APIC id %u, %s, version 0x%x\n", HalApicId(), X2Apic ? "x2APIC" : "xAPIC",
            ApicRead(APIC_VERSION) & 0xFF);
}

// ---------------------------------------------------------------------------
// 8254 PIT channel 2 (gate through port 0x61), used only to calibrate.
// ---------------------------------------------------------------------------

void HalPitDelayStart(uint16_t Count)
{
    uint8_t P61 = KeInByte(0x61);
    KeOutByte(0x61, (P61 & ~0x03) );              // gate low, speaker off
    KeOutByte(0x43, 0xB0);                        // channel 2, lo/hi byte, mode 0
    KeOutByte(0x42, Count & 0xFF);
    KeOutByte(0x42, Count >> 8);
    KeOutByte(0x61, (P61 & ~0x02) | 0x01);        // gate high: start counting
}

bool HalPitDelayDone(void)
{
    return (KeInByte(0x61) & 0x20) != 0;          // OUT2 goes high at terminal count
}

#define CALIBRATION_MS 50

void HalCalibrateTimers(void)
{
    ApicWrite(APIC_TIMER_DIV, 0x3);               // divide by 16
    ApicWrite(APIC_LVT_TIMER, LVT_MASKED);

    uint64_t BestTsc = ~0ULL;
    uint32_t BestApic = ~0u;
    for (int Run = 0; Run < 3; Run++) {
        HalPitDelayStart((uint16_t)(HAL_PIT_FREQUENCY * CALIBRATION_MS / 1000));
        ApicWrite(APIC_TIMER_INIT, 0xFFFFFFFFu);
        uint64_t Tsc0 = KeReadTsc();
        uint64_t Spins = 0;
        while (!HalPitDelayDone()) {
            if (++Spins > 200000000ULL)
                KeBugCheck(KE_STOP_HAL_INITIALIZATION, 3, 0, 0, 0);   // PIT not counting
        }
        uint64_t Tsc = KeReadTsc() - Tsc0;
        uint32_t Apic = 0xFFFFFFFFu - ApicRead(APIC_TIMER_CUR);
        if (Tsc < BestTsc) BestTsc = Tsc;
        if (Apic < BestApic) BestApic = Apic;
    }
    ApicWrite(APIC_TIMER_INIT, 0);

    TscHz = BestTsc * (1000 / CALIBRATION_MS);
    ApicTimerHz = BestApic * (1000 / CALIBRATION_MS);
    if (!TscHz || ApicTimerHz < 1000)
        KeBugCheck(KE_STOP_HAL_INITIALIZATION, 4, TscHz, ApicTimerHz, 0);
    KdPrint("hal: TSC %llu MHz, APIC timer %u kHz (calibrated with the PIT)\n",
            TscHz / 1000000, ApicTimerHz / 1000);
}

uint64_t HalTscFrequency(void) { return TscHz; }
uint32_t HalApicTimerFrequency(void) { return ApicTimerHz; }

void HalStartClock(uint32_t Hz)
{
    ApicWrite(APIC_TIMER_DIV, 0x3);
    ApicWrite(APIC_LVT_TIMER, KI_CLOCK_VECTOR | LVT_PERIODIC);
    ApicWrite(APIC_TIMER_INIT, ApicTimerHz / Hz);
}

// ---------------------------------------------------------------------------
// CMOS real-time clock (ports 0x70/0x71), read once at boot.
// ---------------------------------------------------------------------------

static uint8_t CmosRead(uint8_t Reg)
{
    KeOutByte(0x70, Reg);
    return KeInByte(0x71);
}

static uint64_t DaysFrom1601(uint64_t Year, uint64_t Month, uint64_t Day)
{
    static const uint16_t Cumulative[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    uint64_t Y = Year - 1601;
    uint64_t Days = Y * 365 + Y / 4 - Y / 100 + Y / 400;
    Days += Cumulative[(Month - 1) % 12] + Day - 1;
    bool Leap = (Year % 4 == 0 && Year % 100 != 0) || Year % 400 == 0;
    if (Leap && Month > 2)
        Days++;
    return Days;
}

static inline uint8_t FromBcd(uint8_t V) { return (V & 0x0F) + (V >> 4) * 10; }

uint64_t HalReadRealTimeClock(void)
{
    uint8_t Sec, Min, Hour, Day, Mon, Year, Cent, B;
    // Read twice until stable, outside an update cycle.
    for (int Try = 0; Try < 10; Try++) {
        for (uint32_t Spin = 0; (CmosRead(0x0A) & 0x80) && Spin < 1000000; Spin++)
            KePause();
        Sec = CmosRead(0x00); Min = CmosRead(0x02); Hour = CmosRead(0x04);
        Day = CmosRead(0x07); Mon = CmosRead(0x08); Year = CmosRead(0x09);
        Cent = CmosRead(0x32);
        if (Sec == CmosRead(0x00) && Min == CmosRead(0x02))
            break;
    }
    B = CmosRead(0x0B);
    bool Pm = Hour & 0x80;
    Hour &= 0x7F;
    if (!(B & 0x04)) {
        Sec = FromBcd(Sec); Min = FromBcd(Min); Hour = FromBcd(Hour);
        Day = FromBcd(Day); Mon = FromBcd(Mon); Year = FromBcd(Year); Cent = FromBcd(Cent);
    }
    if (!(B & 0x02)) {                       // 12-hour mode
        Hour %= 12;
        if (Pm)
            Hour += 12;
    }
    uint64_t FullYear = (Cent >= 19 && Cent <= 30) ? Cent * 100ULL + Year : 2000ULL + Year;
    if (Mon < 1 || Mon > 12 || Day < 1 || Day > 31)
        return 0;
    uint64_t Seconds = DaysFrom1601(FullYear, Mon, Day) * 86400ULL + Hour * 3600ULL + Min * 60ULL + Sec;
    KdPrint("hal: RTC %04llu-%02u-%02u %02u:%02u:%02u\n", FullYear, Mon, Day, Hour, Min, Sec);
    return Seconds * 10000000ULL;
}
