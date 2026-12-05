// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Hardware abstraction layer: local APIC, IOAPIC, interrupt routing, timers.
// Register layouts come from the Intel SDM (vol. 3, chapter 11 "Advanced
// Programmable Interrupt Controller"), the Intel 82093AA IOAPIC datasheet,
// the ACPI specification (MADT) and the Intel 8254 PIT datasheet.

#ifndef ONOOS_HAL_H
#define ONOOS_HAL_H

#include <onoos/ke.h>

// Local APIC.
void HalInitializeLocalApic(void);
void HalApicEoi(void);
uint32_t HalApicId(void);
void HalApicSelfIpi(uint8_t Vector);
#ifdef ONOOS_DEBUG_LAZY_SELF_IPI
void HalFlushLazySelfIpis(void);
#endif
bool HalIsX2Apic(void);
// Fixed-vector IPI to one processor, NMI to all others (bug check).
void HalSendIpi(uint32_t ApicId, uint8_t Vector);
void HalSendNmiAllButSelf(void);
// Application processors: INIT-SIPI-SIPI, then the per-processor APIC set-up
// (run on the started processor).
void HalStartProcessor(uint32_t ApicId, uint64_t TrampolinePa, bool (*Started)(void *), void *Context);
void HalInitializeLocalApicProcessor(void);
// Starts the local APIC timer as the periodic clock interrupt (KI_CLOCK_VECTOR).
void HalStartClock(uint32_t Hz);

// Calibration results (from the 8254 PIT), valid after HalCalibrateTimers.
void HalCalibrateTimers(void);
uint64_t HalTscFrequency(void);          // Hz
uint32_t HalApicTimerFrequency(void);    // timer input clock after the divider, Hz

// IOAPIC.
void HalInitializeIoApics(void);
// Routes a global system interrupt to Vector on the boot processor (device
// interrupts are all handled by processor 0 for now).
NTSTATUS HalRouteGsi(uint32_t Gsi, uint8_t Vector, bool LevelTriggered, bool ActiveLow);
void HalMaskGsi(uint32_t Gsi, bool Masked);
// ISA IRQ -> GSI with polarity and trigger (MADT interrupt source overrides).
uint32_t HalIsaIrqToGsi(uint8_t IsaIrq, bool *LevelTriggered, bool *ActiveLow);

// Allocates a free vector at the given device IRQL (3..12), or 0 if none.
// Irql 0 = any device IRQL.
uint8_t HalAllocateVector(KIRQL Irql);
void HalFreeVector(uint8_t Vector);

// Allocates a KINTERRUPT, routes the interrupt and connects Routine. The ISR
// runs at the interrupt's device IRQL with interrupts of higher IRQL enabled;
// it must not wait or touch pageable memory: queue a DPC for the real work.
// EOI is sent by the kernel after the routines return.
NTSTATUS HalConnectIsaInterrupt(uint8_t IsaIrq, KSERVICE_ROUTINE Routine, void *Context,
                                KINTERRUPT **OutInterrupt);
NTSTATUS HalConnectGsiInterrupt(uint32_t Gsi, bool LevelTriggered, bool ActiveLow,
                                KSERVICE_ROUTINE Routine, void *Context, KINTERRUPT **OutInterrupt);
// PCI MSI: allocates a vector and fills the MSI address/data values to
// program into the device's capability.
NTSTATUS HalConnectMsiInterrupt(KSERVICE_ROUTINE Routine, void *Context, KINTERRUPT **OutInterrupt,
                                uint64_t *MsiAddress, uint32_t *MsiData);
void HalDisconnectInterrupt(KINTERRUPT *Interrupt);

// CMOS real-time clock, read once at boot. 100 ns units since 1601 (UTC
// assumed, as the RTC time zone is unknown).
uint64_t HalReadRealTimeClock(void);

// 8254 PIT (calibration only).
void HalPitDelayStart(uint16_t Count);
bool HalPitDelayDone(void);
#define HAL_PIT_FREQUENCY 1193182u

#endif
