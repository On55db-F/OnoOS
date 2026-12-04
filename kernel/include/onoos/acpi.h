// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// ACPI static tables (no AML interpreter). Structures are written from the
// public ACPI Specification (version 6.5), chapter 5.2 "ACPI System
// Description Tables".

#ifndef ONOOS_ACPI_H
#define ONOOS_ACPI_H

#include <onoos/kernel.h>

typedef struct PACKED {
    char     Signature[4];
    uint32_t Length;
    uint8_t  Revision;
    uint8_t  Checksum;
    char     OemId[6];
    char     OemTableId[8];
    uint32_t OemRevision;
    uint32_t CreatorId;
    uint32_t CreatorRevision;
} ACPI_TABLE_HEADER;

// Generic Address Structure (ACPI 5.2.3.2).
typedef struct PACKED {
    uint8_t  AddressSpaceId;     // 0 = system memory, 1 = system I/O
    uint8_t  RegisterBitWidth;
    uint8_t  RegisterBitOffset;
    uint8_t  AccessSize;
    uint64_t Address;
} ACPI_GAS;

#define ACPI_GAS_MEMORY 0
#define ACPI_GAS_IO     1

#define ACPI_MAX_IOAPICS    16
#define ACPI_MAX_OVERRIDES  24
#define ACPI_MAX_PROCESSORS 256
#define ACPI_MAX_ECAM       8

typedef struct {
    uint8_t  Id;
    uint32_t Address;           // physical MMIO base
    uint32_t GsiBase;
} ACPI_IOAPIC;

// ISA IRQ -> GSI override. Polarity/trigger as in the MPS INTI flags:
// ActiveLow / LevelTriggered are resolved to booleans (ISA default: high, edge).
typedef struct {
    uint8_t  IsaIrq;
    uint32_t Gsi;
    bool     ActiveLow;
    bool     LevelTriggered;
} ACPI_IRQ_OVERRIDE;

typedef struct {
    uint32_t ApicId;
    uint32_t AcpiUid;
    bool     Enabled;            // usable now (or online-capable)
} ACPI_PROCESSOR;

typedef struct {
    uint64_t LocalApicAddress;   // physical, after any 64-bit override
    bool     PcAtCompatible;     // dual 8259 present (must be masked)
    uint32_t ProcessorCount;
    ACPI_PROCESSOR Processors[ACPI_MAX_PROCESSORS];
    uint32_t IoApicCount;
    ACPI_IOAPIC IoApics[ACPI_MAX_IOAPICS];
    uint32_t OverrideCount;
    ACPI_IRQ_OVERRIDE Overrides[ACPI_MAX_OVERRIDES];
} ACPI_MADT_INFO;

// PCI Express enhanced configuration space (MCFG).
typedef struct {
    uint64_t BaseAddress;        // physical address of bus 0 of this segment
    uint16_t Segment;
    uint8_t  StartBus;
    uint8_t  EndBus;
} ACPI_ECAM_REGION;

typedef struct {
    uint8_t  Revision;
    uint16_t SciInterrupt;
    uint32_t PmTimerPort;        // 0 if no PM timer in I/O space
    bool     PmTimer32Bit;
    bool     Has8042;            // IAPC_BOOT_ARCH bit 1 (only meaningful for revision >= 2)
    bool     NoVga;
    uint8_t  CenturyIndex;       // CMOS index of the century, 0 if none
    bool     ResetSupported;
    ACPI_GAS ResetRegister;
    uint8_t  ResetValue;
    uint64_t Dsdt;               // physical
} ACPI_FADT_INFO;

// Parses the tables reachable from the RSDP. Called once from IoInitSystem
// (or earlier by the kernel). Safe to call again: later calls do nothing.
void HalAcpiInitialize(const LOADER_BLOCK *Lb);
bool HalAcpiIsAvailable(void);

// Returns the table with this signature (instance 0, 1, ...), checksum
// verified, through the direct map; NULL if absent.
const ACPI_TABLE_HEADER *HalAcpiFindTable(const char Signature[4], uint32_t Instance);

// NULL when the table is absent (no ACPI, or no MADT/FADT).
const ACPI_MADT_INFO *HalAcpiGetMadtInfo(void);
const ACPI_FADT_INFO *HalAcpiGetFadtInfo(void);

// MCFG regions; returns the count (0 when there is no MCFG).
uint32_t HalAcpiGetEcamRegions(const ACPI_ECAM_REGION **Regions);

#endif
