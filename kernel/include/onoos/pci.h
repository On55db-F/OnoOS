// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// PCI / PCI Express bus support: configuration space access (ECAM from the
// ACPI MCFG table, else configuration mechanism #1 on ports 0xCF8/0xCFC) and
// enumeration. Register layout from the public PCI Local Bus and PCI Express
// Base specifications (type 0/1 configuration headers).

#ifndef ONOOS_PCI_H
#define ONOOS_PCI_H

#include <onoos/kernel.h>

#define PCI_CFG_VENDOR_ID      0x00
#define PCI_CFG_DEVICE_ID      0x02
#define PCI_CFG_COMMAND        0x04
#define PCI_CFG_STATUS         0x06
#define PCI_CFG_REVISION       0x08
#define PCI_CFG_PROG_IF        0x09
#define PCI_CFG_SUBCLASS       0x0A
#define PCI_CFG_CLASS          0x0B
#define PCI_CFG_HEADER_TYPE    0x0E
#define PCI_CFG_BAR0           0x10
#define PCI_CFG_SECONDARY_BUS  0x19
#define PCI_CFG_CAP_PTR        0x34
#define PCI_CFG_INT_LINE       0x3C
#define PCI_CFG_INT_PIN        0x3D

#define PCI_COMMAND_IO          0x0001
#define PCI_COMMAND_MEMORY      0x0002
#define PCI_COMMAND_BUS_MASTER  0x0004
#define PCI_COMMAND_INTX_DISABLE 0x0400

#define PCI_STATUS_CAP_LIST     0x0010

#define PCI_CAP_ID_MSI          0x05
#define PCI_CAP_ID_PCIE         0x10
#define PCI_CAP_ID_MSIX         0x11

// Class codes used by OnoOS drivers.
#define PCI_CLASS_STORAGE       0x01
#define PCI_SUBCLASS_IDE        0x01
#define PCI_SUBCLASS_SATA       0x06
#define PCI_PROGIF_AHCI         0x01
#define PCI_CLASS_BRIDGE        0x06

typedef struct {
    uint64_t Base;          // physical address or I/O port; 0 if unused
    uint64_t Size;          // bytes, 0 if unused
    bool     Io;
    bool     Mem64;         // this BAR uses the next slot too
    bool     Prefetchable;
} PCI_BAR;

typedef struct PCI_DEVICE {
    struct PCI_DEVICE *Next;
    uint16_t Segment;
    uint8_t  Bus, Device, Function;
    uint16_t VendorId, DeviceId;
    uint8_t  ClassCode, SubClass, ProgIf, RevisionId;
    uint8_t  HeaderType;    // low 7 bits: 0 device, 1 PCI-PCI bridge, 2 CardBus
    uint8_t  InterruptLine, InterruptPin;
    PCI_BAR  Bars[6];
    bool     Claimed;       // a driver owns this function
} PCI_DEVICE;

// Enumerates every bus. Requires HalAcpiInitialize() first to use ECAM.
void HalPciInitialize(void);

// The list of functions found, in bus order. NULL when empty.
PCI_DEVICE *HalPciGetDevices(void);

// Next function after "After" (NULL = from the start) matching the class;
// pass -1 to match any subclass or programming interface.
PCI_DEVICE *HalPciFindByClass(int ClassCode, int SubClass, int ProgIf, PCI_DEVICE *After);

uint32_t HalPciReadConfig32(const PCI_DEVICE *Dev, uint16_t Offset);
uint16_t HalPciReadConfig16(const PCI_DEVICE *Dev, uint16_t Offset);
uint8_t  HalPciReadConfig8(const PCI_DEVICE *Dev, uint16_t Offset);
void     HalPciWriteConfig32(const PCI_DEVICE *Dev, uint16_t Offset, uint32_t Value);
void     HalPciWriteConfig16(const PCI_DEVICE *Dev, uint16_t Offset, uint16_t Value);

// Sets the given bits of the command register (PCI_COMMAND_*).
void HalPciEnable(const PCI_DEVICE *Dev, uint16_t CommandBits);

// Offset of the first capability with this ID, 0 if none.
uint8_t HalPciFindCapability(const PCI_DEVICE *Dev, uint8_t CapabilityId);

const char *HalPciClassName(uint8_t ClassCode, uint8_t SubClass, uint8_t ProgIf);

#endif
