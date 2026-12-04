// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// PCI / PCI Express enumeration. Configuration space is reached through the
// memory-mapped ECAM windows listed by the ACPI MCFG table (PCI Express Base
// Specification, "Enhanced Configuration Access Mechanism"), or else through
// configuration mechanism #1 (ports 0xCF8/0xCFC, PCI Local Bus Specification
// 3.0, section 3.2.2.3.2), which only reaches segment 0 and the first 256
// bytes of each function.

#include <onoos/pci.h>
#include <onoos/acpi.h>
#include <onoos/ioaccess.h>

#define PCI_POOL_TAG 0x20494350u   // "PCI "
#define LEGACY_ADDRESS 0xCF8
#define LEGACY_DATA    0xCFC

static PCI_DEVICE *DeviceList;
static PCI_DEVICE **DeviceTail = &DeviceList;
static uint32_t DeviceCount;

static const ACPI_ECAM_REGION *EcamRegions;
static uint32_t EcamRegionCount;

static volatile uint8_t *EcamAddress(uint16_t Segment, uint8_t Bus, uint8_t Dev, uint8_t Fn, uint16_t Off)
{
    for (uint32_t i = 0; i < EcamRegionCount; i++) {
        const ACPI_ECAM_REGION *R = &EcamRegions[i];
        if (R->Segment == Segment && Bus >= R->StartBus && Bus <= R->EndBus) {
            uint64_t Pa = R->BaseAddress + ((uint64_t)Bus << 20) + ((uint64_t)Dev << 15) +
                          ((uint64_t)Fn << 12) + Off;
            return MmPhysToVirt(Pa);
        }
    }
    return NULL;
}

static uint32_t LegacyAddress(uint8_t Bus, uint8_t Dev, uint8_t Fn, uint16_t Off)
{
    return 0x80000000u | ((uint32_t)Bus << 16) | ((uint32_t)Dev << 11) | ((uint32_t)Fn << 8) | (Off & 0xFC);
}

static uint32_t RawRead32(uint16_t Seg, uint8_t Bus, uint8_t Dev, uint8_t Fn, uint16_t Off)
{
    volatile uint8_t *P = EcamAddress(Seg, Bus, Dev, Fn, Off & ~3);
    if (P)
        return READ_REGISTER_ULONG(P);
    if (Seg != 0 || Off >= 256)
        return 0xFFFFFFFFu;
    WRITE_PORT_ULONG(LEGACY_ADDRESS, LegacyAddress(Bus, Dev, Fn, Off));
    return READ_PORT_ULONG(LEGACY_DATA);
}

static void RawWrite32(uint16_t Seg, uint8_t Bus, uint8_t Dev, uint8_t Fn, uint16_t Off, uint32_t V)
{
    volatile uint8_t *P = EcamAddress(Seg, Bus, Dev, Fn, Off & ~3);
    if (P) {
        WRITE_REGISTER_ULONG(P, V);
        return;
    }
    if (Seg != 0 || Off >= 256)
        return;
    WRITE_PORT_ULONG(LEGACY_ADDRESS, LegacyAddress(Bus, Dev, Fn, Off));
    WRITE_PORT_ULONG(LEGACY_DATA, V);
}

uint32_t HalPciReadConfig32(const PCI_DEVICE *D, uint16_t Off)
{
    return RawRead32(D->Segment, D->Bus, D->Device, D->Function, Off);
}

uint16_t HalPciReadConfig16(const PCI_DEVICE *D, uint16_t Off)
{
    return (uint16_t)(HalPciReadConfig32(D, Off & ~3) >> ((Off & 2) * 8));
}

uint8_t HalPciReadConfig8(const PCI_DEVICE *D, uint16_t Off)
{
    return (uint8_t)(HalPciReadConfig32(D, Off & ~3) >> ((Off & 3) * 8));
}

void HalPciWriteConfig32(const PCI_DEVICE *D, uint16_t Off, uint32_t V)
{
    RawWrite32(D->Segment, D->Bus, D->Device, D->Function, Off, V);
}

void HalPciWriteConfig16(const PCI_DEVICE *D, uint16_t Off, uint16_t V)
{
    // Read-modify-write of the containing dword. Careful with registers that
    // have write-1-to-clear bits next to this one (e.g. the status register
    // next to the command register): those bits are written back as 0 here.
    uint32_t Old = HalPciReadConfig32(D, Off & ~3);
    unsigned Shift = (Off & 2) * 8;
    uint32_t Keep = Old & ~(0xFFFFu << Shift);
    if ((Off & ~3) == PCI_CFG_COMMAND)
        Keep &= 0x0000FFFFu;   // never write status bits back (RW1C)
    RawWrite32(D->Segment, D->Bus, D->Device, D->Function, Off & ~3, Keep | ((uint32_t)V << Shift));
}

void HalPciEnable(const PCI_DEVICE *D, uint16_t Bits)
{
    uint16_t Cmd = HalPciReadConfig16(D, PCI_CFG_COMMAND);
    if ((Cmd & Bits) != Bits)
        HalPciWriteConfig16(D, PCI_CFG_COMMAND, Cmd | Bits);
}

uint8_t HalPciFindCapability(const PCI_DEVICE *D, uint8_t Id)
{
    if (!(HalPciReadConfig16(D, PCI_CFG_STATUS) & PCI_STATUS_CAP_LIST))
        return 0;
    uint8_t Ptr = HalPciReadConfig8(D, PCI_CFG_CAP_PTR) & 0xFC;
    for (int Guard = 0; Ptr && Guard < 48; Guard++) {
        if (HalPciReadConfig8(D, Ptr) == Id)
            return Ptr;
        Ptr = HalPciReadConfig8(D, Ptr + 1) & 0xFC;
    }
    return 0;
}

PCI_DEVICE *HalPciGetDevices(void)
{
    return DeviceList;
}

PCI_DEVICE *HalPciFindByClass(int ClassCode, int SubClass, int ProgIf, PCI_DEVICE *After)
{
    for (PCI_DEVICE *D = After ? After->Next : DeviceList; D; D = D->Next) {
        if ((ClassCode < 0 || D->ClassCode == ClassCode) && (SubClass < 0 || D->SubClass == SubClass) &&
            (ProgIf < 0 || D->ProgIf == ProgIf))
            return D;
    }
    return NULL;
}

// Decodes and sizes the BARs (PCI Local Bus Specification 3.0, 6.2.5.1).
// Decoding is switched off while a BAR holds the all-ones sizing pattern.
static void SizeBars(PCI_DEVICE *D, unsigned Count)
{
    uint16_t Cmd = HalPciReadConfig16(D, PCI_CFG_COMMAND);
    HalPciWriteConfig16(D, PCI_CFG_COMMAND, Cmd & ~(PCI_COMMAND_IO | PCI_COMMAND_MEMORY));

    for (unsigned i = 0; i < Count; i++) {
        uint16_t Off = PCI_CFG_BAR0 + i * 4;
        uint32_t Orig = HalPciReadConfig32(D, Off);
        PCI_BAR *B = &D->Bars[i];

        if (Orig & 1) {                       // I/O space
            HalPciWriteConfig32(D, Off, 0xFFFFFFFFu);
            uint32_t Mask = HalPciReadConfig32(D, Off) & 0xFFFFFFFCu;
            HalPciWriteConfig32(D, Off, Orig);
            B->Io = true;
            B->Base = Orig & 0xFFFFFFFCu;
            B->Size = Mask ? (uint16_t)(~(Mask | 0xFFFF0000u) + 1) : 0;
            if (!B->Size)
                B->Base = 0;
            continue;
        }

        unsigned Type = (Orig >> 1) & 3;
        B->Prefetchable = Orig & 8;
        if (Type == 2 && i + 1 < Count) {     // 64-bit memory BAR
            uint32_t OrigHi = HalPciReadConfig32(D, Off + 4);
            HalPciWriteConfig32(D, Off, 0xFFFFFFFFu);
            HalPciWriteConfig32(D, Off + 4, 0xFFFFFFFFu);
            uint64_t Mask = ((uint64_t)HalPciReadConfig32(D, Off + 4) << 32) |
                            (HalPciReadConfig32(D, Off) & 0xFFFFFFF0u);
            HalPciWriteConfig32(D, Off, Orig);
            HalPciWriteConfig32(D, Off + 4, OrigHi);
            B->Mem64 = true;
            B->Base = ((uint64_t)OrigHi << 32) | (Orig & 0xFFFFFFF0u);
            B->Size = Mask ? ~Mask + 1 : 0;
            i++;                              // the next slot is the high half
        } else {
            HalPciWriteConfig32(D, Off, 0xFFFFFFFFu);
            uint32_t Mask = HalPciReadConfig32(D, Off) & 0xFFFFFFF0u;
            HalPciWriteConfig32(D, Off, Orig);
            B->Base = Orig & 0xFFFFFFF0u;
            B->Size = Mask ? (uint32_t)(~Mask + 1) : 0;
        }
        if (!B->Size)
            B->Base = 0;
    }

    HalPciWriteConfig16(D, PCI_CFG_COMMAND, Cmd);
}

static void AddFunction(uint16_t Seg, uint8_t Bus, uint8_t Dev, uint8_t Fn)
{
    PCI_DEVICE *D = ExAllocatePoolWithTag(sizeof(*D), PCI_POOL_TAG);
    if (!D)
        return;
    memset(D, 0, sizeof(*D));
    D->Segment = Seg;
    D->Bus = Bus;
    D->Device = Dev;
    D->Function = Fn;
    uint32_t Id = HalPciReadConfig32(D, PCI_CFG_VENDOR_ID);
    D->VendorId = (uint16_t)Id;
    D->DeviceId = (uint16_t)(Id >> 16);
    uint32_t Class = HalPciReadConfig32(D, PCI_CFG_REVISION);
    D->RevisionId = (uint8_t)Class;
    D->ProgIf = (uint8_t)(Class >> 8);
    D->SubClass = (uint8_t)(Class >> 16);
    D->ClassCode = (uint8_t)(Class >> 24);
    D->HeaderType = HalPciReadConfig8(D, PCI_CFG_HEADER_TYPE) & 0x7F;
    D->InterruptLine = HalPciReadConfig8(D, PCI_CFG_INT_LINE);
    D->InterruptPin = HalPciReadConfig8(D, PCI_CFG_INT_PIN);
    if (D->HeaderType == 0)
        SizeBars(D, 6);
    else if (D->HeaderType == 1)
        SizeBars(D, 2);

    *DeviceTail = D;
    DeviceTail = &D->Next;
    DeviceCount++;
}

static void ScanBus(uint16_t Seg, uint8_t Bus)
{
    for (uint8_t Dev = 0; Dev < 32; Dev++) {
        if ((RawRead32(Seg, Bus, Dev, 0, 0) & 0xFFFF) == 0xFFFF)
            continue;
        uint8_t Header = (uint8_t)(RawRead32(Seg, Bus, Dev, 0, PCI_CFG_HEADER_TYPE & ~3) >> 16);
        uint8_t Functions = (Header & 0x80) ? 8 : 1;
        for (uint8_t Fn = 0; Fn < Functions; Fn++) {
            if ((RawRead32(Seg, Bus, Dev, Fn, 0) & 0xFFFF) != 0xFFFF)
                AddFunction(Seg, Bus, Dev, Fn);
        }
    }
}

const char *HalPciClassName(uint8_t C, uint8_t S, uint8_t P)
{
    switch (C) {
    case 0x01:
        switch (S) {
        case 0x00: return "SCSI controller";
        case 0x01: return "IDE controller";
        case 0x05: return "ATA controller";
        case 0x06: return P == 0x01 ? "SATA controller (AHCI)" : "SATA controller";
        case 0x07: return "SAS controller";
        case 0x08: return P == 0x02 ? "NVMe controller" : "NVM controller";
        default:   return "storage controller";
        }
    case 0x02: return S == 0x00 ? "Ethernet controller" : "network controller";
    case 0x03: return S == 0x00 ? "VGA display controller" : "display controller";
    case 0x04: return S == 0x03 ? "audio device (HD Audio)" : "multimedia controller";
    case 0x05: return "memory controller";
    case 0x06:
        switch (S) {
        case 0x00: return "host bridge";
        case 0x01: return "ISA bridge";
        case 0x04: return "PCI-to-PCI bridge";
        default:   return "bridge";
        }
    case 0x07: return "communication controller";
    case 0x08: return "system peripheral";
    case 0x09: return "input controller";
    case 0x0C:
        switch (S) {
        case 0x03:
            switch (P) {
            case 0x00: return "USB UHCI controller";
            case 0x10: return "USB OHCI controller";
            case 0x20: return "USB EHCI controller";
            case 0x30: return "USB xHCI controller";
            default:   return "USB controller";
            }
        case 0x05: return "SMBus controller";
        default:   return "serial bus controller";
        }
    case 0x0D: return "wireless controller";
    default:   return "device";
    }
}

void HalPciInitialize(void)
{
    if (DeviceList)
        return;

    EcamRegionCount = HalAcpiGetEcamRegions(&EcamRegions);
    // Only use ECAM windows that the direct map covers (the low 4 GiB are
    // always mapped). Others fall back to the legacy mechanism.
    static ACPI_ECAM_REGION Usable[ACPI_MAX_ECAM];
    uint32_t N = 0;
    for (uint32_t i = 0; i < EcamRegionCount; i++) {
        const ACPI_ECAM_REGION *R = &EcamRegions[i];
        uint64_t End = R->BaseAddress + ((uint64_t)(R->EndBus + 1) << 20);
        if (End <= (4ULL << 30))
            Usable[N++] = *R;
        else
            KdPrint("pci: ECAM window at %p is above 4 GiB, not used yet\n", (void *)R->BaseAddress);
    }
    EcamRegions = Usable;
    EcamRegionCount = N;

    if (EcamRegionCount) {
        for (uint32_t i = 0; i < EcamRegionCount; i++)
            for (unsigned Bus = EcamRegions[i].StartBus; Bus <= EcamRegions[i].EndBus; Bus++)
                ScanBus(EcamRegions[i].Segment, (uint8_t)Bus);
    } else {
        for (unsigned Bus = 0; Bus < 256; Bus++)
            ScanBus(0, (uint8_t)Bus);
    }

    KdPrint("pci: %u function(s) found using %s\n", DeviceCount,
            EcamRegionCount ? "ECAM (MCFG)" : "configuration mechanism #1");
    for (PCI_DEVICE *D = DeviceList; D; D = D->Next) {
        KdPrint("pci:   %04x:%02x:%02x.%u %04x:%04x class %02x.%02x.%02x %s\n", D->Segment, D->Bus,
                D->Device, D->Function, D->VendorId, D->DeviceId, D->ClassCode, D->SubClass,
                D->ProgIf, HalPciClassName(D->ClassCode, D->SubClass, D->ProgIf));
    }
}
