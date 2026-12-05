// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// AHCI (SATA) host controller driver: ATA disks and ATAPI CD/DVD drives.
// Written from the public Serial ATA AHCI 1.3.1 specification (register
// layout, command list / FIS / command table structures, port start and
// stop sequences) and the SATA specification (Register H2D FIS).
//
// Polled for now: interrupts stay disabled on the HBA. One command slot per
// port and a 64 KiB bounce buffer for data.

#include "../ata/ata.h"
#include <onoos/pci.h>
#include <onoos/ioaccess.h>
#include <onoos/mm.h>

// HBA registers.
#define HBA_CAP     0x00
#define HBA_GHC     0x04
#define HBA_IS      0x08
#define HBA_PI      0x0C
#define HBA_VS      0x10
#define HBA_CAP2    0x24
#define HBA_BOHC    0x28

#define CAP_S64A    (1u << 31)
#define CAP_SSS     (1u << 27)
#define GHC_AE      (1u << 31)
#define GHC_IE      (1u << 1)
#define CAP2_BOH    (1u << 0)
#define BOHC_BOS    (1u << 0)
#define BOHC_OOS    (1u << 1)
#define BOHC_BB     (1u << 4)

// Port registers (offset from 0x100 + port * 0x80).
#define PX_CLB      0x00
#define PX_CLBU     0x04
#define PX_FB       0x08
#define PX_FBU      0x0C
#define PX_IS       0x10
#define PX_IE       0x14
#define PX_CMD      0x18
#define PX_TFD      0x20
#define PX_SIG      0x24
#define PX_SSTS     0x28
#define PX_SCTL     0x2C
#define PX_SERR     0x30
#define PX_CI       0x38

#define PXCMD_ST    (1u << 0)
#define PXCMD_SUD   (1u << 1)
#define PXCMD_POD   (1u << 2)
#define PXCMD_FRE   (1u << 4)
#define PXCMD_FR    (1u << 14)
#define PXCMD_CR    (1u << 15)
#define PXCMD_ATAPI (1u << 24)

#define PXIS_TFES   (1u << 30)

#define SIG_ATA     0x00000101u
#define SIG_ATAPI   0xEB140101u

#define FIS_TYPE_REG_H2D 0x27

#define BOUNCE_BYTES (64 * 1024)
#define CMD_TIMEOUT_US 10000000ULL

typedef struct {
    uint32_t Flags;        // CFL 4:0, A 5, W 6, P 7, R 8, B 9, C 10, PMP 15:12, PRDTL 31:16
    uint32_t Prdbc;
    uint32_t Ctba;
    uint32_t Ctbau;
    uint32_t Reserved[4];
} AHCI_CMD_HEADER;

typedef struct {
    uint32_t Dba;
    uint32_t Dbau;
    uint32_t Reserved;
    uint32_t Dbc;          // byte count - 1 (bit 0 always 1), bit 31 = interrupt on completion
} AHCI_PRD;

typedef struct {
    uint8_t  Cfis[64];
    uint8_t  Acmd[16];
    uint8_t  Reserved[48];
    AHCI_PRD Prdt[1];
} AHCI_CMD_TABLE;

_Static_assert(sizeof(AHCI_CMD_HEADER) == 32, "AHCI command header");
_Static_assert(__builtin_offsetof(AHCI_CMD_TABLE, Prdt) == 0x80, "AHCI command table");

typedef struct {
    ATA_PORT Ata;              // must stay first
    volatile uint8_t *Hba;
    volatile uint8_t *Regs;
    unsigned Number;
    uint64_t MemPa;            // command list (1 KiB) + received FIS (256 B) + command table
    AHCI_CMD_HEADER *CmdList;
    AHCI_CMD_TABLE *CmdTable;
    uint64_t BouncePa;
    uint8_t *Bounce;
} AHCI_PORT;

static uint32_t PortRead(AHCI_PORT *P, uint32_t Reg) { return READ_REGISTER_ULONG(P->Regs + Reg); }
static void PortWrite(AHCI_PORT *P, uint32_t Reg, uint32_t V) { WRITE_REGISTER_ULONG(P->Regs + Reg, V); }
static uint32_t HbaRead(volatile uint8_t *Hba, uint32_t Reg) { return READ_REGISTER_ULONG(Hba + Reg); }
static void HbaWrite(volatile uint8_t *Hba, uint32_t Reg, uint32_t V) { WRITE_REGISTER_ULONG(Hba + Reg, V); }

// Waits until (register & Mask) == Value; returns false on timeout.
static bool WaitPort(AHCI_PORT *P, uint32_t Reg, uint32_t Mask, uint32_t Value, uint32_t TimeoutUs)
{
    for (uint32_t t = 0; t <= TimeoutUs; t += 10) {
        if ((PortRead(P, Reg) & Mask) == Value)
            return true;
        IopStall(10);
    }
    return false;
}

static bool StopPort(AHCI_PORT *P)
{
    uint32_t Cmd = PortRead(P, PX_CMD);
    if (Cmd & PXCMD_ST)
        PortWrite(P, PX_CMD, Cmd & ~PXCMD_ST);
    if (!WaitPort(P, PX_CMD, PXCMD_CR, 0, 500000))
        return false;
    Cmd = PortRead(P, PX_CMD);
    if (Cmd & PXCMD_FRE)
        PortWrite(P, PX_CMD, Cmd & ~PXCMD_FRE);
    return WaitPort(P, PX_CMD, PXCMD_FR, 0, 500000);
}

static bool StartPort(AHCI_PORT *P)
{
    if (!WaitPort(P, PX_TFD, ATA_SR_BSY | ATA_SR_DRQ, 0, 1000000))
        return false;
    PortWrite(P, PX_CMD, PortRead(P, PX_CMD) | PXCMD_FRE | PXCMD_ST);
    return true;
}

// Restarts the command engine after a task file error (AHCI 6.2.2.1).
static void RecoverPort(AHCI_PORT *P)
{
    StopPort(P);
    PortWrite(P, PX_SERR, 0xFFFFFFFFu);
    PortWrite(P, PX_IS, 0xFFFFFFFFu);
    PortWrite(P, PX_CMD, PortRead(P, PX_CMD) | PXCMD_FRE);
    StartPort(P);
}

// Issues one command in slot 0 and polls for its completion. Data (if any)
// goes through the bounce buffer.
static NTSTATUS Issue(AHCI_PORT *P, const uint8_t Fis[20], const uint8_t *Cdb, uint32_t Length, bool Write)
{
    if (Length > BOUNCE_BYTES)
        return STATUS_INVALID_PARAMETER;
    if (!WaitPort(P, PX_TFD, ATA_SR_BSY | ATA_SR_DRQ, 0, 1000000)) {
        RecoverPort(P);
        return STATUS_DEVICE_NOT_READY;
    }

    AHCI_CMD_TABLE *T = P->CmdTable;
    memset(T, 0, sizeof(*T));
    memcpy(T->Cfis, Fis, 20);
    if (Cdb)
        memcpy(T->Acmd, Cdb, 12);
    if (Length) {
        T->Prdt[0].Dba = (uint32_t)P->BouncePa;
        T->Prdt[0].Dbau = (uint32_t)(P->BouncePa >> 32);
        T->Prdt[0].Dbc = (Length - 1) | 1;
    }

    AHCI_CMD_HEADER *H = &P->CmdList[0];
    H->Flags = 5 /* CFL: 20-byte FIS */ | (Cdb ? (1u << 5) : 0) | (Write ? (1u << 6) : 0) |
               ((Length ? 1u : 0u) << 16);
    H->Prdbc = 0;
    IoMemoryBarrier();

    PortWrite(P, PX_IS, 0xFFFFFFFFu);
    PortWrite(P, PX_CI, 1);

    NTSTATUS Status = STATUS_IO_TIMEOUT;
    for (uint64_t t = 0; t < CMD_TIMEOUT_US; t += 5) {
        uint32_t Is = PortRead(P, PX_IS);
        if (Is & PXIS_TFES) {
            Status = STATUS_DEVICE_DATA_ERROR;
            break;
        }
        if (!(PortRead(P, PX_CI) & 1)) {
            Status = (PortRead(P, PX_TFD) & (ATA_SR_ERR | ATA_SR_DF)) ? STATUS_DEVICE_DATA_ERROR
                                                                      : STATUS_SUCCESS;
            break;
        }
        IopStall(5);
    }
    if (!NT_SUCCESS(Status)) {
        RecoverPort(P);
        return Status;
    }
    IoMemoryBarrier();
    return STATUS_SUCCESS;
}

static void BuildFis(uint8_t Fis[20], uint8_t Command, uint16_t Features, uint64_t Lba, uint16_t Count)
{
    memset(Fis, 0, 20);
    Fis[0] = FIS_TYPE_REG_H2D;
    Fis[1] = 0x80;                       // C: command register update
    Fis[2] = Command;
    Fis[3] = (uint8_t)Features;
    Fis[4] = (uint8_t)Lba;
    Fis[5] = (uint8_t)(Lba >> 8);
    Fis[6] = (uint8_t)(Lba >> 16);
    Fis[7] = 0x40;                       // device: LBA mode
    Fis[8] = (uint8_t)(Lba >> 24);
    Fis[9] = (uint8_t)(Lba >> 32);
    Fis[10] = (uint8_t)(Lba >> 40);
    Fis[11] = (uint8_t)(Features >> 8);
    Fis[12] = (uint8_t)Count;
    Fis[13] = (uint8_t)(Count >> 8);
}

static NTSTATUS AhciIdentify(ATA_PORT *Ata, bool Packet, void *Buffer)
{
    AHCI_PORT *P = (AHCI_PORT *)Ata;
    uint8_t Fis[20];
    BuildFis(Fis, Packet ? ATA_CMD_IDENTIFY_PACKET : ATA_CMD_IDENTIFY, 0, 0, 0);
    Fis[7] = 0;
    NTSTATUS Status = Issue(P, Fis, NULL, 512, false);
    if (NT_SUCCESS(Status))
        memcpy(Buffer, P->Bounce, 512);
    return Status;
}

static NTSTATUS AhciReadSectors(ATA_PORT *Ata, uint64_t Lba, uint32_t Count, void *Buffer)
{
    AHCI_PORT *P = (AHCI_PORT *)Ata;
    uint8_t Fis[20];
    if (Ata->Lba48) {
        BuildFis(Fis, ATA_CMD_READ_DMA_EXT, 0, Lba, (uint16_t)Count);
    } else {
        if (Lba + Count > (1u << 28))
            return STATUS_INVALID_PARAMETER;
        BuildFis(Fis, ATA_CMD_READ_DMA, 0, Lba & 0xFFFFFF, (uint16_t)Count);
        Fis[7] = 0x40 | (uint8_t)((Lba >> 24) & 0x0F);
        Fis[8] = Fis[9] = Fis[10] = 0;
    }
    uint32_t Bytes = Count * Ata->SectorSize;
    NTSTATUS Status = Issue(P, Fis, NULL, Bytes, false);
    if (NT_SUCCESS(Status))
        memcpy(Buffer, P->Bounce, Bytes);
    return Status;
}

static NTSTATUS AhciWriteSectors(ATA_PORT *Ata, uint64_t Lba, uint32_t Count, const void *Buffer)
{
    AHCI_PORT *P = (AHCI_PORT *)Ata;
    uint8_t Fis[20];
    if (Ata->Lba48) {
        BuildFis(Fis, ATA_CMD_WRITE_DMA_EXT, 0, Lba, (uint16_t)Count);
    } else {
        if (Lba + Count > (1u << 28))
            return STATUS_INVALID_PARAMETER;
        BuildFis(Fis, ATA_CMD_WRITE_DMA, 0, Lba & 0xFFFFFF, (uint16_t)Count);
        Fis[7] = 0x40 | (uint8_t)((Lba >> 24) & 0x0F);
        Fis[8] = Fis[9] = Fis[10] = 0;
    }
    uint32_t Bytes = Count * Ata->SectorSize;
    memcpy(P->Bounce, Buffer, Bytes);
    IoMemoryBarrier();
    NTSTATUS Status = Issue(P, Fis, NULL, Bytes, true);
    if (!NT_SUCCESS(Status))
        return Status;
    // Flush the drive's write cache (no data phase).
    BuildFis(Fis, Ata->Lba48 ? ATA_CMD_FLUSH_CACHE_EXT : ATA_CMD_FLUSH_CACHE, 0, 0, 0);
    Fis[7] = 0;
    return Issue(P, Fis, NULL, 0, false);
}

static NTSTATUS AhciPacket(ATA_PORT *Ata, const uint8_t Cdb[12], void *Buffer, uint32_t Length)
{
    AHCI_PORT *P = (AHCI_PORT *)Ata;
    uint8_t Fis[20];
    // Features bit 0 = DMA; the byte count limit (LBA mid/high) matters for PIO only.
    BuildFis(Fis, ATA_CMD_PACKET, Length ? 1 : 0, (uint64_t)0xFFFE << 8, 0);
    Fis[7] = 0;
    NTSTATUS Status = Issue(P, Fis, Cdb, Length, false);
    if (NT_SUCCESS(Status) && Length)
        memcpy(Buffer, P->Bounce, Length);
    return Status;
}

// BIOS/OS handoff (AHCI 10.6) when the firmware still claims the HBA.
static void TakeOwnership(volatile uint8_t *Hba)
{
    if (!(HbaRead(Hba, HBA_CAP2) & CAP2_BOH))
        return;
    HbaWrite(Hba, HBA_BOHC, HbaRead(Hba, HBA_BOHC) | BOHC_OOS);
    for (int t = 0; t < 25 && (HbaRead(Hba, HBA_BOHC) & BOHC_BOS); t++)
        IopStall(1000);
    if (HbaRead(Hba, HBA_BOHC) & BOHC_BB)
        for (int t = 0; t < 2000 && (HbaRead(Hba, HBA_BOHC) & BOHC_BOS); t++)
            IopStall(1000);
}

static bool LinkUp(AHCI_PORT *P)
{
    uint32_t Ssts = PortRead(P, PX_SSTS);
    return (Ssts & 0xF) == 3 && ((Ssts >> 8) & 0xF) == 1;
}

// COMRESET (AHCI 10.4.2) for a port whose link is not established.
static void ResetLink(AHCI_PORT *P)
{
    uint32_t Sctl = PortRead(P, PX_SCTL);
    PortWrite(P, PX_SCTL, (Sctl & ~0xFu) | 1);
    IopStall(1000);
    PortWrite(P, PX_SCTL, Sctl & ~0xFu);
    for (int t = 0; t < 100 && !LinkUp(P); t++)
        IopStall(1000);
    PortWrite(P, PX_SERR, 0xFFFFFFFFu);
}

static void SetupPort(DRIVER_OBJECT *Driver, const PCI_DEVICE *Pci, volatile uint8_t *Hba,
                      unsigned Number, bool Allow64)
{
    AHCI_PORT *P = ExAllocatePoolWithTag(sizeof(*P), IOP_TAG);
    if (!P)
        return;
    memset(P, 0, sizeof(*P));
    P->Hba = Hba;
    P->Regs = Hba + 0x100 + Number * 0x80;
    P->Number = Number;
    RtlFormatString(P->Ata.Location, sizeof(P->Ata.Location), "AHCI %02x:%02x.%u port %u",
                    Pci->Bus, Pci->Device, Pci->Function, Number);

    if (!StopPort(P)) {
        KdPrint("ahci: port %u does not stop, ignored\n", Number);
        ExFreePoolWithTag(P, IOP_TAG);
        return;
    }

    P->MemPa = MmAllocatePhysicalPages(1);
    P->BouncePa = MmAllocatePhysicalPages(BOUNCE_BYTES / PAGE_SIZE);
    if (!P->MemPa || !P->BouncePa ||
        (!Allow64 && (P->MemPa >= (4ULL << 30) || P->BouncePa + BOUNCE_BYTES > (4ULL << 30)))) {
        KdPrint("ahci: port %u: no suitable DMA memory\n", Number);
        return;   // pages stay allocated: harmless at boot
    }
    uint8_t *Mem = MmPhysToVirt(P->MemPa);
    memset(Mem, 0, PAGE_SIZE);
    P->CmdList = (AHCI_CMD_HEADER *)Mem;                 // 1 KiB aligned
    P->CmdTable = (AHCI_CMD_TABLE *)(Mem + 2048);        // 128-byte aligned
    P->Bounce = MmPhysToVirt(P->BouncePa);
    uint64_t FisPa = P->MemPa + 1024;                    // 256-byte aligned
    P->CmdList[0].Ctba = (uint32_t)(P->MemPa + 2048);
    P->CmdList[0].Ctbau = (uint32_t)((P->MemPa + 2048) >> 32);

    PortWrite(P, PX_CLB, (uint32_t)P->MemPa);
    PortWrite(P, PX_CLBU, (uint32_t)(P->MemPa >> 32));
    PortWrite(P, PX_FB, (uint32_t)FisPa);
    PortWrite(P, PX_FBU, (uint32_t)(FisPa >> 32));
    PortWrite(P, PX_IE, 0);
    PortWrite(P, PX_SERR, 0xFFFFFFFFu);
    PortWrite(P, PX_IS, 0xFFFFFFFFu);

    uint32_t Cmd = PortRead(P, PX_CMD) | PXCMD_FRE;
    if (HbaRead(Hba, HBA_CAP) & CAP_SSS)
        Cmd |= PXCMD_SUD | PXCMD_POD;
    PortWrite(P, PX_CMD, Cmd);

    if (!LinkUp(P))
        ResetLink(P);
    if (!LinkUp(P))
        return;   // nothing attached

    // Wait for the device's first D2H FIS to land the signature.
    WaitPort(P, PX_TFD, ATA_SR_BSY, 0, 2000000);
    uint32_t Sig = PortRead(P, PX_SIG);
    bool Atapi = Sig == SIG_ATAPI;
    if (Sig != SIG_ATA && Sig != SIG_ATAPI) {
        KdPrint("ahci: port %u: device signature %08x not supported\n", Number, Sig);
        return;
    }
    if (Atapi)
        PortWrite(P, PX_CMD, PortRead(P, PX_CMD) | PXCMD_ATAPI);
    if (!StartPort(P)) {
        KdPrint("ahci: port %u: device stays busy\n", Number);
        return;
    }

    P->Ata.Identify = AhciIdentify;
    P->Ata.ReadSectors = AhciReadSectors;
    P->Ata.WriteSectors = AhciWriteSectors;
    P->Ata.Packet = AhciPacket;
    P->Ata.MaxTransferBytes = BOUNCE_BYTES;
    AtaRegisterDevice(Driver, &P->Ata, Atapi);
}

static void StartController(DRIVER_OBJECT *Driver, PCI_DEVICE *Pci)
{
    const PCI_BAR *Abar = &Pci->Bars[5];
    volatile uint8_t *Hba = NULL;
    if (!Abar->Io && Abar->Base && Abar->Size >= 0x180)
        Hba = MmMapIoSpace(Abar->Base, Abar->Size, MmNonCached);
    if (!Hba) {
        KdPrint("ahci: %02x:%02x.%u: ABAR %p not usable\n", Pci->Bus, Pci->Device, Pci->Function,
                (void *)Abar->Base);
        return;
    }
    Pci->Claimed = true;
    HalPciEnable(Pci, PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER);

    TakeOwnership(Hba);
    HbaWrite(Hba, HBA_GHC, HbaRead(Hba, HBA_GHC) | GHC_AE);
    HbaWrite(Hba, HBA_GHC, HbaRead(Hba, HBA_GHC) & ~GHC_IE);   // polled

    uint32_t Cap = HbaRead(Hba, HBA_CAP);
    uint32_t Vs = HbaRead(Hba, HBA_VS);
    uint32_t Pi = HbaRead(Hba, HBA_PI);
    KdPrint("ahci: %02x:%02x.%u %04x:%04x, AHCI %u.%u%u, %u ports (implemented %08x), %s\n", Pci->Bus,
            Pci->Device, Pci->Function, Pci->VendorId, Pci->DeviceId, Vs >> 16, (Vs >> 8) & 0xFF, Vs & 0xFF,
            (Cap & 0x1F) + 1, Pi, (Cap & CAP_S64A) ? "64-bit DMA" : "32-bit DMA");

    for (unsigned i = 0; i < 32; i++)
        if (Pi & (1u << i))
            SetupPort(Driver, Pci, Hba, i, Cap & CAP_S64A);
    HbaWrite(Hba, HBA_IS, 0xFFFFFFFFu);
}

NTSTATUS AhciDriverEntry(DRIVER_OBJECT *Driver)
{
    Driver->MajorFunction[IRP_MJ_READ] = AtaDispatchRead;
    Driver->MajorFunction[IRP_MJ_WRITE] = AtaDispatchWrite;
    Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AtaDispatchDeviceControl;

    unsigned Found = 0;
    for (PCI_DEVICE *D = HalPciFindByClass(PCI_CLASS_STORAGE, PCI_SUBCLASS_SATA, PCI_PROGIF_AHCI, NULL); D;
         D = HalPciFindByClass(PCI_CLASS_STORAGE, PCI_SUBCLASS_SATA, PCI_PROGIF_AHCI, D)) {
        StartController(Driver, D);
        Found++;
    }
    return Found ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}
