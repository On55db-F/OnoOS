// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// PCI IDE controller driver (PIO): ATA disks and ATAPI CD/DVD drives on the
// legacy or native-mode channels of a PCI IDE function, such as the PIIX
// controllers that QEMU "pc" and VirtualBox use by default for the optical
// drive. Polled, with device interrupts masked (nIEN).
//
// References: the public ATA/ATAPI-6/ACS drafts (command block and control
// block registers, PIO data-in protocol, PACKET protocol, device signature
// after IDENTIFY DEVICE is aborted) and the PCI IDE Controller Specification
// (programming interface bits, legacy port assignment).

#include "../ata/ata.h"
#include <onoos/pci.h>
#include <onoos/ioaccess.h>

// Command block registers (offset from the channel's command base).
#define REG_DATA     0
#define REG_ERROR    1
#define REG_FEATURES 1
#define REG_COUNT    2
#define REG_LBA0     3
#define REG_LBA1     4
#define REG_LBA2     5
#define REG_DEVICE   6
#define REG_STATUS   7
#define REG_COMMAND  7
// Control block register (offset from the channel's control base).
#define REG_ALT_STATUS 0
#define REG_CONTROL    0

#define CTRL_NIEN 0x02
#define CTRL_SRST 0x04

typedef struct {
    uint16_t Cmd;
    uint16_t Ctrl;
    KMUTEX Lock;               // one command at a time on the shared task file
} IDE_CHANNEL;

typedef struct {
    ATA_PORT Ata;              // must stay first
    IDE_CHANNEL *Channel;
    uint8_t Slave;             // 0 = master, 1 = slave
} IDE_PORT;

static uint8_t In(IDE_CHANNEL *C, uint8_t Reg) { return READ_PORT_UCHAR(C->Cmd + Reg); }
static void Out(IDE_CHANNEL *C, uint8_t Reg, uint8_t V) { WRITE_PORT_UCHAR(C->Cmd + Reg, V); }
static uint8_t AltStatus(IDE_CHANNEL *C) { return READ_PORT_UCHAR(C->Ctrl + REG_ALT_STATUS); }

static void ReadWords(uint16_t Port, void *Buffer, uint32_t Words)
{
    __asm__ volatile("rep insw" : "+D"(Buffer), "+c"(Words) : "d"(Port) : "memory");
}

static void WriteWords(uint16_t Port, const void *Buffer, uint32_t Words)
{
    __asm__ volatile("rep outsw" : "+S"(Buffer), "+c"(Words) : "d"(Port) : "memory");
}

static void Delay400ns(IDE_CHANNEL *C)
{
    for (int i = 0; i < 5; i++)
        (void)AltStatus(C);
}

// Waits for BSY to clear; returns the status, or 0xFF on timeout/no device.
static uint8_t WaitNotBusy(IDE_CHANNEL *C, uint32_t TimeoutUs)
{
    for (uint32_t t = 0; t <= TimeoutUs; t += 10) {
        uint8_t S = AltStatus(C);
        if (S == 0xFF)
            return 0xFF;
        if (!(S & ATA_SR_BSY))
            return In(C, REG_STATUS);
        IopStall(10);
    }
    return 0xFF;
}

static bool Select(IDE_PORT *P, uint8_t Head)
{
    IDE_CHANNEL *C = P->Channel;
    if (WaitNotBusy(C, 1000000) == 0xFF)
        return false;
    Out(C, REG_DEVICE, (uint8_t)(0xA0 | (P->Slave << 4) | Head));
    Delay400ns(C);
    return WaitNotBusy(C, 1000000) != 0xFF;
}

// Waits for DRQ after a command; maps errors to NTSTATUS.
static NTSTATUS WaitData(IDE_CHANNEL *C)
{
    uint8_t S = WaitNotBusy(C, 10000000);
    if (S == 0xFF)
        return STATUS_IO_TIMEOUT;
    if (S & (ATA_SR_ERR | ATA_SR_DF))
        return STATUS_DEVICE_DATA_ERROR;
    if (!(S & ATA_SR_DRQ))
        return STATUS_IO_DEVICE_ERROR;
    return STATUS_SUCCESS;
}

static NTSTATUS IdeIdentify(ATA_PORT *Ata, bool Packet, void *Buffer)
{
    IDE_PORT *P = (IDE_PORT *)Ata;
    IDE_CHANNEL *C = P->Channel;
    if (!Select(P, 0))
        return STATUS_NO_SUCH_DEVICE;
    Out(C, REG_COUNT, 0);
    Out(C, REG_LBA0, 0);
    Out(C, REG_LBA1, 0);
    Out(C, REG_LBA2, 0);
    Out(C, REG_COMMAND, Packet ? ATA_CMD_IDENTIFY_PACKET : ATA_CMD_IDENTIFY);
    Delay400ns(C);
    NTSTATUS Status = WaitData(C);
    if (!NT_SUCCESS(Status))
        return Status;
    ReadWords(C->Cmd + REG_DATA, Buffer, 256);
    return STATUS_SUCCESS;
}

static NTSTATUS IdeReadSectors(ATA_PORT *Ata, uint64_t Lba, uint32_t Count, void *Buffer)
{
    IDE_PORT *P = (IDE_PORT *)Ata;
    IDE_CHANNEL *C = P->Channel;
    bool Ext = Ata->Lba48 && (Lba + Count > 0x0FFFFFFF || Count > 256);
    if (!Ext && (Lba + Count > 0x10000000 || Count > 256))
        return STATUS_INVALID_PARAMETER;

    if (!Select(P, Ext ? 0x40 : (uint8_t)(0x40 | ((Lba >> 24) & 0x0F))))
        return STATUS_DEVICE_NOT_READY;
    if (Ext) {
        Out(C, REG_COUNT, (uint8_t)(Count >> 8));
        Out(C, REG_LBA0, (uint8_t)(Lba >> 24));
        Out(C, REG_LBA1, (uint8_t)(Lba >> 32));
        Out(C, REG_LBA2, (uint8_t)(Lba >> 40));
    }
    Out(C, REG_COUNT, (uint8_t)Count);
    Out(C, REG_LBA0, (uint8_t)Lba);
    Out(C, REG_LBA1, (uint8_t)(Lba >> 8));
    Out(C, REG_LBA2, (uint8_t)(Lba >> 16));
    Out(C, REG_COMMAND, Ext ? ATA_CMD_READ_SECTORS_EXT : ATA_CMD_READ_SECTORS);
    Delay400ns(C);

    uint8_t *Dst = Buffer;
    uint32_t Words = Ata->SectorSize / 2;
    for (uint32_t i = 0; i < Count; i++) {
        NTSTATUS Status = WaitData(C);
        if (!NT_SUCCESS(Status))
            return Status;
        ReadWords(C->Cmd + REG_DATA, Dst, Words);
        Dst += Ata->SectorSize;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS IdeWriteSectors(ATA_PORT *Ata, uint64_t Lba, uint32_t Count, const void *Buffer)
{
    IDE_PORT *P = (IDE_PORT *)Ata;
    IDE_CHANNEL *C = P->Channel;
    bool Ext = Ata->Lba48 && (Lba + Count > 0x0FFFFFFF || Count > 256);
    if (!Ext && (Lba + Count > 0x10000000 || Count > 256))
        return STATUS_INVALID_PARAMETER;

    if (!Select(P, Ext ? 0x40 : (uint8_t)(0x40 | ((Lba >> 24) & 0x0F))))
        return STATUS_DEVICE_NOT_READY;
    if (Ext) {
        Out(C, REG_COUNT, (uint8_t)(Count >> 8));
        Out(C, REG_LBA0, (uint8_t)(Lba >> 24));
        Out(C, REG_LBA1, (uint8_t)(Lba >> 32));
        Out(C, REG_LBA2, (uint8_t)(Lba >> 40));
    }
    Out(C, REG_COUNT, (uint8_t)Count);
    Out(C, REG_LBA0, (uint8_t)Lba);
    Out(C, REG_LBA1, (uint8_t)(Lba >> 8));
    Out(C, REG_LBA2, (uint8_t)(Lba >> 16));
    Out(C, REG_COMMAND, Ext ? ATA_CMD_WRITE_SECTORS_EXT : ATA_CMD_WRITE_SECTORS);
    Delay400ns(C);

    // PIO data-out: wait for DRQ before each sector (ACS-3 PIO data-out protocol).
    const uint8_t *Src = Buffer;
    uint32_t Words = Ata->SectorSize / 2;
    for (uint32_t i = 0; i < Count; i++) {
        NTSTATUS Status = WaitData(C);
        if (!NT_SUCCESS(Status))
            return Status;
        WriteWords(C->Cmd + REG_DATA, Src, Words);
        Src += Ata->SectorSize;
    }
    uint8_t S = WaitNotBusy(C, 10000000);
    if (S == 0xFF)
        return STATUS_IO_TIMEOUT;
    if (S & (ATA_SR_ERR | ATA_SR_DF))
        return STATUS_DEVICE_DATA_ERROR;

    // Flush the drive's write cache.
    Out(C, REG_COMMAND, Ext ? ATA_CMD_FLUSH_CACHE_EXT : ATA_CMD_FLUSH_CACHE);
    Delay400ns(C);
    S = WaitNotBusy(C, 30000000);
    if (S == 0xFF)
        return STATUS_IO_TIMEOUT;
    return (S & (ATA_SR_ERR | ATA_SR_DF)) ? STATUS_DEVICE_DATA_ERROR : STATUS_SUCCESS;
}

static NTSTATUS IdePacket(ATA_PORT *Ata, const uint8_t Cdb[12], void *Buffer, uint32_t Length)
{
    IDE_PORT *P = (IDE_PORT *)Ata;
    IDE_CHANNEL *C = P->Channel;
    if (!Select(P, 0))
        return STATUS_DEVICE_NOT_READY;
    uint16_t Limit = Length > 0xF800 ? 0xF800 : (uint16_t)(Length ? Length : 2);
    Out(C, REG_FEATURES, 0);                    // PIO
    Out(C, REG_LBA1, (uint8_t)Limit);
    Out(C, REG_LBA2, (uint8_t)(Limit >> 8));
    Out(C, REG_COMMAND, ATA_CMD_PACKET);
    Delay400ns(C);
    NTSTATUS Status = WaitData(C);
    if (!NT_SUCCESS(Status))
        return Status;
    WriteWords(C->Cmd + REG_DATA, Cdb, 6);
    Delay400ns(C);

    uint8_t *Dst = Buffer;
    uint32_t Done = 0;
    for (;;) {
        uint8_t S = WaitNotBusy(C, 10000000);
        if (S == 0xFF)
            return STATUS_IO_TIMEOUT;
        if (S & (ATA_SR_ERR | ATA_SR_DF))
            return STATUS_DEVICE_DATA_ERROR;   // CHECK CONDITION
        if (!(S & ATA_SR_DRQ))
            break;                              // command complete
        uint32_t Bytes = In(C, REG_LBA1) | ((uint32_t)In(C, REG_LBA2) << 8);
        uint32_t Take = Bytes;
        if (Take > Length - Done)
            Take = Length - Done;
        ReadWords(C->Cmd + REG_DATA, Dst + Done, Take / 2);
        if (Take & 1) {                         // odd tail
            uint16_t W;
            ReadWords(C->Cmd + REG_DATA, &W, 1);
            Dst[Done + Take - 1] = (uint8_t)W;
        }
        for (uint32_t Extra = (Take + 1) / 2; Extra < (Bytes + 1) / 2; Extra++) {
            uint16_t W;                         // drain what does not fit
            ReadWords(C->Cmd + REG_DATA, &W, 1);
        }
        Done += Take;
        Delay400ns(C);
    }
    return Done == Length ? STATUS_SUCCESS : STATUS_IO_DEVICE_ERROR;
}

// Returns the device kind on this channel position: 0 none, 1 ATA, 2 ATAPI.
static int Probe(IDE_PORT *P)
{
    IDE_CHANNEL *C = P->Channel;
    if (AltStatus(C) == 0xFF)
        return 0;                               // floating bus
    Out(C, REG_DEVICE, (uint8_t)(0xA0 | (P->Slave << 4)));
    Delay400ns(C);
    // A present device latches what we write to the LBA registers.
    Out(C, REG_LBA0, 0x55);
    Out(C, REG_COUNT, 0xAA);
    if (In(C, REG_LBA0) != 0x55 || In(C, REG_COUNT) != 0xAA)
        return 0;
    if (WaitNotBusy(C, 2000000) == 0xFF)
        return 0;

    Out(C, REG_LBA1, 0);
    Out(C, REG_LBA2, 0);
    Out(C, REG_COMMAND, ATA_CMD_IDENTIFY);
    Delay400ns(C);
    if (In(C, REG_STATUS) == 0)
        return 0;
    uint8_t S = WaitNotBusy(C, 2000000);
    uint8_t Mid = In(C, REG_LBA1), High = In(C, REG_LBA2);
    if ((Mid == 0x14 && High == 0xEB) || (Mid == 0x69 && High == 0x96))
        return 2;                               // packet device: IDENTIFY aborted
    if (S == 0xFF || (S & ATA_SR_ERR) || Mid || High)
        return 0;
    // Discard the IDENTIFY data; AtaRegisterDevice asks again.
    if (!NT_SUCCESS(WaitData(C)))
        return 0;
    uint16_t Junk[256];
    ReadWords(C->Cmd + REG_DATA, Junk, 256);
    return 1;
}

static void StartChannel(DRIVER_OBJECT *Driver, const PCI_DEVICE *Pci, unsigned Index, uint16_t Cmd,
                         uint16_t Ctrl)
{
    IDE_CHANNEL *C = ExAllocatePoolWithTag(sizeof(*C), IOP_TAG);
    if (!C)
        return;
    C->Cmd = Cmd;
    C->Ctrl = Ctrl;
    KeInitializeMutex(&C->Lock, 0);
    WRITE_PORT_UCHAR(Ctrl + REG_CONTROL, CTRL_NIEN);   // polled: no device interrupts

    for (uint8_t Slave = 0; Slave < 2; Slave++) {
        IDE_PORT *P = ExAllocatePoolWithTag(sizeof(*P), IOP_TAG);
        if (!P)
            return;
        memset(P, 0, sizeof(*P));
        P->Channel = C;
        P->Slave = Slave;
        P->Ata.Lock = &C->Lock;
        // The master may already be serving requests while the slave is probed.
        KeWaitForSingleObject(&C->Lock, Executive, KernelMode, false, NULL);
        int Kind = Probe(P);
        KeReleaseMutex(&C->Lock, false);
        if (!Kind) {
            ExFreePoolWithTag(P, IOP_TAG);
            continue;
        }
        RtlFormatString(P->Ata.Location, sizeof(P->Ata.Location), "IDE %02x:%02x.%u %s %s", Pci->Bus,
                        Pci->Device, Pci->Function, Index ? "secondary" : "primary",
                        Slave ? "slave" : "master");
        P->Ata.Identify = IdeIdentify;
        P->Ata.ReadSectors = IdeReadSectors;
        P->Ata.WriteSectors = IdeWriteSectors;
        P->Ata.Packet = IdePacket;
        P->Ata.MaxTransferBytes = 64 * 1024;
        if (!NT_SUCCESS(AtaRegisterDevice(Driver, &P->Ata, Kind == 2)))
            ExFreePoolWithTag(P, IOP_TAG);
    }
}

NTSTATUS PciIdeDriverEntry(DRIVER_OBJECT *Driver)
{
    Driver->MajorFunction[IRP_MJ_READ] = AtaDispatchRead;
    Driver->MajorFunction[IRP_MJ_WRITE] = AtaDispatchWrite;
    Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AtaDispatchDeviceControl;

    unsigned Found = 0;
    for (PCI_DEVICE *D = HalPciFindByClass(PCI_CLASS_STORAGE, PCI_SUBCLASS_IDE, -1, NULL); D;
         D = HalPciFindByClass(PCI_CLASS_STORAGE, PCI_SUBCLASS_IDE, -1, D)) {
        D->Claimed = true;
        HalPciEnable(D, PCI_COMMAND_IO);
        KdPrint("pciide: %02x:%02x.%u %04x:%04x, programming interface %02x\n", D->Bus, D->Device,
                D->Function, D->VendorId, D->DeviceId, D->ProgIf);
        for (unsigned Ch = 0; Ch < 2; Ch++) {
            bool Native = D->ProgIf & (Ch ? 0x04 : 0x01);
            uint16_t Cmd = Ch ? 0x170 : 0x1F0, Ctrl = Ch ? 0x376 : 0x3F6;
            if (Native) {
                const PCI_BAR *B0 = &D->Bars[Ch * 2], *B1 = &D->Bars[Ch * 2 + 1];
                if (!B0->Io || !B1->Io || !B0->Base || !B1->Base)
                    continue;
                Cmd = (uint16_t)B0->Base;
                Ctrl = (uint16_t)(B1->Base + 2);
            }
            StartChannel(Driver, D, Ch, Cmd, Ctrl);
        }
        Found++;
    }
    return Found ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}
