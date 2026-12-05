// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Shared ATA / ATAPI device layer used by the AHCI and PCI IDE drivers. A
// controller driver provides an ATA_PORT with three primitives; this layer
// identifies the device, creates the disk or CD-ROM device object and
// handles IRP_MJ_READ, IRP_MJ_WRITE and IRP_MJ_DEVICE_CONTROL for it.
//
// Command set references: ATA/ATAPI Command Set (ACS-3) public drafts
// (IDENTIFY DEVICE, IDENTIFY PACKET DEVICE, READ DMA EXT, READ SECTORS),
// SCSI Multimedia Commands (MMC) and SCSI Block Commands (READ(10), READ
// CAPACITY(10), TEST UNIT READY, REQUEST SENSE).

#ifndef ONOOS_DRIVERS_ATA_H
#define ONOOS_DRIVERS_ATA_H

#include <onoos/iop.h>
#include <onoos/ke.h>

#define ATA_CMD_READ_SECTORS      0x20
#define ATA_CMD_READ_SECTORS_EXT  0x24
#define ATA_CMD_READ_DMA_EXT      0x25
#define ATA_CMD_READ_DMA          0xC8
#define ATA_CMD_WRITE_SECTORS     0x30
#define ATA_CMD_WRITE_SECTORS_EXT 0x34
#define ATA_CMD_WRITE_DMA_EXT     0x35
#define ATA_CMD_WRITE_DMA         0xCA
#define ATA_CMD_FLUSH_CACHE       0xE7
#define ATA_CMD_FLUSH_CACHE_EXT   0xEA
#define ATA_CMD_PACKET            0xA0
#define ATA_CMD_IDENTIFY_PACKET   0xA1
#define ATA_CMD_IDENTIFY          0xEC

#define ATA_SR_BSY  0x80
#define ATA_SR_DRDY 0x40
#define ATA_SR_DF   0x20
#define ATA_SR_DRQ  0x08
#define ATA_SR_ERR  0x01

#define SCSI_TEST_UNIT_READY  0x00
#define SCSI_REQUEST_SENSE    0x03
#define SCSI_READ_CAPACITY10  0x25
#define SCSI_READ10           0x28

typedef struct ATA_PORT ATA_PORT;

struct ATA_PORT {
    // IDENTIFY DEVICE (Packet = false) or IDENTIFY PACKET DEVICE: 512 bytes.
    NTSTATUS (*Identify)(ATA_PORT *Port, bool Packet, void *Buffer);
    // Reads Count logical sectors of an ATA disk. Count * sector size never
    // exceeds MaxTransferBytes.
    NTSTATUS (*ReadSectors)(ATA_PORT *Port, uint64_t Lba, uint32_t Count, void *Buffer);
    // Writes Count logical sectors (same limits), then flushes the drive's
    // write cache so that the data is on the medium when it returns.
    NTSTATUS (*WriteSectors)(ATA_PORT *Port, uint64_t Lba, uint32_t Count, const void *Buffer);
    // Sends a 12-byte SCSI command packet with an optional data-in phase.
    // STATUS_DEVICE_DATA_ERROR means CHECK CONDITION (sense data available).
    NTSTATUS (*Packet)(ATA_PORT *Port, const uint8_t Cdb[12], void *Buffer, uint32_t Length);

    uint32_t MaxTransferBytes;
    char Location[32];             // for messages, e.g. "AHCI 00:1f.2 port 0"

    // Serialises commands on the hardware this port shares. Two PCI IDE
    // devices on one channel share its task-file registers, so the IDE driver
    // sets one mutex per channel; when NULL, AtaRegisterDevice creates one per
    // port (AHCI ports are independent). Every primitive above is called with
    // it held, so a request and its REQUEST SENSE stay together under SMP.
    KMUTEX *Lock;

    // Filled in by AtaRegisterDevice.
    bool Atapi;
    bool Lba48;
    uint32_t SectorSize;
    uint64_t SectorCount;
    char Model[41];
};

// Identifies the device behind Port and creates "\Device\HarddiskN\Partition0"
// or "\Device\CdRomN". Port must stay allocated for the device's lifetime.
NTSTATUS AtaRegisterDevice(DRIVER_OBJECT *Driver, ATA_PORT *Port, bool Atapi);

// Dispatch routines to install in the controller driver's object.
NTSTATUS AtaDispatchRead(DEVICE_OBJECT *Device, IRP *Irp);
NTSTATUS AtaDispatchWrite(DEVICE_OBJECT *Device, IRP *Irp);
NTSTATUS AtaDispatchDeviceControl(DEVICE_OBJECT *Device, IRP *Irp);

#endif
