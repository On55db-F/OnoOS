// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Shared ATA / ATAPI device layer (see ata.h).

#include "ata.h"

typedef struct {
    ATA_PORT *Port;
} ATA_DEVICE_EXTENSION;

static void CopyIdString(char *Out, const uint16_t *Words, unsigned Count)
{
    // IDENTIFY strings store two characters per word, high byte first.
    unsigned N = 0;
    for (unsigned i = 0; i < Count; i++) {
        Out[N++] = (char)(Words[i] >> 8);
        Out[N++] = (char)(Words[i] & 0xFF);
    }
    while (N && (Out[N - 1] == ' ' || Out[N - 1] == 0))
        N--;
    Out[N] = 0;
    for (unsigned i = 0; i < N; i++)
        if (Out[i] < 0x20 || Out[i] > 0x7E)
            Out[i] = '?';
}

static NTSTATUS RequestSense(ATA_PORT *Port, uint8_t *Key, uint8_t *Asc)
{
    uint8_t Cdb[12] = { SCSI_REQUEST_SENSE, 0, 0, 0, 18, 0 };
    uint8_t Sense[18];
    memset(Sense, 0, sizeof(Sense));
    NTSTATUS Status = Port->Packet(Port, Cdb, Sense, sizeof(Sense));
    *Key = Sense[2] & 0x0F;
    *Asc = Sense[12];
    return Status;
}

// Packet command with the usual retries for "unit attention" (media
// changed / reset) and "not ready, becoming ready".
static NTSTATUS PacketWithRetry(ATA_PORT *Port, const uint8_t Cdb[12], void *Buffer, uint32_t Length)
{
    NTSTATUS Status = STATUS_IO_DEVICE_ERROR;
    for (int Try = 0; Try < 8; Try++) {
        Status = Port->Packet(Port, Cdb, Buffer, Length);
        if (Status != STATUS_DEVICE_DATA_ERROR)
            return Status;
        uint8_t Key = 0, Asc = 0;
        if (!NT_SUCCESS(RequestSense(Port, &Key, &Asc)))
            return STATUS_IO_DEVICE_ERROR;
        if (Key == 0x02 && Asc == 0x3A)          // not ready, medium not present
            return STATUS_NO_MEDIA_IN_DEVICE;
        if (Key != 0x06 && Key != 0x02)          // unit attention / not ready: retry
            return STATUS_IO_DEVICE_ERROR;
        IopStall(Key == 0x02 ? 100000 : 1000);
    }
    return Status;
}

static NTSTATUS AtapiReadCapacity(ATA_PORT *Port)
{
    uint8_t Cdb[12] = { SCSI_READ_CAPACITY10 };
    uint8_t Data[8];
    NTSTATUS Status = PacketWithRetry(Port, Cdb, Data, sizeof(Data));
    if (!NT_SUCCESS(Status))
        return Status;
    uint32_t LastLba = ((uint32_t)Data[0] << 24) | ((uint32_t)Data[1] << 16) | ((uint32_t)Data[2] << 8) | Data[3];
    uint32_t Block = ((uint32_t)Data[4] << 24) | ((uint32_t)Data[5] << 16) | ((uint32_t)Data[6] << 8) | Data[7];
    if (Block == 0 || Block > 4096)
        Block = 2048;
    Port->SectorSize = Block;
    Port->SectorCount = (uint64_t)LastLba + 1;
    return STATUS_SUCCESS;
}

static void Lock(ATA_PORT *Port)
{
    KeWaitForSingleObject(Port->Lock, Executive, KernelMode, false, NULL);
}

static void Unlock(ATA_PORT *Port)
{
    KeReleaseMutex(Port->Lock, false);
}

static NTSTATUS RegisterLocked(DRIVER_OBJECT *Driver, ATA_PORT *Port, bool Atapi);

NTSTATUS AtaRegisterDevice(DRIVER_OBJECT *Driver, ATA_PORT *Port, bool Atapi)
{
    if (!Port->Lock) {
        Port->Lock = ExAllocatePoolWithTag(sizeof(KMUTEX), IOP_TAG);
        if (!Port->Lock)
            return STATUS_INSUFFICIENT_RESOURCES;
        KeInitializeMutex(Port->Lock, 0);
    }
    // The device object is created last, so no request can race with this.
    Lock(Port);
    NTSTATUS Status = RegisterLocked(Driver, Port, Atapi);
    Unlock(Port);
    return Status;
}

static NTSTATUS RegisterLocked(DRIVER_OBJECT *Driver, ATA_PORT *Port, bool Atapi)
{
    uint16_t *Id = ExAllocatePoolWithTag(512, IOP_TAG);
    if (!Id)
        return STATUS_INSUFFICIENT_RESOURCES;
    memset(Id, 0, 512);
    NTSTATUS Status = Port->Identify(Port, Atapi, Id);
    if (!NT_SUCCESS(Status)) {
        KdPrint("ata: %s: IDENTIFY%s failed (0x%08x)\n", Port->Location, Atapi ? " PACKET" : "",
                (uint32_t)Status);
        ExFreePoolWithTag(Id, IOP_TAG);
        return Status;
    }
    Port->Atapi = Atapi;
    CopyIdString(Port->Model, Id + 27, 20);

    if (!Atapi) {
        Port->Lba48 = (Id[83] & (1u << 10)) != 0;
        uint64_t Lba28 = Id[60] | ((uint32_t)Id[61] << 16);
        uint64_t Lba48 = Id[100] | ((uint64_t)Id[101] << 16) | ((uint64_t)Id[102] << 32) |
                         ((uint64_t)Id[103] << 48);
        Port->SectorCount = Port->Lba48 && Lba48 ? Lba48 : Lba28;
        Port->SectorSize = 512;
        // Word 106: bit 14 set and bit 15 clear = valid; bit 12 = logical
        // sector longer than 256 words, size in words 117-118.
        if ((Id[106] & 0xC000) == 0x4000 && (Id[106] & (1u << 12))) {
            uint32_t Words = Id[117] | ((uint32_t)Id[118] << 16);
            if (Words >= 256 && Words <= 8192)
                Port->SectorSize = Words * 2;
        }
        if (!(Id[49] & (1u << 9))) {
            KdPrint("ata: %s: \"%s\" has no LBA support, ignored\n", Port->Location, Port->Model);
            ExFreePoolWithTag(Id, IOP_TAG);
            return STATUS_NOT_SUPPORTED;
        }
    } else {
        Port->SectorSize = 2048;
        Port->SectorCount = 0;
        Status = AtapiReadCapacity(Port);
        if (!NT_SUCCESS(Status))
            KdPrint("ata: %s: \"%s\": no readable medium (0x%08x)\n", Port->Location, Port->Model,
                    (uint32_t)Status);
    }
    ExFreePoolWithTag(Id, IOP_TAG);

    char Name[IO_DEVICE_NAME_MAX];
    if (Atapi)
        RtlFormatString(Name, sizeof(Name), "\\Device\\CdRom%u", IopAllocateDiskNumber(true));
    else
        RtlFormatString(Name, sizeof(Name), "\\Device\\Harddisk%u\\Partition0", IopAllocateDiskNumber(false));

    DEVICE_OBJECT *Dev;
    Status = IoCreateDevice(Driver, sizeof(ATA_DEVICE_EXTENSION), Name,
                            Atapi ? FILE_DEVICE_CD_ROM : FILE_DEVICE_DISK,
                            Atapi ? FILE_REMOVABLE_MEDIA | FILE_READ_ONLY_DEVICE : 0, &Dev);
    if (!NT_SUCCESS(Status))
        return Status;
    ((ATA_DEVICE_EXTENSION *)Dev->DeviceExtension)->Port = Port;
    Dev->SectorSize = Port->SectorSize;

    uint64_t Bytes = Port->SectorCount * Port->SectorSize;
    KdPrint("ata: %s: %s \"%s\", %llu MiB (%llu x %u bytes)%s -> %s\n", Port->Location,
            Atapi ? "ATAPI CD/DVD" : "ATA disk", Port->Model, Bytes >> 20, Port->SectorCount,
            Port->SectorSize, Port->Lba48 ? ", LBA48" : "", Name);
    return STATUS_SUCCESS;
}

static NTSTATUS Complete(IRP *Irp, NTSTATUS Status, uint64_t Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS ReadLocked(DEVICE_OBJECT *Device, IRP *Irp)
{
    ATA_PORT *Port = ((ATA_DEVICE_EXTENSION *)Device->DeviceExtension)->Port;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t Offset = Sp->Parameters.Read.ByteOffset;
    uint32_t Length = Sp->Parameters.Read.Length;
    uint32_t Ss = Port->SectorSize;

    if (Offset % Ss || Length % Ss)
        return Complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (Port->Atapi && Port->SectorCount == 0) {
        // The medium may have been inserted since start-up.
        NTSTATUS Status = AtapiReadCapacity(Port);
        if (!NT_SUCCESS(Status))
            return Complete(Irp, Status, 0);
        Device->SectorSize = Ss = Port->SectorSize;
    }
    uint64_t Lba = Offset / Ss;
    if (Lba >= Port->SectorCount)
        return Complete(Irp, STATUS_END_OF_FILE, 0);
    uint64_t Sectors = Length / Ss;
    if (Sectors > Port->SectorCount - Lba)
        Sectors = Port->SectorCount - Lba;

    uint8_t *Out = Irp->UserBuffer;
    uint32_t PerCommand = Port->MaxTransferBytes / Ss;
    uint64_t Done = 0;
    NTSTATUS Status = STATUS_SUCCESS;
    while (Done < Sectors) {
        uint32_t N = Sectors - Done > PerCommand ? PerCommand : (uint32_t)(Sectors - Done);
        if (Port->Atapi) {
            uint64_t L = Lba + Done;
            uint8_t Cdb[12] = { SCSI_READ10, 0, (uint8_t)(L >> 24), (uint8_t)(L >> 16), (uint8_t)(L >> 8),
                                (uint8_t)L, 0, (uint8_t)(N >> 8), (uint8_t)N, 0, 0, 0 };
            Status = PacketWithRetry(Port, Cdb, Out + Done * Ss, N * Ss);
        } else {
            Status = Port->ReadSectors(Port, Lba + Done, N, Out + Done * Ss);
        }
        if (!NT_SUCCESS(Status))
            break;
        Done += N;
    }
    return Complete(Irp, Status, Done * Ss);
}

// Writes whole sectors of an ATA disk. CD/DVD drives are read-only here.
static NTSTATUS WriteLocked(DEVICE_OBJECT *Device, IRP *Irp)
{
    ATA_PORT *Port = ((ATA_DEVICE_EXTENSION *)Device->DeviceExtension)->Port;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t Offset = Sp->Parameters.Write.ByteOffset;
    uint32_t Length = Sp->Parameters.Write.Length;
    uint32_t Ss = Port->SectorSize;

    if (Port->Atapi || !Port->WriteSectors)
        return Complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (Offset % Ss || Length % Ss)
        return Complete(Irp, STATUS_INVALID_PARAMETER, 0);
    uint64_t Lba = Offset / Ss, Sectors = Length / Ss;
    if (Lba >= Port->SectorCount || Sectors > Port->SectorCount - Lba)
        return Complete(Irp, STATUS_END_OF_FILE, 0);

    const uint8_t *In = Irp->UserBuffer;
    uint32_t PerCommand = Port->MaxTransferBytes / Ss;
    uint64_t Done = 0;
    NTSTATUS Status = STATUS_SUCCESS;
    while (Done < Sectors) {
        uint32_t N = Sectors - Done > PerCommand ? PerCommand : (uint32_t)(Sectors - Done);
        Status = Port->WriteSectors(Port, Lba + Done, N, In + Done * Ss);
        if (!NT_SUCCESS(Status))
            break;
        Done += N;
    }
    return Complete(Irp, Status, Done * Ss);
}

// The whole request runs under the port lock: an ATAPI read may re-read the
// capacity and send REQUEST SENSE, which must follow the failed command.
NTSTATUS AtaDispatchRead(DEVICE_OBJECT *Device, IRP *Irp)
{
    ATA_PORT *Port = ((ATA_DEVICE_EXTENSION *)Device->DeviceExtension)->Port;
    Lock(Port);
    NTSTATUS Status = ReadLocked(Device, Irp);
    Unlock(Port);
    return Status;
}

NTSTATUS AtaDispatchWrite(DEVICE_OBJECT *Device, IRP *Irp)
{
    ATA_PORT *Port = ((ATA_DEVICE_EXTENSION *)Device->DeviceExtension)->Port;
    Lock(Port);
    NTSTATUS Status = WriteLocked(Device, Irp);
    Unlock(Port);
    return Status;
}

NTSTATUS AtaDispatchDeviceControl(DEVICE_OBJECT *Device, IRP *Irp)
{
    ATA_PORT *Port = ((ATA_DEVICE_EXTENSION *)Device->DeviceExtension)->Port;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint32_t OutLen = Sp->Parameters.DeviceIoControl.OutputBufferLength;

    switch (Sp->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_DISK_GET_DRIVE_GEOMETRY: {
        if (OutLen < sizeof(DISK_GEOMETRY))
            return Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        DISK_GEOMETRY *G = Irp->SystemBuffer;
        G->BytesPerSector = Port->SectorSize;
        G->SectorsPerTrack = 63;
        G->TracksPerCylinder = 255;
        G->Cylinders = (int64_t)(Port->SectorCount / (63 * 255));
        G->MediaType = Port->Atapi ? 11 : 12;    // RemovableMedia / FixedMedia
        return Complete(Irp, STATUS_SUCCESS, sizeof(*G));
    }
    case IOCTL_DISK_GET_LENGTH_INFO: {
        if (OutLen < sizeof(GET_LENGTH_INFORMATION))
            return Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        ((GET_LENGTH_INFORMATION *)Irp->SystemBuffer)->Length =
            (int64_t)(Port->SectorCount * Port->SectorSize);
        return Complete(Irp, STATUS_SUCCESS, sizeof(GET_LENGTH_INFORMATION));
    }
    default:
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}
