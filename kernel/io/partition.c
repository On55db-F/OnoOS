// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Partition manager: finds the partitions of a disk (MBR with extended
// partitions, GPT) or the boot images of a CD (El Torito) and creates one
// device object per partition, named "\Device\HarddiskN\PartitionM" or
// "\Device\CdRomN\PartitionM". A partition device forwards reads to the
// disk device with the partition offset added.
//
// References: UEFI Specification 2.10 chapter 5 (MBR and GPT disk layout),
// "El Torito" Bootable CD-ROM Format Specification 1.0, ECMA-119 (ISO 9660).

#include <onoos/iop.h>

typedef struct {
    DEVICE_OBJECT *Disk;
    uint64_t Start;            // bytes
    uint64_t Length;           // bytes
    uint32_t Number;
} PARTITION_EXTENSION;

static DRIVER_OBJECT *PartMgrDriver;

static NTSTATUS PartRead(DEVICE_OBJECT *Device, IRP *Irp)
{
    PARTITION_EXTENSION *Ext = Device->DeviceExtension;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t Off = Sp->Parameters.Read.ByteOffset;
    uint32_t Len = Sp->Parameters.Read.Length;

    if (Off >= Ext->Length) {
        Irp->IoStatus.Status = STATUS_END_OF_FILE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_END_OF_FILE;
    }
    if (Len > Ext->Length - Off)
        Len = (uint32_t)(Ext->Length - Off);

    IoCopyCurrentIrpStackLocationToNext(Irp);
    IO_STACK_LOCATION *Next = IoGetNextIrpStackLocation(Irp);
    Next->Parameters.Read.ByteOffset = Off + Ext->Start;
    Next->Parameters.Read.Length = Len;
    NTSTATUS Status = IoCallDriver(Ext->Disk, Irp);
    return NT_SUCCESS(Status) ? Irp->IoStatus.Status : Status;
}

static NTSTATUS PartWrite(DEVICE_OBJECT *Device, IRP *Irp)
{
    PARTITION_EXTENSION *Ext = Device->DeviceExtension;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t Off = Sp->Parameters.Write.ByteOffset;
    uint32_t Len = Sp->Parameters.Write.Length;

    // Never past the end of the partition (a write would hit the next one).
    if (Off >= Ext->Length || Len > Ext->Length - Off) {
        Irp->IoStatus.Status = STATUS_END_OF_FILE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_END_OF_FILE;
    }
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoGetNextIrpStackLocation(Irp)->Parameters.Write.ByteOffset = Off + Ext->Start;
    NTSTATUS Status = IoCallDriver(Ext->Disk, Irp);
    return NT_SUCCESS(Status) ? Irp->IoStatus.Status : Status;
}

static NTSTATUS PartDeviceControl(DEVICE_OBJECT *Device, IRP *Irp)
{
    PARTITION_EXTENSION *Ext = Device->DeviceExtension;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    if (Sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_DISK_GET_LENGTH_INFO) {
        if (Sp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(GET_LENGTH_INFORMATION)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            Irp->IoStatus.Information = 0;
        } else {
            ((GET_LENGTH_INFORMATION *)Irp->SystemBuffer)->Length = (int64_t)Ext->Length;
            Irp->IoStatus.Information = sizeof(GET_LENGTH_INFORMATION);
            Status = STATUS_SUCCESS;
        }
        Irp->IoStatus.Status = Status;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return Status;
    }
    // Everything else (geometry, ...) is a property of the whole disk.
    IoCopyCurrentIrpStackLocationToNext(Irp);
    Status = IoCallDriver(Ext->Disk, Irp);
    return NT_SUCCESS(Status) ? Irp->IoStatus.Status : Status;
}

static NTSTATUS PartMgrEntry(DRIVER_OBJECT *Driver)
{
    Driver->MajorFunction[IRP_MJ_READ] = PartRead;
    Driver->MajorFunction[IRP_MJ_WRITE] = PartWrite;
    Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = PartDeviceControl;
    return STATUS_SUCCESS;
}

// Disk device names end in "\Partition0" (whole disk); CD devices are "\Device\CdRomN".
static void BaseName(DEVICE_OBJECT *Disk, char *Out, size_t Size)
{
    size_t Len = strlen(Disk->Name);
    static const char Suffix[] = "\\Partition0";
    size_t SLen = sizeof(Suffix) - 1;
    if (Len > SLen && IopCompareNoCase(Disk->Name + Len - SLen, Suffix, SLen) == 0)
        Len -= SLen;
    if (Len >= Size)
        Len = Size - 1;
    memcpy(Out, Disk->Name, Len);
    Out[Len] = 0;
}

static void AddPartition(DEVICE_OBJECT *Disk, uint32_t *Count, uint64_t Start, uint64_t Length,
                         const char *Kind)
{
    uint64_t DiskLength = IoGetDeviceLength(Disk);
    if (Start % Disk->SectorSize || Start >= DiskLength || Length == 0) {
        KdPrint("io: %s: %s partition at %llu is not usable\n", Disk->Name, Kind, Start);
        return;
    }
    if (Length > DiskLength - Start)
        Length = DiskLength - Start;

    if (!PartMgrDriver && !NT_SUCCESS(IopStartDriver("\\Driver\\PartMgr", PartMgrEntry, &PartMgrDriver)))
        return;

    char Base[IO_DEVICE_NAME_MAX], Name[IO_DEVICE_NAME_MAX];
    BaseName(Disk, Base, sizeof(Base));
    RtlFormatString(Name, sizeof(Name), "%s\\Partition%u", Base, *Count + 1);

    DEVICE_OBJECT *Dev;
    if (!NT_SUCCESS(IoCreateDevice(PartMgrDriver, sizeof(PARTITION_EXTENSION), Name, Disk->DeviceType,
                                   Disk->Characteristics, &Dev)))
        return;
    PARTITION_EXTENSION *Ext = Dev->DeviceExtension;
    Ext->Disk = Disk;
    Ext->Start = Start;
    Ext->Length = Length;
    Ext->Number = ++*Count;
    Dev->SectorSize = Disk->SectorSize;
    Dev->StackSize = (uint8_t)(Disk->StackSize + 1);
    KdPrint("io: %s: %s, start %llu KiB, %llu KiB\n", Name, Kind, Start >> 10, Length >> 10);
}

// ---------------------------------------------------------------------------
// GPT
// ---------------------------------------------------------------------------

typedef struct PACKED {
    char     Signature[8];       // "EFI PART"
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t HeaderCrc32;
    uint32_t Reserved;
    uint64_t MyLba;
    uint64_t AlternateLba;
    uint64_t FirstUsableLba;
    uint64_t LastUsableLba;
    uint8_t  DiskGuid[16];
    uint64_t PartitionEntryLba;
    uint32_t NumberOfPartitionEntries;
    uint32_t SizeOfPartitionEntry;
    uint32_t PartitionEntryArrayCrc32;
} GPT_HEADER;

typedef struct PACKED {
    uint8_t  TypeGuid[16];
    uint8_t  UniqueGuid[16];
    uint64_t StartingLba;
    uint64_t EndingLba;
    uint64_t Attributes;
    uint16_t Name[36];
} GPT_ENTRY;

static const uint8_t EspGuid[16] = {   // C12A7328-F81F-11D2-BA4B-00A0C93EC93B
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
};

static bool ScanGpt(DEVICE_OBJECT *Disk, uint32_t *Count)
{
    uint32_t Lba = Disk->SectorSize;
    GPT_HEADER H;
    if (!NT_SUCCESS(IoReadDeviceBytes(Disk, Lba, &H, sizeof(H))) || memcmp(H.Signature, "EFI PART", 8) != 0)
        return false;
    if (H.SizeOfPartitionEntry < sizeof(GPT_ENTRY) || H.NumberOfPartitionEntries > 1024)
        return false;

    uint8_t Entry[256];
    uint32_t EntrySize = H.SizeOfPartitionEntry > sizeof(Entry) ? sizeof(Entry) : H.SizeOfPartitionEntry;
    static const uint8_t Zero[16];
    for (uint32_t i = 0; i < H.NumberOfPartitionEntries; i++) {
        uint64_t Off = H.PartitionEntryLba * Lba + (uint64_t)i * H.SizeOfPartitionEntry;
        if (!NT_SUCCESS(IoReadDeviceBytes(Disk, Off, Entry, EntrySize)))
            break;
        GPT_ENTRY *E = (GPT_ENTRY *)Entry;
        if (memcmp(E->TypeGuid, Zero, 16) == 0 || E->EndingLba < E->StartingLba)
            continue;
        AddPartition(Disk, Count, E->StartingLba * Lba, (E->EndingLba - E->StartingLba + 1) * Lba,
                     memcmp(E->TypeGuid, EspGuid, 16) == 0 ? "GPT EFI system partition" : "GPT partition");
    }
    return true;
}

// ---------------------------------------------------------------------------
// MBR
// ---------------------------------------------------------------------------

typedef struct PACKED {
    uint8_t  Status;
    uint8_t  ChsFirst[3];
    uint8_t  Type;
    uint8_t  ChsLast[3];
    uint32_t FirstLba;
    uint32_t SectorCount;
} MBR_ENTRY;

static bool IsExtended(uint8_t Type)
{
    return Type == 0x05 || Type == 0x0F || Type == 0x85;
}

static void ScanExtended(DEVICE_OBJECT *Disk, uint32_t *Count, uint64_t ExtStart)
{
    uint64_t Ebr = ExtStart;
    uint8_t Sector[512];
    for (int Guard = 0; Guard < 64; Guard++) {
        if (!NT_SUCCESS(IoReadDeviceBytes(Disk, Ebr * 512, Sector, 512)) ||
            Sector[510] != 0x55 || Sector[511] != 0xAA)
            return;
        MBR_ENTRY E[2];
        memcpy(E, Sector + 446, sizeof(E));
        if (E[0].Type && E[0].SectorCount)
            AddPartition(Disk, Count, (Ebr + E[0].FirstLba) * 512, (uint64_t)E[0].SectorCount * 512,
                         "MBR logical partition");
        if (!IsExtended(E[1].Type) || !E[1].FirstLba)
            return;
        Ebr = ExtStart + E[1].FirstLba;
    }
}

static bool ScanMbr(DEVICE_OBJECT *Disk, uint32_t *Count, const uint8_t *Sector)
{
    if (Sector[510] != 0x55 || Sector[511] != 0xAA)
        return false;
    MBR_ENTRY E[4];
    memcpy(E, Sector + 446, sizeof(E));

    // A FAT boot sector also ends in 55 AA; real partition entries have a
    // status byte of 0x00 or 0x80.
    for (int i = 0; i < 4; i++)
        if (E[i].Status != 0 && E[i].Status != 0x80)
            return false;

    for (int i = 0; i < 4; i++)
        if (E[i].Type == 0xEE)
            return ScanGpt(Disk, Count);

    bool Any = false;
    for (int i = 0; i < 4; i++) {
        if (!E[i].Type || !E[i].SectorCount)
            continue;
        Any = true;
        if (IsExtended(E[i].Type))
            ScanExtended(Disk, Count, E[i].FirstLba);
        else
            AddPartition(Disk, Count, (uint64_t)E[i].FirstLba * 512, (uint64_t)E[i].SectorCount * 512,
                         "MBR partition");
    }
    return Any;
}

// ---------------------------------------------------------------------------
// El Torito
// ---------------------------------------------------------------------------

static void AddBootImage(DEVICE_OBJECT *Cd, uint32_t *Count, const uint8_t *E, uint8_t Platform)
{
    if (E[0] != 0x88)                         // not bootable
        return;
    uint16_t Sectors;
    uint32_t Rba;
    memcpy(&Sectors, E + 6, 2);
    memcpy(&Rba, E + 8, 4);
    uint64_t Start = (uint64_t)Rba * 2048;
    // The 16-bit count (in 512-byte units) is often 0 or 1 for large
    // no-emulation images; the file system then knows its own size.
    uint64_t Length = (uint64_t)Sectors * 512;
    if (Length < 64 * 1024)
        Length = ~0ULL;
    AddPartition(Cd, Count, Start, Length,
                 Platform == 0xEF ? "El Torito EFI boot image" : "El Torito boot image");
}

static bool ScanElTorito(DEVICE_OBJECT *Cd, uint32_t *Count)
{
    uint8_t *Buf = ExAllocatePoolWithTag(2048, IOP_TAG);
    if (!Buf)
        return false;
    bool Found = false;

    // Boot Record Volume Descriptor at sector 17.
    if (!NT_SUCCESS(IoReadDeviceBytes(Cd, 17 * 2048, Buf, 2048)) || Buf[0] != 0 ||
        memcmp(Buf + 1, "CD001", 5) != 0 || memcmp(Buf + 7, "EL TORITO SPECIFICATION", 23) != 0)
        goto out;
    uint32_t CatalogLba;
    memcpy(&CatalogLba, Buf + 0x47, 4);
    if (!NT_SUCCESS(IoReadDeviceBytes(Cd, (uint64_t)CatalogLba * 2048, Buf, 2048)))
        goto out;

    // Validation entry: header 1, key 55 AA, words sum to zero.
    uint16_t Sum = 0;
    for (int i = 0; i < 32; i += 2)
        Sum += (uint16_t)(Buf[i] | (Buf[i + 1] << 8));
    if (Buf[0] != 1 || Buf[30] != 0x55 || Buf[31] != 0xAA || Sum != 0)
        goto out;
    Found = true;

    AddBootImage(Cd, Count, Buf + 32, Buf[1]);       // initial/default entry
    for (uint32_t Off = 64; Off + 32 <= 2048;) {
        uint8_t Header = Buf[Off];
        if (Header != 0x90 && Header != 0x91)
            break;
        uint8_t Platform = Buf[Off + 1];
        uint16_t N;
        memcpy(&N, Buf + Off + 2, 2);
        Off += 32;
        for (uint16_t i = 0; i < N && Off + 32 <= 2048; i++, Off += 32) {
            if (Buf[Off] == 0x44)                    // extension entry
                continue;
            AddBootImage(Cd, Count, Buf + Off, Platform);
        }
        if (Header == 0x91)
            break;
    }
out:
    ExFreePoolWithTag(Buf, IOP_TAG);
    return Found;
}

uint32_t IopScanPartitions(DEVICE_OBJECT *Disk)
{
    uint32_t Count = 0;
    if (Disk->DeviceType == FILE_DEVICE_CD_ROM) {
        ScanElTorito(Disk, &Count);
    } else {
        uint8_t Sector[512];
        if (!NT_SUCCESS(IoReadDeviceBytes(Disk, 0, Sector, 512)))
            return 0;
        ScanMbr(Disk, &Count, Sector);
    }
    if (!Count)
        KdPrint("io: %s: no partition table\n", Disk->Name);
    return Count;
}
