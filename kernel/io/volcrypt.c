// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Encrypted volumes (docs/DISK-ENCRYPTION.md). The loader unlocks them and
// hands the master keys over in the loader block; this file takes the keys
// (and wipes the loader's copy), finds the ONOVOL volumes among the
// partitions, checks each key against the volume's authenticated header,
// and stacks an "\Device\OnoVolN" device on top of the partition. That
// device is what the file system mounts: reads are decrypted and writes
// encrypted with XTS-AES-256, one data unit per sector.
//
// The raw master keys are wiped as soon as the XTS key schedule exists; the
// schedule lives in the device extension (non-paged pool), never in paged
// memory or in the page file.

#include <onoos/iop.h>
#include <onoos/crvol.h>
#include <onoos/loaderblock.h>

#define VOL_TAG IO_POOL_TAG('V', 'o', 'l', 'C')

typedef struct {
    DEVICE_OBJECT *Lower;      // the partition (or whole disk) holding the volume
    uint64_t DataOffset;       // bytes on Lower
    uint64_t DataSize;         // bytes
    uint32_t SectorSize;       // data unit
    CR_XTS_KEY *Key;           // 16-byte aligned, non-paged
} VOLCRYPT_EXTENSION;

static LB_VOLUME_KEY IopVolumeKeys[LB_MAX_VOLUME_KEYS];
static uint32_t IopVolumeKeyCount;
static DRIVER_OBJECT *VolDriver;
static uint32_t VolCount;

void IopTakeVolumeKeys(LOADER_BLOCK *Lb)
{
    if (!Lb->VolumeKeys || !Lb->VolumeKeyCount)
        return;
    LB_VOLUME_KEY *Keys = MmPhysToVirt(Lb->VolumeKeys);
    uint32_t Count = Lb->VolumeKeyCount <= LB_MAX_VOLUME_KEYS ? Lb->VolumeKeyCount : LB_MAX_VOLUME_KEYS;
    memcpy(IopVolumeKeys, Keys, Count * sizeof(LB_VOLUME_KEY));
    IopVolumeKeyCount = Count;
    CrZeroize(Keys, Lb->VolumeKeyCount * sizeof(LB_VOLUME_KEY));
    Lb->VolumeKeys = 0;
    Lb->VolumeKeyCount = 0;
    KdPrint("io: %u encrypted volume key(s) received from the loader\n", Count);
}

static void Complete(IRP *Irp, NTSTATUS Status, uint64_t Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static NTSTATUS VolRead(DEVICE_OBJECT *Device, IRP *Irp)
{
    VOLCRYPT_EXTENSION *Ext = Device->DeviceExtension;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t Off = Sp->Parameters.Read.ByteOffset;
    uint32_t Len = Sp->Parameters.Read.Length;
    if (Off % Ext->SectorSize || Len % Ext->SectorSize) {
        Complete(Irp, STATUS_INVALID_PARAMETER, 0);
        return STATUS_INVALID_PARAMETER;
    }
    if (Off >= Ext->DataSize) {
        Complete(Irp, STATUS_END_OF_FILE, 0);
        return STATUS_END_OF_FILE;
    }
    if (Len > Ext->DataSize - Off)
        Len = (uint32_t)(Ext->DataSize - Off);
    uint32_t Got = 0;
    NTSTATUS Status = IoSynchronousRead(Ext->Lower, Irp->UserBuffer, Len, Ext->DataOffset + Off, &Got);
    Got -= Got % Ext->SectorSize;
    if (NT_SUCCESS(Status) && Got &&
        CrVolDecryptSectors(Ext->Key, Off / Ext->SectorSize, Irp->UserBuffer, Got / Ext->SectorSize,
                            Ext->SectorSize) != CR_OK)
        Status = STATUS_UNSUCCESSFUL;
    Complete(Irp, Status, NT_SUCCESS(Status) ? Got : 0);
    return Status;
}

static NTSTATUS VolWrite(DEVICE_OBJECT *Device, IRP *Irp)
{
    VOLCRYPT_EXTENSION *Ext = Device->DeviceExtension;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t Off = Sp->Parameters.Write.ByteOffset;
    uint32_t Len = Sp->Parameters.Write.Length;
    if (Off % Ext->SectorSize || Len % Ext->SectorSize) {
        Complete(Irp, STATUS_INVALID_PARAMETER, 0);
        return STATUS_INVALID_PARAMETER;
    }
    if (Off >= Ext->DataSize || Len > Ext->DataSize - Off) {
        Complete(Irp, STATUS_END_OF_FILE, 0);
        return STATUS_END_OF_FILE;
    }
    // Encrypt into a bounce buffer: the caller's buffer keeps the plaintext.
    const uint32_t Chunk = 64 * 1024;
    uint32_t BufSize = Len < Chunk ? Len : Chunk;
    uint8_t *Buf = ExAllocatePoolWithTag(BufSize, VOL_TAG);
    if (!Buf) {
        Complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    NTSTATUS Status = STATUS_SUCCESS;
    uint32_t Done = 0;
    while (Done < Len && NT_SUCCESS(Status)) {
        uint32_t N = Len - Done < BufSize ? Len - Done : BufSize;
        memcpy(Buf, (const uint8_t *)Irp->UserBuffer + Done, N);
        if (CrVolEncryptSectors(Ext->Key, (Off + Done) / Ext->SectorSize, Buf, N / Ext->SectorSize,
                                Ext->SectorSize) != CR_OK) {
            Status = STATUS_UNSUCCESSFUL;
            break;
        }
        uint32_t Wrote = 0;
        Status = IoSynchronousWrite(Ext->Lower, Buf, N, Ext->DataOffset + Off + Done, &Wrote);
        if (NT_SUCCESS(Status) && Wrote != N)
            Status = STATUS_UNSUCCESSFUL;
        Done += N;
    }
    CrZeroize(Buf, BufSize);
    ExFreePoolWithTag(Buf, VOL_TAG);
    Complete(Irp, Status, NT_SUCCESS(Status) ? Len : 0);
    return Status;
}

static NTSTATUS VolDeviceControl(DEVICE_OBJECT *Device, IRP *Irp)
{
    VOLCRYPT_EXTENSION *Ext = Device->DeviceExtension;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    if (Sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_DISK_GET_LENGTH_INFO) {
        if (Sp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(GET_LENGTH_INFORMATION)) {
            Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        ((GET_LENGTH_INFORMATION *)Irp->SystemBuffer)->Length = (int64_t)Ext->DataSize;
        Complete(Irp, STATUS_SUCCESS, sizeof(GET_LENGTH_INFORMATION));
        return STATUS_SUCCESS;
    }
    IoCopyCurrentIrpStackLocationToNext(Irp);
    NTSTATUS Status = IoCallDriver(Ext->Lower, Irp);
    return NT_SUCCESS(Status) ? Irp->IoStatus.Status : Status;
}

static NTSTATUS VolDriverEntry(DRIVER_OBJECT *Driver)
{
    Driver->MajorFunction[IRP_MJ_READ] = VolRead;
    Driver->MajorFunction[IRP_MJ_WRITE] = VolWrite;
    Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = VolDeviceControl;
    return STATUS_SUCCESS;
}

bool IopIsEncryptedVolumeDevice(DEVICE_OBJECT *D)
{
    return VolDriver && D->DriverObject == VolDriver;
}

// If Device holds an ONOVOL volume whose key the loader gave us, creates the
// decrypting device on top of it. Returns true when Device is an encrypted
// volume (unlocked or not), so that it is not mounted as is.
bool IopAttachEncryptedVolume(DEVICE_OBJECT *Device)
{
    if (Device->SectorSize == 0 || ONOVOL_HEADER_AREA_SIZE % Device->SectorSize ||
        IoGetDeviceLength(Device) < ONOVOL_DEFAULT_DATA_OFFSET)
        return false;
    uint8_t *Area = ExAllocatePoolWithTag(ONOVOL_HEADER_AREA_SIZE, VOL_TAG);
    if (!Area)
        return false;
    bool IsVolume = false;
    uint32_t Got = 0;
    if (!NT_SUCCESS(IoSynchronousRead(Device, Area, ONOVOL_HEADER_AREA_SIZE, 0, &Got)) ||
        Got != ONOVOL_HEADER_AREA_SIZE || memcmp(Area, ONOVOL_MAGIC, 8) != 0)
        goto Out;
    IsVolume = true;

    // The key is accepted only if the header authenticates under it, which
    // also proves it is this volume's key and not another's.
    int Copy = -1;
    uint32_t k;
    for (k = 0; k < IopVolumeKeyCount; k++) {
        if (CrVolVerifyKey(Area, ONOVOL_HEADER_AREA_SIZE, IopVolumeKeys[k].MasterKey, &Copy) == CRVOL_OK)
            break;
    }
    if (k == IopVolumeKeyCount) {
        KdPrint("io: %s: encrypted volume, locked (no key from the loader)\n", Device->Name);
        goto Out;
    }
    ONOVOL_HEADER H;
    memcpy(&H, Area + Copy * ONOVOL_HEADER_SIZE, sizeof(H));
    uint64_t Length = IoGetDeviceLength(Device);
    if (H.SectorSize % Device->SectorSize || H.DataOffset > Length || H.DataSize > Length - H.DataOffset) {
        KdPrint("io: %s: encrypted volume larger than its device, left locked\n", Device->Name);
        goto Out;
    }

    if (!VolDriver && !NT_SUCCESS(IopStartDriver("\\Driver\\OnoVol", VolDriverEntry, &VolDriver)))
        goto Out;
    char Name[IO_DEVICE_NAME_MAX];
    RtlFormatString(Name, sizeof(Name), "\\Device\\OnoVol%u", ++VolCount);
    DEVICE_OBJECT *Dev;
    if (!NT_SUCCESS(IoCreateDevice(VolDriver, sizeof(VOLCRYPT_EXTENSION), Name, Device->DeviceType,
                                   Device->Characteristics, &Dev)))
        goto Out;
    VOLCRYPT_EXTENSION *Ext = Dev->DeviceExtension;
    Ext->Lower = Device;
    Ext->DataOffset = H.DataOffset;
    Ext->DataSize = H.DataSize;
    Ext->SectorSize = H.SectorSize;
    Ext->Key = ExAllocatePoolWithTag(sizeof(CR_XTS_KEY) + 16, VOL_TAG);
    if (Ext->Key)
        Ext->Key = (CR_XTS_KEY *)ALIGN_UP((uintptr_t)Ext->Key, 16);
    if (!Ext->Key || CrVolSetKey(Ext->Key, IopVolumeKeys[k].MasterKey) != CR_OK) {
        KdPrint("io: %s: cannot set up XTS-AES-256 (AES-NI missing?), left locked\n", Device->Name);
        Ext->DataSize = 0;
        goto Out;
    }
    CrZeroize(&IopVolumeKeys[k], sizeof(IopVolumeKeys[k]));
    Dev->SectorSize = H.SectorSize;
    Dev->StackSize = (uint8_t)(Device->StackSize + 1);
    H.Label[31] = 0;
    KdPrint("io: %s: encrypted volume \"%s\" unlocked as %s (XTS-AES-256, %llu KiB)\n", Device->Name, H.Label,
            Name, H.DataSize >> 10);
Out:
    CrZeroize(Area, ONOVOL_HEADER_AREA_SIZE);
    ExFreePoolWithTag(Area, VOL_TAG);
    return IsVolume;
}

// Keys that matched no volume are wiped once all devices were looked at.
void IopWipeUnusedVolumeKeys(void)
{
    CrZeroize(IopVolumeKeys, sizeof(IopVolumeKeys));
    IopVolumeKeyCount = 0;
}
