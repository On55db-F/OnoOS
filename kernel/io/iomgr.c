// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// I/O manager core: driver and device objects, IRP allocation and dispatch,
// file system registration and volume mounting. Behaviour follows the
// public Windows Driver Kit documentation of the same routines; the code
// and the structure layouts are OnoOS's own.

#include <onoos/iop.h>
#include <onoos/ke.h>

static DRIVER_OBJECT *DriverList;
static DEVICE_OBJECT *DeviceList;
static DEVICE_OBJECT **DeviceTail = &DeviceList;

#define MAX_FILE_SYSTEMS 8
static DEVICE_OBJECT *FileSystems[MAX_FILE_SYSTEMS];
static uint32_t FileSystemCount;

char IopUpper(char C)
{
    return (C >= 'a' && C <= 'z') ? (char)(C - 'a' + 'A') : C;
}

int IopCompareNoCase(const char *A, const char *B, size_t Count)
{
    for (size_t i = 0; i < Count; i++) {
        char X = IopUpper(A[i]), Y = IopUpper(B[i]);
        if (X != Y)
            return (unsigned char)X - (unsigned char)Y;
        if (!X)
            return 0;
    }
    return 0;
}

uint32_t IopAllocateDiskNumber(bool CdRom)
{
    static uint32_t NextDisk, NextCdRom;
    return CdRom ? NextCdRom++ : NextDisk++;
}

void IopStall(uint32_t Microseconds)
{
    KeStallExecutionProcessor(Microseconds);
}

static NTSTATUS IopInvalidDeviceRequest(DEVICE_OBJECT *Device, IRP *Irp)
{
    Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

NTSTATUS IopStartDriver(const char *Name, PDRIVER_INITIALIZE Entry, DRIVER_OBJECT **Out)
{
    DRIVER_OBJECT *Driver = ExAllocatePoolWithTag(sizeof(*Driver), IOP_TAG);
    if (!Driver)
        return STATUS_INSUFFICIENT_RESOURCES;
    memset(Driver, 0, sizeof(*Driver));
    Driver->DriverName = Name;
    for (unsigned i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        Driver->MajorFunction[i] = IopInvalidDeviceRequest;

    NTSTATUS Status = Entry(Driver);
    if (!NT_SUCCESS(Status) && !Driver->DeviceObject) {
        ExFreePoolWithTag(Driver, IOP_TAG);
        return Status;
    }
    Driver->Next = DriverList;
    DriverList = Driver;
    if (Out)
        *Out = Driver;
    return Status;
}

NTSTATUS IoCreateDevice(DRIVER_OBJECT *Driver, uint32_t ExtensionSize, const char *Name,
                        uint32_t DeviceType, uint32_t Characteristics, DEVICE_OBJECT **Out)
{
    *Out = NULL;
    if (Name && strlen(Name) >= IO_DEVICE_NAME_MAX)
        return STATUS_NAME_TOO_LONG;
    if (Name && IoGetDeviceByName(Name))
        return STATUS_OBJECT_NAME_INVALID;   // a real object manager would say "collision"

    bool Storage = DeviceType == FILE_DEVICE_DISK || DeviceType == FILE_DEVICE_CD_ROM;
    size_t Size = ALIGN_UP(sizeof(DEVICE_OBJECT), 16) + ALIGN_UP(ExtensionSize, 16) +
                  (Storage ? sizeof(VPB) : 0);
    uint8_t *Mem = ExAllocatePoolWithTag(Size, IOP_TAG);
    if (!Mem)
        return STATUS_INSUFFICIENT_RESOURCES;
    memset(Mem, 0, Size);

    DEVICE_OBJECT *Dev = (DEVICE_OBJECT *)Mem;
    Dev->DriverObject = Driver;
    Dev->DeviceType = DeviceType;
    Dev->Characteristics = Characteristics;
    Dev->StackSize = 1;
    Dev->SectorSize = DeviceType == FILE_DEVICE_CD_ROM ? 2048 : 512;
    if (ExtensionSize)
        Dev->DeviceExtension = Mem + ALIGN_UP(sizeof(DEVICE_OBJECT), 16);
    if (Storage) {
        Dev->Vpb = (VPB *)(Mem + ALIGN_UP(sizeof(DEVICE_OBJECT), 16) + ALIGN_UP(ExtensionSize, 16));
        Dev->Vpb->RealDevice = Dev;
    }
    if (Name)
        memcpy(Dev->Name, Name, strlen(Name) + 1);

    // Append to the driver's device list (creation order).
    DEVICE_OBJECT **Link = &Driver->DeviceObject;
    while (*Link)
        Link = &(*Link)->NextDevice;
    *Link = Dev;

    *DeviceTail = Dev;
    DeviceTail = &Dev->NextGlobal;
    *Out = Dev;
    return STATUS_SUCCESS;
}

DEVICE_OBJECT *IoAttachDeviceToDeviceStack(DEVICE_OBJECT *Source, DEVICE_OBJECT *Target)
{
    while (Target->AttachedDevice)
        Target = Target->AttachedDevice;
    Target->AttachedDevice = Source;
    Source->LowerDevice = Target;
    Source->StackSize = (uint8_t)(Target->StackSize + 1);
    return Target;
}

DEVICE_OBJECT *IoGetDeviceByName(const char *Name)
{
    size_t Len = strlen(Name);
    for (DEVICE_OBJECT *D = DeviceList; D; D = D->NextGlobal) {
        if (D->Name[0] && strlen(D->Name) == Len && IopCompareNoCase(D->Name, Name, Len) == 0)
            return D;
    }
    return NULL;
}

DEVICE_OBJECT *IoGetNextDevice(DEVICE_OBJECT *After)
{
    return After ? After->NextGlobal : DeviceList;
}

void IoRegisterFileSystem(DEVICE_OBJECT *FsControlDevice)
{
    if (FileSystemCount < MAX_FILE_SYSTEMS)
        FileSystems[FileSystemCount++] = FsControlDevice;
}

// ---------------------------------------------------------------------------
// IRPs
// ---------------------------------------------------------------------------

IRP *IoAllocateIrp(uint8_t StackSize)
{
    if (StackSize == 0 || StackSize > 32)
        return NULL;
    size_t Size = sizeof(IRP) + StackSize * sizeof(IO_STACK_LOCATION);
    IRP *Irp = ExAllocatePoolWithTag(Size, IO_POOL_TAG('I', 'r', 'p', ' '));
    if (!Irp)
        return NULL;
    memset(Irp, 0, Size);
    Irp->StackCount = StackSize;
    Irp->CurrentLocation = (int8_t)(StackSize + 1);
    Irp->CurrentStackLocation = &Irp->Stack[StackSize];   // one past the first used slot
    return Irp;
}

void IoFreeIrp(IRP *Irp)
{
    ExFreePoolWithTag(Irp, IO_POOL_TAG('I', 'r', 'p', ' '));
}

NTSTATUS IoCallDriver(DEVICE_OBJECT *Device, IRP *Irp)
{
    Irp->CurrentLocation--;
    Irp->CurrentStackLocation--;
    if (Irp->CurrentLocation <= 0)
        KeBugCheck(0x35 /* NO_MORE_IRP_STACK_LOCATIONS */, (uint64_t)Irp, 0, 0, 0);
    IO_STACK_LOCATION *Sp = Irp->CurrentStackLocation;
    Sp->DeviceObject = Device;
    PDRIVER_DISPATCH Dispatch = Device->DriverObject->MajorFunction[Sp->MajorFunction];
    NTSTATUS Status = Dispatch(Device, Irp);
    if (Status == STATUS_PENDING)
        KeBugCheck(KE_STOP_UNEXPECTED_TRAP, 0x10, (uint64_t)Device, Sp->MajorFunction, 0);   // not supported yet
    return Status;
}

void IoCompleteRequest(IRP *Irp, int8_t PriorityBoost)
{
    // Synchronous model: there are no completion routines to run yet.
    Irp->Completed = true;
}

static NTSTATUS SendSimple(DEVICE_OBJECT *Device, IRP *Irp)
{
    NTSTATUS Status = IoCallDriver(Device, Irp);
    if (NT_SUCCESS(Status))
        Status = Irp->IoStatus.Status;
    return Status;
}

NTSTATUS IoSynchronousRead(DEVICE_OBJECT *Device, void *Buffer, uint32_t Length, uint64_t Offset,
                           uint32_t *BytesRead)
{
    IRP *Irp = IoAllocateIrp(Device->StackSize);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
    Sp->MajorFunction = IRP_MJ_READ;
    Sp->Parameters.Read.Length = Length;
    Sp->Parameters.Read.ByteOffset = Offset;
    Irp->UserBuffer = Buffer;
    NTSTATUS Status = SendSimple(Device, Irp);
    if (BytesRead)
        *BytesRead = (uint32_t)Irp->IoStatus.Information;
    IoFreeIrp(Irp);
    return Status;
}

NTSTATUS IoSynchronousWrite(DEVICE_OBJECT *Device, const void *Buffer, uint32_t Length, uint64_t Offset,
                            uint32_t *BytesWritten)
{
    IRP *Irp = IoAllocateIrp(Device->StackSize);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
    Sp->MajorFunction = IRP_MJ_WRITE;
    Sp->Parameters.Write.Length = Length;
    Sp->Parameters.Write.ByteOffset = Offset;
    Irp->UserBuffer = (void *)Buffer;
    NTSTATUS Status = SendSimple(Device, Irp);
    if (BytesWritten)
        *BytesWritten = (uint32_t)Irp->IoStatus.Information;
    IoFreeIrp(Irp);
    return Status;
}

NTSTATUS IoSynchronousDeviceControl(DEVICE_OBJECT *Device, uint32_t Code, const void *Input,
                                    uint32_t InputLength, void *Output, uint32_t OutputLength,
                                    uint32_t *BytesReturned)
{
    uint32_t BufLen = InputLength > OutputLength ? InputLength : OutputLength;
    void *Buffer = NULL;
    if (BufLen) {
        Buffer = ExAllocatePoolWithTag(BufLen, IOP_TAG);
        if (!Buffer)
            return STATUS_INSUFFICIENT_RESOURCES;
        memset(Buffer, 0, BufLen);
        if (InputLength)
            memcpy(Buffer, Input, InputLength);
    }
    IRP *Irp = IoAllocateIrp(Device->StackSize);
    if (!Irp) {
        ExFreePoolWithTag(Buffer, IOP_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
    Sp->MajorFunction = IRP_MJ_DEVICE_CONTROL;
    Sp->Parameters.DeviceIoControl.IoControlCode = Code;
    Sp->Parameters.DeviceIoControl.InputBufferLength = InputLength;
    Sp->Parameters.DeviceIoControl.OutputBufferLength = OutputLength;
    Irp->SystemBuffer = Buffer;
    NTSTATUS Status = SendSimple(Device, Irp);
    uint32_t Returned = (uint32_t)Irp->IoStatus.Information;
    if (Returned > OutputLength)
        Returned = OutputLength;
    if (NT_SUCCESS(Status) && Returned)
        memcpy(Output, Buffer, Returned);
    if (BytesReturned)
        *BytesReturned = Returned;
    IoFreeIrp(Irp);
    ExFreePoolWithTag(Buffer, IOP_TAG);
    return Status;
}

uint64_t IoGetDeviceLength(DEVICE_OBJECT *Device)
{
    GET_LENGTH_INFORMATION Info = { 0 };
    uint32_t Got;
    if (!NT_SUCCESS(IoSynchronousDeviceControl(Device, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &Info,
                                               sizeof(Info), &Got)) || Got != sizeof(Info))
        return 0;
    return (uint64_t)Info.Length;
}

// Reads [Offset, Offset + Length) from a sector-addressed device. Whole
// aligned sectors go straight into the caller's buffer; partial sectors at
// either end go through a one-sector bounce buffer.
NTSTATUS IoReadDeviceBytes(DEVICE_OBJECT *Device, uint64_t Offset, void *Buffer, uint32_t Length)
{
    uint32_t Sector = Device->SectorSize ? Device->SectorSize : 512;
    uint8_t *Out = Buffer;
    uint8_t *Bounce = NULL;
    NTSTATUS Status = STATUS_SUCCESS;

    while (Length) {
        uint32_t Head = (uint32_t)(Offset % Sector);
        if (Head == 0 && Length >= Sector) {
            uint32_t Chunk = Length - Length % Sector;
            if (Chunk > (1u << 20))
                Chunk = 1u << 20;
            uint32_t Got = 0;
            Status = IoSynchronousRead(Device, Out, Chunk, Offset, &Got);
            if (!NT_SUCCESS(Status))
                break;
            if (Got != Chunk) {
                Status = STATUS_END_OF_FILE;
                break;
            }
            Out += Chunk;
            Offset += Chunk;
            Length -= Chunk;
            continue;
        }
        if (!Bounce) {
            Bounce = ExAllocatePoolWithTag(Sector, IOP_TAG);
            if (!Bounce)
                return STATUS_INSUFFICIENT_RESOURCES;
        }
        uint32_t Got = 0;
        Status = IoSynchronousRead(Device, Bounce, Sector, Offset - Head, &Got);
        if (!NT_SUCCESS(Status))
            break;
        if (Got != Sector) {
            Status = STATUS_END_OF_FILE;
            break;
        }
        uint32_t Take = Sector - Head;
        if (Take > Length)
            Take = Length;
        memcpy(Out, Bounce + Head, Take);
        Out += Take;
        Offset += Take;
        Length -= Take;
    }
    if (Bounce)
        ExFreePoolWithTag(Bounce, IOP_TAG);
    return Status;
}

// Writes [Offset, Offset + Length) to a sector-addressed device. Partial
// sectors at either end are read, patched and written back.
NTSTATUS IoWriteDeviceBytes(DEVICE_OBJECT *Device, uint64_t Offset, const void *Buffer, uint32_t Length)
{
    uint32_t Sector = Device->SectorSize ? Device->SectorSize : 512;
    const uint8_t *In = Buffer;
    uint8_t *Bounce = NULL;
    NTSTATUS Status = STATUS_SUCCESS;

    while (Length) {
        uint32_t Head = (uint32_t)(Offset % Sector);
        uint32_t Done = 0;
        if (Head == 0 && Length >= Sector) {
            uint32_t Chunk = Length - Length % Sector;
            if (Chunk > (1u << 20))
                Chunk = 1u << 20;
            Status = IoSynchronousWrite(Device, In, Chunk, Offset, &Done);
            if (NT_SUCCESS(Status) && Done != Chunk)
                Status = STATUS_END_OF_FILE;
            if (!NT_SUCCESS(Status))
                break;
            In += Chunk;
            Offset += Chunk;
            Length -= Chunk;
            continue;
        }
        if (!Bounce) {
            Bounce = ExAllocatePoolWithTag(Sector, IOP_TAG);
            if (!Bounce)
                return STATUS_INSUFFICIENT_RESOURCES;
        }
        uint32_t Got = 0;
        Status = IoSynchronousRead(Device, Bounce, Sector, Offset - Head, &Got);
        if (NT_SUCCESS(Status) && Got != Sector)
            Status = STATUS_END_OF_FILE;
        if (!NT_SUCCESS(Status))
            break;
        uint32_t Take = Sector - Head;
        if (Take > Length)
            Take = Length;
        memcpy(Bounce + Head, In, Take);
        Status = IoSynchronousWrite(Device, Bounce, Sector, Offset - Head, &Done);
        if (NT_SUCCESS(Status) && Done != Sector)
            Status = STATUS_END_OF_FILE;
        if (!NT_SUCCESS(Status))
            break;
        In += Take;
        Offset += Take;
        Length -= Take;
    }
    if (Bounce)
        ExFreePoolWithTag(Bounce, IOP_TAG);
    return Status;
}

// ---------------------------------------------------------------------------
// Mounting
// ---------------------------------------------------------------------------

NTSTATUS IopMountVolume(DEVICE_OBJECT *RealDevice)
{
    VPB *Vpb = RealDevice->Vpb;
    if (!Vpb)
        return STATUS_INVALID_DEVICE_REQUEST;
    if (Vpb->Mounted)
        return STATUS_SUCCESS;

    for (uint32_t i = 0; i < FileSystemCount; i++) {
        DEVICE_OBJECT *Fs = FileSystems[i];
        IRP *Irp = IoAllocateIrp(Fs->StackSize);
        if (!Irp)
            return STATUS_INSUFFICIENT_RESOURCES;
        IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
        Sp->MajorFunction = IRP_MJ_FILE_SYSTEM_CONTROL;
        Sp->MinorFunction = IRP_MN_MOUNT_VOLUME;
        Sp->Parameters.MountVolume.Vpb = Vpb;
        Sp->Parameters.MountVolume.DeviceObject = RealDevice;
        NTSTATUS Status = SendSimple(Fs, Irp);
        IoFreeIrp(Irp);
        if (NT_SUCCESS(Status) && Vpb->DeviceObject) {
            Vpb->Mounted = true;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_UNRECOGNIZED_VOLUME;
}
