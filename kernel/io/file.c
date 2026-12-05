// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel file API: path resolution to a volume, then IRP_MJ_CREATE /
// IRP_MJ_READ / IRP_MJ_WRITE / IRP_MJ_QUERY_INFORMATION / IRP_MJ_CLOSE sent
// to the file system that mounted it.
//
// The file systems and storage drivers are not reentrant yet, so every file
// request runs under one recursive lock (IopFileLock). Code holding it must
// not touch user memory: a fault there could need the page file, which is
// read through this same API from another thread. Until the object manager exists, the namespace is
// just the device names plus the "\SystemRoot" alias for \ONOOS on the boot
// volume.

#include <onoos/iop.h>
#include <onoos/ke.h>

static DEVICE_OBJECT *BootDevice;
static KMUTANT IopFileLock;

void IopInitializeFileLock(void)
{
    KeInitializeMutant(&IopFileLock, false);
}

static void LockFiles(void)
{
    KeWaitForSingleObject(&IopFileLock, Executive, KernelMode, false, NULL);
}

static void UnlockFiles(void)
{
    KeReleaseMutant(&IopFileLock, 0, false, false);
}

DEVICE_OBJECT *IoGetBootDevice(void)
{
    return BootDevice;
}

void IopSetBootDevice(DEVICE_OBJECT *Device)
{
    BootDevice = Device;
}

static bool IsSep(char C)
{
    return C == '\\' || C == '/';
}

// Copies Src into Dst normalising separators to '\' and collapsing repeats.
static NTSTATUS CopyPath(char *Dst, size_t Size, const char *Prefix, const char *Src)
{
    size_t N = 0;
    const char *Parts[2] = { Prefix, Src };
    for (int p = 0; p < 2; p++) {
        for (const char *S = Parts[p]; S && *S; S++) {
            char C = IsSep(*S) ? '\\' : *S;
            if (C == '\\' && N && Dst[N - 1] == '\\')
                continue;
            if (N + 1 >= Size)
                return STATUS_NAME_TOO_LONG;
            Dst[N++] = C;
        }
    }
    if (N == 0)
        Dst[N++] = '\\';
    Dst[N] = 0;
    return STATUS_SUCCESS;
}

// Splits Path into the storage device holding it and the path inside it.
static NTSTATUS ResolvePath(const char *Path, DEVICE_OBJECT **Device, char *Inner, size_t InnerSize)
{
    static const char SystemRoot[] = "\\SystemRoot";
    static const char DevicePrefix[] = "\\Device\\";
    size_t SrLen = sizeof(SystemRoot) - 1;

    if (!Path || !IsSep(Path[0]))
        return STATUS_OBJECT_NAME_INVALID;

    if (IopCompareNoCase(Path, SystemRoot, SrLen) == 0 && (Path[SrLen] == 0 || IsSep(Path[SrLen]))) {
        if (!BootDevice)
            return STATUS_OBJECT_PATH_NOT_FOUND;
        *Device = BootDevice;
        return CopyPath(Inner, InnerSize, "\\ONOOS\\", Path + SrLen);
    }

    if (IopCompareNoCase(Path + 1, DevicePrefix + 1, sizeof(DevicePrefix) - 2) == 0) {
        // Longest device name that prefixes the path at a separator.
        DEVICE_OBJECT *Best = NULL;
        size_t BestLen = 0;
        for (DEVICE_OBJECT *D = IoGetNextDevice(NULL); D; D = IoGetNextDevice(D)) {
            size_t L = strlen(D->Name);
            if (!D->Vpb || L <= BestLen || IopCompareNoCase(Path, D->Name, L) != 0)
                continue;
            if (Path[L] == 0 || IsSep(Path[L])) {
                Best = D;
                BestLen = L;
            }
        }
        if (!Best)
            return STATUS_OBJECT_PATH_NOT_FOUND;
        *Device = Best;
        return CopyPath(Inner, InnerSize, NULL, Path + BestLen);
    }

    if (!BootDevice)
        return STATUS_OBJECT_PATH_NOT_FOUND;
    *Device = BootDevice;
    return CopyPath(Inner, InnerSize, NULL, Path);
}

static NTSTATUS SendFileIrp(IO_FILE *File, IRP *Irp)
{
    IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
    Sp->FileObject = File;
    NTSTATUS Status = IoCallDriver(File->DeviceObject, Irp);
    return NT_SUCCESS(Status) ? Irp->IoStatus.Status : Status;
}

static NTSTATUS OpenFile(const char *Path, IO_FILE **Out)
{
    *Out = NULL;
    IO_FILE *File = ExAllocatePoolWithTag(sizeof(*File), IO_POOL_TAG('I', 'o', 'F', 'o'));
    if (!File)
        return STATUS_INSUFFICIENT_RESOURCES;
    memset(File, 0, sizeof(*File));

    DEVICE_OBJECT *Real;
    NTSTATUS Status = ResolvePath(Path, &Real, File->FileName, sizeof(File->FileName));
    if (NT_SUCCESS(Status))
        Status = IopMountVolume(Real);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(File, IO_POOL_TAG('I', 'o', 'F', 'o'));
        return Status;
    }
    File->Vpb = Real->Vpb;
    File->DeviceObject = Real->Vpb->DeviceObject;

    IRP *Irp = IoAllocateIrp(File->DeviceObject->StackSize);
    if (!Irp) {
        ExFreePoolWithTag(File, IO_POOL_TAG('I', 'o', 'F', 'o'));
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    IoGetNextIrpStackLocation(Irp)->MajorFunction = IRP_MJ_CREATE;
    Status = SendFileIrp(File, Irp);
    IoFreeIrp(Irp);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(File, IO_POOL_TAG('I', 'o', 'F', 'o'));
        return Status;
    }
    *Out = File;
    return STATUS_SUCCESS;
}

static NTSTATUS ReadFile(IO_FILE *File, uint64_t Offset, void *Buffer, uint32_t Length, uint32_t *BytesRead)
{
    if (BytesRead)
        *BytesRead = 0;
    IRP *Irp = IoAllocateIrp(File->DeviceObject->StackSize);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
    Sp->MajorFunction = IRP_MJ_READ;
    Sp->Parameters.Read.ByteOffset = Offset;
    Sp->Parameters.Read.Length = Length;
    Irp->UserBuffer = Buffer;
    NTSTATUS Status = SendFileIrp(File, Irp);
    if (NT_SUCCESS(Status)) {
        File->CurrentByteOffset = Offset + Irp->IoStatus.Information;
        if (BytesRead)
            *BytesRead = (uint32_t)Irp->IoStatus.Information;
    }
    IoFreeIrp(Irp);
    return Status;
}

static NTSTATUS WriteFile(IO_FILE *File, uint64_t Offset, const void *Buffer, uint32_t Length,
                          uint32_t *BytesWritten)
{
    if (BytesWritten)
        *BytesWritten = 0;
    IRP *Irp = IoAllocateIrp(File->DeviceObject->StackSize);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
    Sp->MajorFunction = IRP_MJ_WRITE;
    Sp->Parameters.Write.ByteOffset = Offset;
    Sp->Parameters.Write.Length = Length;
    Irp->UserBuffer = (void *)Buffer;
    NTSTATUS Status = SendFileIrp(File, Irp);
    if (NT_SUCCESS(Status)) {
        File->CurrentByteOffset = Offset + Irp->IoStatus.Information;
        if (BytesWritten)
            *BytesWritten = (uint32_t)Irp->IoStatus.Information;
    }
    IoFreeIrp(Irp);
    return Status;
}

static NTSTATUS QueryInformation(IO_FILE *File, uint32_t Class, void *Buffer, uint32_t Length)
{
    IRP *Irp = IoAllocateIrp(File->DeviceObject->StackSize);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    IO_STACK_LOCATION *Sp = IoGetNextIrpStackLocation(Irp);
    Sp->MajorFunction = IRP_MJ_QUERY_INFORMATION;
    Sp->Parameters.QueryFile.FileInformationClass = Class;
    Sp->Parameters.QueryFile.Length = Length;
    Irp->SystemBuffer = Buffer;
    NTSTATUS Status = SendFileIrp(File, Irp);
    IoFreeIrp(Irp);
    return Status;
}

static NTSTATUS QueryStandard(IO_FILE *File, FILE_STANDARD_INFORMATION *Info)
{
    return QueryInformation(File, FileStandardInformation, Info, sizeof(*Info));
}

static uint64_t GetFileSize(IO_FILE *File)
{
    FILE_STANDARD_INFORMATION Info;
    memset(&Info, 0, sizeof(Info));
    return NT_SUCCESS(QueryStandard(File, &Info)) ? (uint64_t)Info.EndOfFile : 0;
}

static void CloseFile(IO_FILE *File)
{
    if (!File)
        return;
    IRP *Irp = IoAllocateIrp(File->DeviceObject->StackSize);
    if (Irp) {
        IoGetNextIrpStackLocation(Irp)->MajorFunction = IRP_MJ_CLOSE;
        SendFileIrp(File, Irp);
        IoFreeIrp(Irp);
    }
    ExFreePoolWithTag(File, IO_POOL_TAG('I', 'o', 'F', 'o'));
}

static NTSTATUS LoadFile(const char *Path, void **Buffer, uint64_t *Size)
{
    *Buffer = NULL;
    *Size = 0;
    IO_FILE *File;
    NTSTATUS Status = OpenFile(Path, &File);
    if (!NT_SUCCESS(Status))
        return Status;

    FILE_STANDARD_INFORMATION Info;
    memset(&Info, 0, sizeof(Info));
    Status = QueryStandard(File, &Info);
    if (NT_SUCCESS(Status) && Info.Directory)
        Status = STATUS_FILE_IS_A_DIRECTORY;
    if (NT_SUCCESS(Status) && (uint64_t)Info.EndOfFile > (1ULL << 31))
        Status = STATUS_INSUFFICIENT_RESOURCES;
    if (!NT_SUCCESS(Status)) {
        CloseFile(File);
        return Status;
    }

    uint64_t Length = (uint64_t)Info.EndOfFile;
    uint8_t *Data = ExAllocatePoolWithTag(Length ? Length : 1, IO_FILE_TAG);
    if (!Data) {
        CloseFile(File);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    uint64_t Done = 0;
    while (Done < Length) {
        uint32_t Chunk = Length - Done > (1u << 20) ? (1u << 20) : (uint32_t)(Length - Done);
        uint32_t Got = 0;
        Status = ReadFile(File, Done, Data + Done, Chunk, &Got);
        if (!NT_SUCCESS(Status))
            break;
        if (Got == 0) {
            Status = STATUS_FILE_CORRUPT_ERROR;
            break;
        }
        Done += Got;
    }
    CloseFile(File);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(Data, IO_FILE_TAG);
        return Status;
    }
    *Buffer = Data;
    *Size = Length;
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Public entry points: each takes the file lock.
// ---------------------------------------------------------------------------

NTSTATUS IoOpenFile(const char *Path, IO_FILE **File)
{
    LockFiles();
    NTSTATUS Status = OpenFile(Path, File);
    UnlockFiles();
    return Status;
}

NTSTATUS IoReadFile(IO_FILE *File, uint64_t Offset, void *Buffer, uint32_t Length, uint32_t *BytesRead)
{
    LockFiles();
    NTSTATUS Status = ReadFile(File, Offset, Buffer, Length, BytesRead);
    UnlockFiles();
    return Status;
}

NTSTATUS IoWriteFile(IO_FILE *File, uint64_t Offset, const void *Buffer, uint32_t Length, uint32_t *BytesWritten)
{
    LockFiles();
    NTSTATUS Status = WriteFile(File, Offset, Buffer, Length, BytesWritten);
    UnlockFiles();
    return Status;
}

NTSTATUS IoQueryFileInformation(IO_FILE *File, uint32_t Class, void *Buffer, uint32_t Length)
{
    LockFiles();
    NTSTATUS Status = QueryInformation(File, Class, Buffer, Length);
    UnlockFiles();
    return Status;
}

uint64_t IoGetFileSize(IO_FILE *File)
{
    LockFiles();
    uint64_t Size = GetFileSize(File);
    UnlockFiles();
    return Size;
}

void IoCloseFile(IO_FILE *File)
{
    LockFiles();
    CloseFile(File);
    UnlockFiles();
}

NTSTATUS IoLoadFile(const char *Path, void **Buffer, uint64_t *Size)
{
    LockFiles();
    NTSTATUS Status = LoadFile(Path, Buffer, Size);
    UnlockFiles();
    return Status;
}

static char Upper(char C)
{
    return (C >= 'a' && C <= 'z') ? (char)(C - 'a' + 'A') : C;
}

void IoGetFileKey(IO_FILE *File, char *Key, size_t Size)
{
    static const char Onoos[] = "\\ONOOS\\";
    size_t OnoosLen = sizeof(Onoos) - 1;
    if (File->Vpb && File->Vpb->RealDevice == BootDevice &&
        IopCompareNoCase(File->FileName, Onoos, OnoosLen) == 0)
        RtlFormatString(Key, Size, "\\SystemRoot\\%s", File->FileName + OnoosLen);
    else
        RtlFormatString(Key, Size, "%s%s", File->Vpb && File->Vpb->RealDevice ? File->Vpb->RealDevice->Name : "",
                        File->FileName);
    for (char *P = Key; *P; P++)
        *P = Upper(*P);
}
