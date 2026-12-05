// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// I/O manager (Io). NT-style driver model: driver objects with dispatch
// routines per major function, device objects stacked on each other, I/O
// request packets (IRPs) with one stack location per driver, volume
// parameter blocks (VPBs) linking a storage device to the file system that
// mounted it, and file objects.
//
// Names and numeric values (IRP_MJ_*, FILE_DEVICE_*, IOCTL codes, the
// information classes) follow the public Windows Driver Kit documentation.
// The structure LAYOUTS are OnoOS-internal for now and are not binary
// compatible with Windows drivers; that comes with the WDM loader.
//
// Current limits: everything is synchronous (no STATUS_PENDING, no completion
// routines) and not yet safe for concurrent callers; callers run at
// PASSIVE_LEVEL, one at a time.

#ifndef ONOOS_IO_H
#define ONOOS_IO_H

#include <onoos/kernel.h>
#include <onoos/ntdef.h>

#define IO_POOL_TAG(a, b, c, d) \
    ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))

// Pool tag of buffers returned by IoLoadFile (free with ExFreePoolWithTag).
#define IO_FILE_TAG IO_POOL_TAG('I', 'o', 'F', 'l')

// Major function codes.
#define IRP_MJ_CREATE                   0x00
#define IRP_MJ_CLOSE                    0x02
#define IRP_MJ_READ                     0x03
#define IRP_MJ_WRITE                    0x04
#define IRP_MJ_QUERY_INFORMATION        0x05
#define IRP_MJ_QUERY_VOLUME_INFORMATION 0x0A
#define IRP_MJ_DIRECTORY_CONTROL        0x0C
#define IRP_MJ_FILE_SYSTEM_CONTROL      0x0D
#define IRP_MJ_DEVICE_CONTROL           0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL  0x0F
#define IRP_MJ_CLEANUP                  0x12
#define IRP_MJ_PNP                      0x1B
#define IRP_MJ_MAXIMUM_FUNCTION         0x1B

// Minor function codes for IRP_MJ_FILE_SYSTEM_CONTROL.
#define IRP_MN_USER_FS_REQUEST          0x00
#define IRP_MN_MOUNT_VOLUME             0x01

// Device types.
#define FILE_DEVICE_CD_ROM              0x00000002
#define FILE_DEVICE_CD_ROM_FILE_SYSTEM  0x00000003
#define FILE_DEVICE_CONTROLLER          0x00000004
#define FILE_DEVICE_DISK                0x00000007
#define FILE_DEVICE_DISK_FILE_SYSTEM    0x00000008
#define FILE_DEVICE_FILE_SYSTEM         0x00000009
#define FILE_DEVICE_KEYBOARD            0x0000000B

// Device characteristics.
#define FILE_REMOVABLE_MEDIA            0x00000001
#define FILE_READ_ONLY_DEVICE           0x00000002

// Device I/O control codes (CTL_CODE values from the public headers' layout).
#define IOCTL_DISK_GET_DRIVE_GEOMETRY   0x00070000
#define IOCTL_DISK_GET_LENGTH_INFO      0x0007405C

typedef struct {
    int64_t  Cylinders;
    uint32_t MediaType;          // 11 = RemovableMedia, 12 = FixedMedia
    uint32_t TracksPerCylinder;
    uint32_t SectorsPerTrack;
    uint32_t BytesPerSector;
} DISK_GEOMETRY;

typedef struct {
    int64_t Length;              // bytes
} GET_LENGTH_INFORMATION;

// File information classes and structures: include/onoos/ntdef.h.

typedef struct _DRIVER_OBJECT DRIVER_OBJECT;
typedef struct _DEVICE_OBJECT DEVICE_OBJECT;
typedef struct _FILE_OBJECT FILE_OBJECT;
typedef struct _IRP IRP;
typedef struct _VPB VPB;

typedef NTSTATUS (*PDRIVER_DISPATCH)(DEVICE_OBJECT *DeviceObject, IRP *Irp);
typedef NTSTATUS (*PDRIVER_INITIALIZE)(DRIVER_OBJECT *DriverObject);

struct _DRIVER_OBJECT {
    DRIVER_OBJECT *Next;                 // all loaded drivers
    const char *DriverName;              // e.g. "\\Driver\\Ahci"
    DEVICE_OBJECT *DeviceObject;         // first device created by this driver
    PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1];
    void *DriverExtension;               // free for the driver
};

#define IO_DEVICE_NAME_MAX 64

struct _DEVICE_OBJECT {
    DEVICE_OBJECT *NextDevice;           // next device of the same driver
    DEVICE_OBJECT *NextGlobal;           // all devices, creation order
    DRIVER_OBJECT *DriverObject;
    DEVICE_OBJECT *AttachedDevice;       // device stacked on top of this one
    DEVICE_OBJECT *LowerDevice;          // device this one is attached to
    uint32_t DeviceType;                 // FILE_DEVICE_*
    uint32_t Characteristics;            // FILE_REMOVABLE_MEDIA, ...
    uint32_t SectorSize;                 // storage: bytes per sector
    uint8_t  StackSize;                  // IRP stack locations needed
    VPB *Vpb;                            // storage devices only
    void *DeviceExtension;               // driver-defined, zeroed
    char Name[IO_DEVICE_NAME_MAX];       // e.g. "\\Device\\CdRom0"
};

struct _VPB {
    DEVICE_OBJECT *DeviceObject;         // file system volume device, when mounted
    DEVICE_OBJECT *RealDevice;           // the disk / partition / CD device
    bool Mounted;
    uint32_t SerialNumber;
    char VolumeLabel[33];
    const char *FileSystemName;          // "FAT12", "FAT16", "FAT32", ...
};

#define IO_FILE_NAME_MAX 260

struct _FILE_OBJECT {
    DEVICE_OBJECT *DeviceObject;         // volume device of the file system
    VPB *Vpb;
    void *FsContext;                     // file system per-file data
    void *FsContext2;
    uint64_t CurrentByteOffset;
    char FileName[IO_FILE_NAME_MAX];     // path inside the volume, "\\DIR\\FILE.EXT"
};

typedef FILE_OBJECT IO_FILE;

typedef struct {
    uint8_t MajorFunction;
    uint8_t MinorFunction;
    uint8_t Flags;
    uint8_t Control;
    union {
        struct { uint32_t Options; } Create;
        struct { uint32_t Length; uint64_t ByteOffset; } Read;
        struct { uint32_t Length; uint64_t ByteOffset; } Write;
        struct { uint32_t Length; uint32_t FileInformationClass; } QueryFile;
        struct {
            uint32_t OutputBufferLength;
            uint32_t InputBufferLength;
            uint32_t IoControlCode;
        } DeviceIoControl;
        struct { VPB *Vpb; DEVICE_OBJECT *DeviceObject; } MountVolume;
    } Parameters;
    DEVICE_OBJECT *DeviceObject;         // set by IoCallDriver
    FILE_OBJECT *FileObject;
} IO_STACK_LOCATION;

struct _IRP {
    IO_STATUS_BLOCK IoStatus;
    void *UserBuffer;                    // read/write data
    void *SystemBuffer;                  // METHOD_BUFFERED in/out, query buffers
    uint8_t StackCount;
    int8_t  CurrentLocation;             // StackCount + 1 = not yet sent
    bool    Completed;
    IO_STACK_LOCATION *CurrentStackLocation;
    IO_STACK_LOCATION Stack[];           // Stack[StackCount - 1] is used first
};

static inline IO_STACK_LOCATION *IoGetCurrentIrpStackLocation(IRP *Irp)
{
    return Irp->CurrentStackLocation;
}

static inline IO_STACK_LOCATION *IoGetNextIrpStackLocation(IRP *Irp)
{
    return Irp->CurrentStackLocation - 1;
}

static inline void IoCopyCurrentIrpStackLocationToNext(IRP *Irp)
{
    *IoGetNextIrpStackLocation(Irp) = *IoGetCurrentIrpStackLocation(Irp);
}

static inline void IoSkipCurrentIrpStackLocation(IRP *Irp)
{
    Irp->CurrentLocation++;
    Irp->CurrentStackLocation++;
}

// ---------------------------------------------------------------------------
// Driver and device objects
// ---------------------------------------------------------------------------

NTSTATUS IoCreateDevice(DRIVER_OBJECT *Driver, uint32_t ExtensionSize, const char *Name,
                        uint32_t DeviceType, uint32_t Characteristics, DEVICE_OBJECT **Device);
DEVICE_OBJECT *IoAttachDeviceToDeviceStack(DEVICE_OBJECT *Source, DEVICE_OBJECT *Target);
DEVICE_OBJECT *IoGetDeviceByName(const char *Name);   // exact match, case-insensitive
DEVICE_OBJECT *IoGetNextDevice(DEVICE_OBJECT *After);  // iterate all devices (NULL = first)

// Registers a file system control device; it gets IRP_MN_MOUNT_VOLUME requests.
void IoRegisterFileSystem(DEVICE_OBJECT *FsControlDevice);

// ---------------------------------------------------------------------------
// IRPs
// ---------------------------------------------------------------------------

IRP *IoAllocateIrp(uint8_t StackSize);
void IoFreeIrp(IRP *Irp);
NTSTATUS IoCallDriver(DEVICE_OBJECT *Device, IRP *Irp);
void IoCompleteRequest(IRP *Irp, int8_t PriorityBoost);
#define IO_NO_INCREMENT 0

// Synchronous helpers for drivers.
NTSTATUS IoSynchronousRead(DEVICE_OBJECT *Device, void *Buffer, uint32_t Length, uint64_t Offset,
                           uint32_t *BytesRead);
NTSTATUS IoSynchronousDeviceControl(DEVICE_OBJECT *Device, uint32_t Code, const void *Input,
                                    uint32_t InputLength, void *Output, uint32_t OutputLength,
                                    uint32_t *BytesReturned);
// Reads any byte range from a storage device, handling sector alignment.
NTSTATUS IoReadDeviceBytes(DEVICE_OBJECT *Device, uint64_t Offset, void *Buffer, uint32_t Length);
NTSTATUS IoSynchronousWrite(DEVICE_OBJECT *Device, const void *Buffer, uint32_t Length, uint64_t Offset,
                            uint32_t *BytesWritten);
// Writes any byte range to a storage device (read-modify-write of partial sectors).
NTSTATUS IoWriteDeviceBytes(DEVICE_OBJECT *Device, uint64_t Offset, const void *Buffer, uint32_t Length);
// Total size of a storage device in bytes (0 on error).
uint64_t IoGetDeviceLength(DEVICE_OBJECT *Device);

// ---------------------------------------------------------------------------
// Files (kernel API used by the image loader and the rest of the kernel)
//
// Path forms:
//   "\\SystemRoot\\SYSTEM\\NTDLL.DLL"   -> boot volume, \ONOOS\SYSTEM\NTDLL.DLL
//   "\\ONOOS\\SYSTEM\\NTDLL.DLL"        -> boot volume, from its root
//   "\\Device\\CdRom0\\EFI\\BOOT"       -> a given volume (any device name)
// '/' is accepted as a separator. Names are case-insensitive.
// ---------------------------------------------------------------------------

NTSTATUS IoOpenFile(const char *Path, IO_FILE **File);
NTSTATUS IoReadFile(IO_FILE *File, uint64_t Offset, void *Buffer, uint32_t Length, uint32_t *BytesRead);
// Writes inside the file's current size (file systems do not grow files yet:
// STATUS_END_OF_FILE past the end, STATUS_MEDIA_WRITE_PROTECTED on read-only
// media).
NTSTATUS IoWriteFile(IO_FILE *File, uint64_t Offset, const void *Buffer, uint32_t Length, uint32_t *BytesWritten);
// Name that identifies the file whatever path opened it, upper case: the
// "\SystemRoot\..." form for files under \ONOOS on the boot volume,
// "<volume device>\<path>" otherwise. Used as the image section cache key.
void IoGetFileKey(IO_FILE *File, char *Key, size_t Size);
uint64_t IoGetFileSize(IO_FILE *File);
// For NtCreateSection: checks the handle's access (read, plus execute and
// write as asked) and opens a new kernel file on the same file (the section
// keeps it). *Writable: the handle may write the file.
NTSTATUS IoReferenceFileForSection(HANDLE FileHandle, bool Execute, bool WriteThrough, IO_FILE **File,
                                   bool *Writable);
// FileBasicInformation or FileStandardInformation into a kernel buffer.
NTSTATUS IoQueryFileInformation(IO_FILE *File, uint32_t Class, void *Buffer, uint32_t Length);
void IoCloseFile(IO_FILE *File);
// Reads a whole file into non-paged pool. Free with ExFreePoolWithTag(Buffer, IO_FILE_TAG).
NTSTATUS IoLoadFile(const char *Path, void **Buffer, uint64_t *Size);

// The volume the kernel was loaded from (holds \ONOOS\SYSTEM\ONOKRNL.EXE), or NULL.
DEVICE_OBJECT *IoGetBootDevice(void);

// ---------------------------------------------------------------------------
// Keyboard class devices ("\\Device\\KeyboardClass0"): IRP_MJ_READ returns an
// array of KEYBOARD_INPUT_DATA (scan code set 1 make codes, as documented for
// the Windows keyboard class driver). Reads never block for now: Information
// is 0 when no key is waiting.
// ---------------------------------------------------------------------------

#define KEY_MAKE  0
#define KEY_BREAK 1
#define KEY_E0    2
#define KEY_E1    4

typedef struct {
    uint16_t UnitId;
    uint16_t MakeCode;
    uint16_t Flags;
    uint16_t Reserved;
    uint32_t ExtraInformation;
} KEYBOARD_INPUT_DATA;

// ---------------------------------------------------------------------------
// Console input (PS/2 keyboard for now)
// ---------------------------------------------------------------------------

// Starts a system thread that echoes typed lines on the console (keyboard
// test before a shell exists). Does nothing when there is no keyboard.
void IoStartConsoleEcho(void);

// Returns the next character typed, or 0 if none and Wait is false.
// Special keys are returned as IO_KEY_* codes (>= 0x80).
int IoConsoleReadChar(bool Wait);

// The secure prompt's exclusive use of the console (kernel/se/prompt.c):
// while it is held, no one else gets a key and NtDisplayString waits.
// Acquire returns false when there is no keyboard. Keys typed before the
// acquire are thrown away. ReadChar returns 0 once Deadline (interrupt
// time, 100 ns units) has passed.
bool IoAcquireSecureConsole(void);
void IoReleaseSecureConsole(void);
int IoSecureConsoleReadChar(uint64_t Deadline);
void IoWaitForConsole(void);    // returns once no secure prompt is showing
#define IO_KEY_UP     0x80
#define IO_KEY_DOWN   0x81
#define IO_KEY_LEFT   0x82
#define IO_KEY_RIGHT  0x83
#define IO_KEY_HOME   0x84
#define IO_KEY_END    0x85
#define IO_KEY_DELETE 0x86
#define IO_KEY_PGUP   0x87
#define IO_KEY_PGDN   0x88
#define IO_KEY_F1     0x90   // F1..F12 = 0x90..0x9B

// ---------------------------------------------------------------------------
// Initialisation
// ---------------------------------------------------------------------------

// Parses ACPI, enumerates PCI, starts the built-in drivers, scans partitions,
// mounts the boot volume. Needs the pool.
void IoInitSystem(LOADER_BLOCK *Lb);

// Loads a signed driver image and calls its DriverEntry. Unsigned or
// tampered images fail with STATUS_INVALID_IMAGE_HASH (docs/CODE-INTEGRITY.md).
NTSTATUS IoLoadDriver(const char *ImagePath, const char *DriverName, DRIVER_OBJECT **Driver);
// Loads the drivers of \SystemRoot\SYSTEM\DRIVERS listed in io/ioload.c.
void IoLoadBootDrivers(void);

#endif
