// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// File system services: NtCreateFile, NtOpenFile, NtReadFile, NtWriteFile,
// NtQueryInformationFile, NtSetInformationFile. Arguments, access rights and
// results follow the Microsoft Learn documentation of the matching Zw*
// routines.
//
// A handle refers to an object of type "File" that owns a kernel file
// (IO_FILE, see file.c). Limits for now:
//   - names are "\SystemRoot\..." or "\Device\<volume>\..." (no drive
//     letters, no RootDirectory), ASCII only;
//   - files are opened, never created, and never grow: FILE_OPEN and
//     FILE_OPEN_IF on an existing file only, writes stay inside the size;
//   - I/O is synchronous; the file position is kept per handle;
//   - ShareAccess is not enforced between handles, except that a file
//     whose program image is in use cannot be opened for writing, and the
//     page file cannot be opened at all.
// Reads and writes go through the memory manager's pages of the file, so
// they agree with mapped views (MmSyncFileSegment, MmWriteFileCoherent).
// The file lock of file.c is never held while user memory is touched: data
// goes through a kernel buffer.

#include <onoos/iop.h>
#include <onoos/ob.h>
#include <onoos/ex.h>
#include <onoos/mm.h>
#include <onoos/ke.h>
#include <onoos/sb.h>

#define FILE_OBJECT_TAG  POOL_TAG('F', 'i', 'l', 'e')
#define FILE_BUFFER_TAG  POOL_TAG('F', 'i', 'B', 'f')
#define FILE_CHUNK       (64u << 10)
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif

NTSTATUS NtSetEvent(HANDLE Handle, LONG *PreviousState);

typedef struct {
    IO_FILE *File;
    uint64_t Position;
    uint64_t Size;
    uint32_t Options;           // CreateOptions
    uint32_t Attributes;        // FILE_ATTRIBUTE_*
    bool Directory;
    bool Writable;              // opened with FILE_WRITE_DATA
    char Key[96];               // IoGetFileKey
} FILE_HANDLE_OBJECT;

OBJECT_TYPE *IoFileObjectType;

static void FileDelete(void *Object)
{
    FILE_HANDLE_OBJECT *F = Object;
    if (F->File)
        IoCloseFile(F->File);
}

void IopInitializeFileObjects(void)
{
    OBJECT_TYPE_INITIALIZER Init = { 0 };
    Init.GenericMapping = (GENERIC_MAPPING){ FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE,
                                             FILE_ALL_ACCESS };
    Init.ValidAccessMask = FILE_ALL_ACCESS;
    Init.PoolTag = FILE_OBJECT_TAG;
    Init.WaitObjectOffset = -1;
    Init.DeleteProcedure = FileDelete;
    if (!NT_SUCCESS(ObCreateObjectType(u"File", &Init, &IoFileObjectType)))
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x5000, 0, 0, 0);
}

static ACCESS_MASK MapGeneric(ACCESS_MASK A)
{
    if (A & GENERIC_READ)
        A |= FILE_GENERIC_READ;
    if (A & GENERIC_WRITE)
        A |= FILE_GENERIC_WRITE;
    if (A & GENERIC_EXECUTE)
        A |= FILE_GENERIC_EXECUTE;
    if (A & (GENERIC_ALL | MAXIMUM_ALLOWED))
        A |= FILE_ALL_ACCESS;
    return A & ~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
}

// UNICODE object name -> ASCII path for IoOpenFile.
static NTSTATUS NameToPath(const UNICODE_STRING *Name, char *Path, size_t Size)
{
    if (!Name || !Name->Buffer || !Name->Length || (Name->Length & 1))
        return STATUS_OBJECT_NAME_INVALID;
    size_t Chars = Name->Length / sizeof(WCHAR);
    if (Chars + 1 > Size)
        return STATUS_NAME_TOO_LONG;
    for (size_t i = 0; i < Chars; i++) {
        WCHAR C = Name->Buffer[i];
        if (C == 0 || C >= 0x80)
            return STATUS_OBJECT_NAME_INVALID;
        Path[i] = (char)C;
    }
    Path[Chars] = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS WriteIoStatus(IO_STATUS_BLOCK *User, NTSTATUS Status, ULONG_PTR Information)
{
    IO_STATUS_BLOCK Iosb = { .Status = Status, .Information = Information };
    return MmCopyToUser(User, &Iosb, sizeof(Iosb));
}

static NTSTATUS OpenCommon(HANDLE *UserHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *UserAttributes,
                           IO_STATUS_BLOCK *UserIosb, uint32_t Disposition, uint32_t Options)
{
    NTSTATUS Status;
    if (!NT_SUCCESS(Status = MmProbeForWrite(UserHandle, sizeof(HANDLE), sizeof(HANDLE))) ||
        !NT_SUCCESS(Status = MmProbeForWrite(UserIosb, sizeof(IO_STATUS_BLOCK), sizeof(ULONG_PTR))))
        return Status;
    if (Disposition != FILE_OPEN && Disposition != FILE_OPEN_IF)
        return STATUS_NOT_SUPPORTED;            // files cannot be created yet
    if ((Options & FILE_DIRECTORY_FILE) && (Options & FILE_NON_DIRECTORY_FILE))
        return STATUS_INVALID_PARAMETER;
    if ((Options & FILE_SYNCHRONOUS_IO_ALERT) && (Options & FILE_SYNCHRONOUS_IO_NONALERT))
        return STATUS_INVALID_PARAMETER;
    if (Options & FILE_DELETE_ON_CLOSE)
        return STATUS_NOT_SUPPORTED;
    ACCESS_MASK Access = MapGeneric(DesiredAccess);
    if (Access & ~(FILE_ALL_ACCESS | ACCESS_SYSTEM_SECURITY))
        return STATUS_ACCESS_DENIED;
    bool Write = Access & (FILE_WRITE_DATA | FILE_APPEND_DATA);

    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        return Status;
    char Path[IO_FILE_NAME_MAX];
    if (!Attributes)
        Status = STATUS_INVALID_PARAMETER;
    else if (Attributes->RootDirectory)
        Status = STATUS_NOT_SUPPORTED;          // relative opens come later
    else
        Status = NameToPath(Attributes->ObjectName, Path, sizeof(Path));
    ExReleaseObjectAttributes(&Captured);
    if (!NT_SUCCESS(Status) || !NT_SUCCESS(Status = SbCheckFilePath(Path)))
        return Status;

    IO_FILE *File;
    if (!NT_SUCCESS(Status = IoOpenFile(Path, &File))) {
        if (Disposition == FILE_OPEN_IF && Status == STATUS_OBJECT_NAME_NOT_FOUND)
            Status = STATUS_NOT_SUPPORTED;      // it would have to be created
        return Status;
    }

    FILE_STANDARD_INFORMATION Standard = { 0 };
    FILE_BASIC_INFORMATION Basic = { 0 };
    char Key[96];
    IoGetFileKey(File, Key, sizeof(Key));
    if (NT_SUCCESS(Status = IoQueryFileInformation(File, FileStandardInformation, &Standard, sizeof(Standard))) &&
        !NT_SUCCESS(IoQueryFileInformation(File, FileBasicInformation, &Basic, sizeof(Basic))))
        Basic.FileAttributes = Standard.Directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    // App Sandbox: its own data folder, system files read-only, the rest
    // through the file broker (docs/APP-SANDBOX.md). Any right that changes
    // the file counts as a write.
    bool Modify = Access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | DELETE |
                            WRITE_DAC | WRITE_OWNER);
    if (!NT_SUCCESS(Status))
        ;
    else if (!NT_SUCCESS(Status = SbCheckFileOpen(Key, Modify)))
        ;
    else if (MmIsPagingFile(Key))
        Status = STATUS_SHARING_VIOLATION;      // holds other processes' memory
    else if ((Options & FILE_DIRECTORY_FILE) && !Standard.Directory)
        Status = STATUS_NOT_A_DIRECTORY;
    else if ((Options & FILE_NON_DIRECTORY_FILE) && Standard.Directory)
        Status = STATUS_FILE_IS_A_DIRECTORY;
    else if (Write && Standard.Directory)
        Status = STATUS_FILE_IS_A_DIRECTORY;
    else if (Write && (Basic.FileAttributes & FILE_ATTRIBUTE_READONLY))
        Status = STATUS_ACCESS_DENIED;
    else if (Write && File->Vpb && File->Vpb->RealDevice &&
             (File->Vpb->RealDevice->Characteristics & FILE_READ_ONLY_DEVICE))
        Status = STATUS_MEDIA_WRITE_PROTECTED;
    else if (Write && !MmFlushImageSection(Key))
        Status = STATUS_SHARING_VIOLATION;      // a running program's image
    if (!NT_SUCCESS(Status)) {
        IoCloseFile(File);
        return Status;
    }

    FILE_HANDLE_OBJECT *F;
    if (!NT_SUCCESS(Status = ObCreateObject(UserMode, IoFileObjectType, NULL, sizeof(*F), (void **)&F))) {
        IoCloseFile(File);
        return Status;
    }
    memset(F, 0, sizeof(*F));
    F->File = File;
    F->Size = (uint64_t)Standard.EndOfFile;
    F->Options = Options;
    F->Attributes = Basic.FileAttributes;
    F->Directory = Standard.Directory;
    F->Writable = Write;
    memcpy(F->Key, Key, sizeof(F->Key));

    HANDLE Handle;
    Status = ObInsertObject(F, Access, UserMode, &Handle);     // deletes F (and closes File) on failure
    if (!NT_SUCCESS(Status))
        return Status;
    Status = ExReturnHandle(UserHandle, Handle, STATUS_SUCCESS);
    if (NT_SUCCESS(Status))
        WriteIoStatus(UserIosb, STATUS_SUCCESS, FILE_OPENED);
    return Status;
}

NTSTATUS NtCreateFile(HANDLE *FileHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *ObjectAttributes,
                      IO_STATUS_BLOCK *IoStatusBlock, const LARGE_INTEGER *AllocationSize, ULONG FileAttributes,
                      ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, void *EaBuffer,
                      ULONG EaLength)
{
    (void)AllocationSize;                       // only used when creating
    (void)FileAttributes;
    if (ShareAccess & ~(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE))
        return STATUS_INVALID_PARAMETER;
    if (EaBuffer || EaLength)
        return STATUS_EAS_NOT_SUPPORTED;
    return OpenCommon(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, CreateDisposition, CreateOptions);
}

NTSTATUS NtOpenFile(HANDLE *FileHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *ObjectAttributes,
                    IO_STATUS_BLOCK *IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions)
{
    if (ShareAccess & ~(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE))
        return STATUS_INVALID_PARAMETER;
    return OpenCommon(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, FILE_OPEN, OpenOptions);
}

// ---------------------------------------------------------------------------
// Reading and writing
// ---------------------------------------------------------------------------

static bool Synchronous(const FILE_HANDLE_OBJECT *F)
{
    return F->Options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT);
}

// Resolves the ByteOffset argument: an explicit offset, or the handle's
// position (NULL or FILE_USE_FILE_POINTER_POSITION, synchronous handles only).
static NTSTATUS GetOffset(FILE_HANDLE_OBJECT *F, const LARGE_INTEGER *UserOffset, uint64_t *Offset)
{
    LARGE_INTEGER O = { .QuadPart = -1 };
    if (UserOffset) {
        NTSTATUS Status = MmCopyFromUser(&O, UserOffset, sizeof(O));
        if (!NT_SUCCESS(Status))
            return Status;
    }
    bool UsePosition = !UserOffset || (O.HighPart == FILE_USE_FILE_POINTER_POSITION_HIGH &&
                                       O.LowPart == FILE_USE_FILE_POINTER_POSITION_LOW);
    if (UsePosition) {
        if (!Synchronous(F))
            return STATUS_INVALID_PARAMETER;
        *Offset = F->Position;
        return STATUS_SUCCESS;
    }
    if (O.QuadPart < 0)
        return STATUS_INVALID_PARAMETER;
    *Offset = (uint64_t)O.QuadPart;
    return STATUS_SUCCESS;
}

static NTSTATUS Transfer(HANDLE FileHandle, HANDLE Event, void *ApcRoutine, IO_STATUS_BLOCK *UserIosb,
                         void *UserBuffer, ULONG Length, const LARGE_INTEGER *UserOffset, bool Write)
{
    NTSTATUS Status;
    if (ApcRoutine)
        return STATUS_NOT_SUPPORTED;            // I/O completes before the call returns
    if (!NT_SUCCESS(Status = MmProbeForWrite(UserIosb, sizeof(IO_STATUS_BLOCK), sizeof(ULONG_PTR))))
        return Status;
    if (Length && !NT_SUCCESS(Status = Write ? MmProbeForRead(UserBuffer, Length, 1)
                                             : MmProbeForWrite(UserBuffer, Length, 1)))
        return Status;

    FILE_HANDLE_OBJECT *F;
    if (!NT_SUCCESS(Status = ObReferenceObjectByHandle(FileHandle, Write ? FILE_WRITE_DATA : FILE_READ_DATA,
                                                       IoFileObjectType, UserMode, (void **)&F, NULL)))
        return Status;
    uint64_t Offset;
    uint64_t Done = 0;
    uint8_t *Buffer = NULL;
    if (!NT_SUCCESS(Status = GetOffset(F, UserOffset, &Offset)))
        goto Out;
    if (F->Directory) {
        Status = STATUS_INVALID_DEVICE_REQUEST;
        goto Out;
    }
    if (Write && (Offset > F->Size || Length > F->Size - Offset)) {
        Status = STATUS_DISK_FULL;              // files cannot grow yet
        goto Out;
    }
    if (!Write && Offset >= F->Size && Length) {
        Status = STATUS_END_OF_FILE;
        goto Out;
    }
    uint64_t Total = Write ? Length : MIN((uint64_t)Length, F->Size - Offset);
    Buffer = Total ? ExAllocatePoolWithTag(MIN(Total, (uint64_t)FILE_CHUNK), FILE_BUFFER_TAG) : NULL;
    if (Total && !Buffer) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto Out;
    }
    while (Done < Total) {
        uint32_t Chunk = (uint32_t)MIN(Total - Done, (uint64_t)FILE_CHUNK);
        uint32_t Moved = 0;
        if (Write) {
            if (!NT_SUCCESS(Status = MmCopyFromUser(Buffer, (uint8_t *)UserBuffer + Done, Chunk)))
                break;
            Status = MmWriteFileCoherent(F->File, F->Key, Offset + Done, Buffer, Chunk, &Moved);
        } else {
            Status = IoReadFile(F->File, Offset + Done, Buffer, Chunk, &Moved);
            if (NT_SUCCESS(Status)) {
                MmSyncFileSegment(F->Key, Offset + Done, Buffer, Moved, false);
                Status = MmCopyToUser((uint8_t *)UserBuffer + Done, Buffer, Moved);
            }
        }
        if (!NT_SUCCESS(Status))
            break;
        Done += Moved;
        if (Moved < Chunk)
            break;
    }
    if (Synchronous(F))
        F->Position = Offset + Done;
Out:
    if (Buffer)
        ExFreePoolWithTag(Buffer, FILE_BUFFER_TAG);
    ObDereferenceObject(F);
    NTSTATUS Copy = WriteIoStatus(UserIosb, Status, (ULONG_PTR)Done);
    if (NT_SUCCESS(Status) && Event)
        NtSetEvent(Event, NULL);
    return NT_SUCCESS(Status) ? Copy : Status;
}

NTSTATUS NtReadFile(HANDLE FileHandle, HANDLE Event, void *ApcRoutine, void *ApcContext,
                    IO_STATUS_BLOCK *IoStatusBlock, void *Buffer, ULONG Length, const LARGE_INTEGER *ByteOffset,
                    const ULONG *Key)
{
    (void)ApcContext;
    (void)Key;
    return Transfer(FileHandle, Event, ApcRoutine, IoStatusBlock, Buffer, Length, ByteOffset, false);
}

NTSTATUS NtWriteFile(HANDLE FileHandle, HANDLE Event, void *ApcRoutine, void *ApcContext,
                     IO_STATUS_BLOCK *IoStatusBlock, const void *Buffer, ULONG Length,
                     const LARGE_INTEGER *ByteOffset, const ULONG *Key)
{
    (void)ApcContext;
    (void)Key;
    return Transfer(FileHandle, Event, ApcRoutine, IoStatusBlock, (void *)Buffer, Length, ByteOffset, true);
}

// ---------------------------------------------------------------------------
// Information
// ---------------------------------------------------------------------------

NTSTATUS NtQueryInformationFile(HANDLE FileHandle, IO_STATUS_BLOCK *IoStatusBlock, void *FileInformation,
                                ULONG Length, ULONG FileInformationClass)
{
    NTSTATUS Status;
    if (!NT_SUCCESS(Status = MmProbeForWrite(IoStatusBlock, sizeof(IO_STATUS_BLOCK), sizeof(ULONG_PTR))))
        return Status;
    ACCESS_MASK Needed = FileInformationClass == FileBasicInformation ? FILE_READ_ATTRIBUTES : 0;
    union {
        FILE_BASIC_INFORMATION Basic;
        FILE_STANDARD_INFORMATION Standard;
        FILE_POSITION_INFORMATION Position;
    } Info;
    uint32_t Size;
    switch (FileInformationClass) {
    case FileBasicInformation:    Size = sizeof(Info.Basic); break;
    case FileStandardInformation: Size = sizeof(Info.Standard); break;
    case FilePositionInformation: Size = sizeof(Info.Position); break;
    default:                      return STATUS_INVALID_INFO_CLASS;
    }
    if (Length < Size)
        return STATUS_INFO_LENGTH_MISMATCH;
    FILE_HANDLE_OBJECT *F;
    if (!NT_SUCCESS(Status = ObReferenceObjectByHandle(FileHandle, Needed, IoFileObjectType, UserMode, (void **)&F,
                                                       NULL)))
        return Status;
    memset(&Info, 0, sizeof(Info));
    if (FileInformationClass == FilePositionInformation)
        Info.Position.CurrentByteOffset.QuadPart = (int64_t)F->Position;
    else
        Status = IoQueryFileInformation(F->File, FileInformationClass, &Info, Size);
    ObDereferenceObject(F);
    if (NT_SUCCESS(Status))
        Status = MmCopyToUser(FileInformation, &Info, Size);
    if (NT_SUCCESS(Status))
        Status = WriteIoStatus(IoStatusBlock, STATUS_SUCCESS, Size);
    return Status;
}

NTSTATUS NtSetInformationFile(HANDLE FileHandle, IO_STATUS_BLOCK *IoStatusBlock, const void *FileInformation,
                              ULONG Length, ULONG FileInformationClass)
{
    NTSTATUS Status;
    if (!NT_SUCCESS(Status = MmProbeForWrite(IoStatusBlock, sizeof(IO_STATUS_BLOCK), sizeof(ULONG_PTR))))
        return Status;
    if (FileInformationClass != FilePositionInformation)
        return STATUS_INVALID_INFO_CLASS;       // nothing else can change yet
    FILE_POSITION_INFORMATION Position;
    if (Length < sizeof(Position))
        return STATUS_INFO_LENGTH_MISMATCH;
    if (!NT_SUCCESS(Status = MmCopyFromUser(&Position, FileInformation, sizeof(Position))))
        return Status;
    if (Position.CurrentByteOffset.QuadPart < 0)
        return STATUS_INVALID_PARAMETER;
    FILE_HANDLE_OBJECT *F;
    if (!NT_SUCCESS(Status = ObReferenceObjectByHandle(FileHandle, 0, IoFileObjectType, UserMode, (void **)&F,
                                                       NULL)))
        return Status;
    F->Position = (uint64_t)Position.CurrentByteOffset.QuadPart;
    ObDereferenceObject(F);
    return WriteIoStatus(IoStatusBlock, STATUS_SUCCESS, 0);
}

// ---------------------------------------------------------------------------
// For NtCreateSection
// ---------------------------------------------------------------------------

NTSTATUS IoReferenceFileForSection(HANDLE FileHandle, bool Execute, bool WriteThrough, IO_FILE **File,
                                   bool *Writable)
{
    ACCESS_MASK Needed = FILE_READ_DATA | (Execute ? FILE_EXECUTE : 0) | (WriteThrough ? FILE_WRITE_DATA : 0);
    FILE_HANDLE_OBJECT *F;
    NTSTATUS Status = ObReferenceObjectByHandle(FileHandle, Needed, IoFileObjectType, UserMode, (void **)&F, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    if (F->Directory)
        Status = STATUS_INVALID_FILE_FOR_SECTION;
    else
        // The segment gets a kernel file of its own (it outlives the handle).
        Status = IoOpenFile(F->Key, File);
    *Writable = F->Writable;
    ObDereferenceObject(F);
    return Status;
}
