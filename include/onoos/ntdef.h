// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Basic NT types shared by the kernel and the user-mode DLLs (ntdll and up).
// Names, layouts and numeric values follow the public Microsoft Learn
// documentation of the Windows driver and native APIs (x64 layouts only).

#ifndef ONOOS_NTDEF_H
#define ONOOS_NTDEF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <onoos/ntstatus.h>

typedef void *HANDLE;
typedef uint16_t WCHAR;
typedef uint32_t ACCESS_MASK;
typedef uint32_t ULONG;
typedef int32_t LONG;
typedef uint16_t USHORT;
typedef uint8_t UCHAR;
typedef uint8_t BOOLEAN;
typedef uint64_t ULONG_PTR;
typedef uint64_t SIZE_T;
typedef uint64_t KAFFINITY;
typedef int32_t KPRIORITY;

// 64-bit signed value; times are in 100 ns units. A negative timeout is
// relative to now, a positive one is an absolute system time.
typedef union {
    struct {
        uint32_t LowPart;
        int32_t HighPart;
    };
    int64_t QuadPart;
} LARGE_INTEGER;

typedef enum {
    KernelMode = 0,
    UserMode = 1,
} KPROCESSOR_MODE;

// Counted UTF-16 string. Length and MaximumLength are in bytes and Buffer is
// not necessarily NUL terminated.
typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad;
    WCHAR *Buffer;
} UNICODE_STRING;

// Counted 8-bit string (ANSI_STRING / STRING). Length and MaximumLength are
// in bytes; Buffer is not necessarily NUL terminated.
typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad;
    char *Buffer;
} ANSI_STRING;

#define RTL_CONSTANT_STRING(s) { sizeof(s) - sizeof((s)[0]), sizeof(s), 0, (WCHAR *)(s) }

typedef struct {
    uint32_t Length;              // sizeof(OBJECT_ATTRIBUTES)
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    uint32_t Attributes;          // OBJ_*
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

#define OBJ_INHERIT             0x00000002u
#define OBJ_PERMANENT           0x00000010u
#define OBJ_EXCLUSIVE           0x00000020u
#define OBJ_CASE_INSENSITIVE    0x00000040u
#define OBJ_OPENIF              0x00000080u
#define OBJ_OPENLINK            0x00000100u
#define OBJ_KERNEL_HANDLE       0x00000200u
#define OBJ_FORCE_ACCESS_CHECK  0x00000400u
#define OBJ_VALID_ATTRIBUTES    0x000007F2u

#define InitializeObjectAttributes(p, n, a, r, s) do { \
        (p)->Length = sizeof(OBJECT_ATTRIBUTES);           \
        (p)->RootDirectory = (r);                          \
        (p)->Attributes = (a);                             \
        (p)->ObjectName = (n);                             \
        (p)->SecurityDescriptor = (s);                     \
        (p)->SecurityQualityOfService = NULL;              \
    } while (0)

typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID;

#define NtCurrentProcess() ((HANDLE)(intptr_t)-1)
#define NtCurrentThread()  ((HANDLE)(intptr_t)-2)

// Access rights.
#define DELETE                   0x00010000u
#define READ_CONTROL             0x00020000u
#define WRITE_DAC                0x00040000u
#define WRITE_OWNER              0x00080000u
#define SYNCHRONIZE              0x00100000u
#define STANDARD_RIGHTS_REQUIRED 0x000F0000u
#define STANDARD_RIGHTS_READ     READ_CONTROL
#define STANDARD_RIGHTS_WRITE    READ_CONTROL
#define STANDARD_RIGHTS_EXECUTE  READ_CONTROL
#define STANDARD_RIGHTS_ALL      0x001F0000u
#define SPECIFIC_RIGHTS_ALL      0x0000FFFFu
#define ACCESS_SYSTEM_SECURITY   0x01000000u
#define MAXIMUM_ALLOWED          0x02000000u
#define GENERIC_READ             0x80000000u
#define GENERIC_WRITE            0x40000000u
#define GENERIC_EXECUTE          0x20000000u
#define GENERIC_ALL              0x10000000u

typedef struct {
    ACCESS_MASK GenericRead;
    ACCESS_MASK GenericWrite;
    ACCESS_MASK GenericExecute;
    ACCESS_MASK GenericAll;
} GENERIC_MAPPING;

// Process and thread specific rights.
#define PROCESS_TERMINATE                 0x0001u
#define PROCESS_CREATE_THREAD             0x0002u
#define PROCESS_VM_OPERATION              0x0008u
#define PROCESS_VM_READ                   0x0010u
#define PROCESS_VM_WRITE                  0x0020u
#define PROCESS_DUP_HANDLE                0x0040u
#define PROCESS_CREATE_PROCESS            0x0080u
#define PROCESS_SET_INFORMATION           0x0200u
#define PROCESS_QUERY_INFORMATION         0x0400u
#define PROCESS_SUSPEND_RESUME            0x0800u
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000u
#define PROCESS_ALL_ACCESS                (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFFu)
#define THREAD_TERMINATE                  0x0001u
#define THREAD_SUSPEND_RESUME             0x0002u
#define THREAD_ALERT                      0x0004u
#define THREAD_GET_CONTEXT                0x0008u
#define THREAD_SET_CONTEXT                0x0010u
#define THREAD_SET_INFORMATION            0x0020u
#define THREAD_QUERY_INFORMATION          0x0040u
#define THREAD_SET_THREAD_TOKEN           0x0080u
#define THREAD_IMPERSONATE                0x0100u
#define THREAD_DIRECT_IMPERSONATION       0x0200u
#define THREAD_QUERY_LIMITED_INFORMATION  0x0800u
#define THREAD_ALL_ACCESS                 (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFFu)

#define DIRECTORY_QUERY                 0x0001u
#define DIRECTORY_TRAVERSE              0x0002u
#define DIRECTORY_CREATE_OBJECT         0x0004u
#define DIRECTORY_CREATE_SUBDIRECTORY   0x0008u
#define DIRECTORY_ALL_ACCESS            (STANDARD_RIGHTS_REQUIRED | 0xFu)
#define SYMBOLIC_LINK_QUERY             0x0001u
#define SYMBOLIC_LINK_ALL_ACCESS        (STANDARD_RIGHTS_REQUIRED | 0x1u)
#define EVENT_QUERY_STATE               0x0001u
#define EVENT_MODIFY_STATE              0x0002u
#define EVENT_ALL_ACCESS                (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3u)
#define MUTANT_QUERY_STATE              0x0001u
#define MUTANT_ALL_ACCESS               (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1u)
#define SEMAPHORE_QUERY_STATE           0x0001u
#define SEMAPHORE_MODIFY_STATE          0x0002u
#define SEMAPHORE_ALL_ACCESS            (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3u)
#define TIMER_QUERY_STATE               0x0001u
#define TIMER_MODIFY_STATE              0x0002u
#define TIMER_ALL_ACCESS                (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3u)

typedef enum {
    NotificationEvent = 0,
    SynchronizationEvent = 1,
} EVENT_TYPE;

typedef enum {
    NotificationTimer = 0,
    SynchronizationTimer = 1,
} TIMER_TYPE;

typedef enum {
    WaitAll = 0,
    WaitAny = 1,
} WAIT_TYPE;

// Virtual memory: allocation types, protections and query results.
#define MEM_COMMIT        0x00001000u
#define MEM_RESERVE       0x00002000u
#define MEM_DECOMMIT      0x00004000u
#define MEM_RELEASE       0x00008000u
#define MEM_FREE          0x00010000u
#define MEM_PRIVATE       0x00020000u
#define MEM_MAPPED        0x00040000u
#define MEM_RESET         0x00080000u
#define MEM_TOP_DOWN      0x00100000u
#define MEM_IMAGE         0x01000000u
#define MEM_LARGE_PAGES   0x20000000u     // 2 MiB pages, needs SeLockMemoryPrivilege

#define PAGE_NOACCESS          0x001u
#define PAGE_READONLY          0x002u
#define PAGE_READWRITE         0x004u
#define PAGE_WRITECOPY         0x008u
#define PAGE_EXECUTE           0x010u
#define PAGE_EXECUTE_READ      0x020u
#define PAGE_EXECUTE_READWRITE 0x040u
#define PAGE_EXECUTE_WRITECOPY 0x080u
#define PAGE_GUARD             0x100u
#define PAGE_NOCACHE           0x200u
#define PAGE_WRITECOMBINE      0x400u

typedef struct {
    void *BaseAddress;
    void *AllocationBase;
    uint32_t AllocationProtect;
    uint16_t PartitionId;
    uint16_t Pad0;
    uint64_t RegionSize;
    uint32_t State;     // MEM_COMMIT, MEM_RESERVE or MEM_FREE
    uint32_t Protect;
    uint32_t Type;      // MEM_PRIVATE, MEM_MAPPED or MEM_IMAGE
    uint32_t Pad1;
} MEMORY_BASIC_INFORMATION;

// Sections (Microsoft Learn: ZwCreateSection, ZwMapViewOfSection,
// CreateFileMapping). SEC_* go in AllocationAttributes.
#define SEC_FILE                0x00800000u
#define SEC_IMAGE               0x01000000u
#define SEC_RESERVE             0x04000000u
#define SEC_COMMIT              0x08000000u
#define SEC_NOCACHE             0x10000000u

#define SECTION_QUERY           0x0001u
#define SECTION_MAP_WRITE       0x0002u
#define SECTION_MAP_READ        0x0004u
#define SECTION_MAP_EXECUTE     0x0008u
#define SECTION_EXTEND_SIZE     0x0010u
#define SECTION_ALL_ACCESS      (STANDARD_RIGHTS_REQUIRED | 0x1Fu)

typedef enum {
    ViewShare = 1,              // the view is mapped in child processes too
    ViewUnmap = 2,              // it is not
} SECTION_INHERIT;

// NtQuerySection information classes.
#define SectionBasicInformation 0

typedef struct {
    void *BaseAddress;          // always NULL (based sections are not supported)
    uint32_t AllocationAttributes;
    uint32_t Pad0;
    LARGE_INTEGER MaximumSize;
} SECTION_BASIC_INFORMATION;

// NtQueryInformationProcess(ProcessVmCounters): the process memory counters,
// in bytes (the fields of PROCESS_MEMORY_COUNTERS_EX, documented for
// GetProcessMemoryInfo, preceded by the virtual sizes).
#define ProcessVmCounters 3

typedef struct {
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    uint32_t PageFaultCount;
    uint32_t Pad0;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;       // private committed memory (there is no page file)
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;        // VM_COUNTERS_EX only
} VM_COUNTERS_EX;

// ---------------------------------------------------------------------------
// Files (NtCreateFile, NtOpenFile, NtReadFile, NtWriteFile,
// NtQueryInformationFile, NtSetInformationFile; values as documented on
// Microsoft Learn for the matching Zw* routines and "File Access Rights
// Constants").
// ---------------------------------------------------------------------------

typedef struct {
    union {
        NTSTATUS Status;
        void *Pointer;
    };
    ULONG_PTR Information;      // bytes transferred, FILE_OPENED, ...
} IO_STATUS_BLOCK;

#define FILE_READ_DATA            0x0001u
#define FILE_LIST_DIRECTORY       0x0001u
#define FILE_WRITE_DATA           0x0002u
#define FILE_APPEND_DATA          0x0004u
#define FILE_READ_EA              0x0008u
#define FILE_WRITE_EA             0x0010u
#define FILE_EXECUTE              0x0020u
#define FILE_TRAVERSE             0x0020u
#define FILE_READ_ATTRIBUTES      0x0080u
#define FILE_WRITE_ATTRIBUTES     0x0100u
#define FILE_ALL_ACCESS           (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1FFu)
#define FILE_GENERIC_READ         (STANDARD_RIGHTS_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE)
#define FILE_GENERIC_WRITE        (STANDARD_RIGHTS_WRITE | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | \
                                   FILE_APPEND_DATA | SYNCHRONIZE)
#define FILE_GENERIC_EXECUTE      (STANDARD_RIGHTS_EXECUTE | FILE_READ_ATTRIBUTES | FILE_EXECUTE | SYNCHRONIZE)

#define FILE_SHARE_READ           0x1u
#define FILE_SHARE_WRITE          0x2u
#define FILE_SHARE_DELETE         0x4u

// CreateDisposition
#define FILE_SUPERSEDE            0u
#define FILE_OPEN                 1u
#define FILE_CREATE               2u
#define FILE_OPEN_IF              3u
#define FILE_OVERWRITE            4u
#define FILE_OVERWRITE_IF         5u

// CreateOptions
#define FILE_DIRECTORY_FILE           0x00000001u
#define FILE_WRITE_THROUGH            0x00000002u
#define FILE_SEQUENTIAL_ONLY          0x00000004u
#define FILE_SYNCHRONOUS_IO_ALERT     0x00000010u
#define FILE_SYNCHRONOUS_IO_NONALERT  0x00000020u
#define FILE_NON_DIRECTORY_FILE       0x00000040u
#define FILE_RANDOM_ACCESS            0x00000800u
#define FILE_DELETE_ON_CLOSE          0x00001000u

// IO_STATUS_BLOCK.Information of NtCreateFile
#define FILE_SUPERSEDED           0u
#define FILE_OPENED               1u
#define FILE_CREATED              2u
#define FILE_OVERWRITTEN          3u
#define FILE_EXISTS               4u
#define FILE_DOES_NOT_EXIST       5u

// ByteOffset of NtReadFile/NtWriteFile: use the current file position.
#define FILE_USE_FILE_POINTER_POSITION_LOW  0xFFFFFFFEu
#define FILE_USE_FILE_POINTER_POSITION_HIGH (-1)

// File attributes (FAT/NTFS values).
#define FILE_ATTRIBUTE_READONLY  0x01u
#define FILE_ATTRIBUTE_HIDDEN    0x02u
#define FILE_ATTRIBUTE_SYSTEM    0x04u
#define FILE_ATTRIBUTE_DIRECTORY 0x10u
#define FILE_ATTRIBUTE_ARCHIVE   0x20u
#define FILE_ATTRIBUTE_NORMAL    0x80u

// File information classes.
#define FileBasicInformation      4
#define FileStandardInformation   5
#define FilePositionInformation   14

typedef struct {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG FileAttributes;
    ULONG Pad0;
} FILE_BASIC_INFORMATION;

typedef struct {
    int64_t AllocationSize;
    int64_t EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
} FILE_STANDARD_INFORMATION;

typedef struct {
    LARGE_INTEGER CurrentByteOffset;
} FILE_POSITION_INFORMATION;

_Static_assert(sizeof(IO_STATUS_BLOCK) == 16, "x64 IO_STATUS_BLOCK layout");
_Static_assert(sizeof(FILE_BASIC_INFORMATION) == 40, "x64 FILE_BASIC_INFORMATION layout");
_Static_assert(sizeof(FILE_STANDARD_INFORMATION) == 24, "x64 FILE_STANDARD_INFORMATION layout");
_Static_assert(sizeof(MEMORY_BASIC_INFORMATION) == 48, "x64 MEMORY_BASIC_INFORMATION layout");
_Static_assert(sizeof(SECTION_BASIC_INFORMATION) == 24, "x64 SECTION_BASIC_INFORMATION layout");
_Static_assert(sizeof(VM_COUNTERS_EX) == 96, "x64 VM_COUNTERS_EX layout");
_Static_assert(sizeof(OBJECT_ATTRIBUTES) == 48, "x64 OBJECT_ATTRIBUTES layout");
_Static_assert(sizeof(ANSI_STRING) == 16, "x64 ANSI_STRING layout");
_Static_assert(sizeof(UNICODE_STRING) == 16, "x64 UNICODE_STRING layout");

#endif
