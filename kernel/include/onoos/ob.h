// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Object manager (Ob): typed, reference-counted kernel objects, the object
// namespace (directories, symbolic links, parse procedures) and per-process
// handle tables.
//
// The model follows the publicly documented NT object manager (Microsoft
// Learn "Managing Kernel Objects", "Object Names", "Object Directories",
// "Windows Internals"): every object has a header with a pointer count and a
// handle count, a type, and optionally a name in a directory. Structures are
// OnoOS's own.
//
// Reference rules:
//   - ObCreateObject returns the object with one pointer reference.
//   - ObInsertObject moves that reference into the new handle (or, with
//     Handle == NULL, into the namespace for a permanent object). On failure
//     the object is dereferenced, so it is deleted.
//   - ObReferenceObjectBy* add a reference the caller releases with
//     ObDereferenceObject.
//   - An object is deleted (type's DeleteProcedure, then freed) when both
//     counts reach zero. A named, non-permanent object leaves its directory
//     when its last handle is closed.

#ifndef ONOOS_OB_H
#define ONOOS_OB_H

#include <onoos/ke.h>
#include <onoos/rtl.h>

typedef struct OBJECT_TYPE OBJECT_TYPE;
typedef struct OBJECT_DIRECTORY OBJECT_DIRECTORY;
struct TOKEN;                           // access token (se.h)

typedef void (*OB_DELETE_METHOD)(void *Object);
typedef void (*OB_CLOSE_METHOD)(KPROCESS *Process, void *Object, ACCESS_MASK GrantedAccess,
                                uint64_t ProcessHandleCount, uint64_t SystemHandleCount);
// Called when a name lookup reaches an object of this type with path left
// (e.g. "\Device\HarddiskVolume1" + "\dir\file.txt"). RemainingName is the
// rest, starting with '\' (may be empty). Returns a referenced object, or
// STATUS_REPARSE after rewriting CompleteName to restart the lookup.
typedef NTSTATUS (*OB_PARSE_METHOD)(void *ParseObject, OBJECT_TYPE *ObjectType, ACCESS_MASK DesiredAccess,
                                    KPROCESSOR_MODE Mode, uint32_t Attributes, UNICODE_STRING *CompleteName,
                                    UNICODE_STRING *RemainingName, void *Context, void **Object);

typedef struct {
    GENERIC_MAPPING GenericMapping;
    ACCESS_MASK ValidAccessMask;
    uint32_t PoolTag;
    // Offset of the DISPATCHER_HEADER to wait on inside the body, or -1 if
    // objects of this type cannot be waited on.
    int32_t WaitObjectOffset;
    bool CaseInsensitive;
    // Objects get a security descriptor even when unnamed (processes,
    // threads, tokens, directories, symbolic links).
    bool SecurityRequired;
    OB_DELETE_METHOD DeleteProcedure;
    OB_CLOSE_METHOD CloseProcedure;
    OB_PARSE_METHOD ParseProcedure;
} OBJECT_TYPE_INITIALIZER;

struct OBJECT_TYPE {
    UNICODE_STRING Name;
    OBJECT_TYPE_INITIALIZER TypeInfo;
    volatile int64_t TotalNumberOfObjects;
    volatile int64_t TotalNumberOfHandles;
    uint32_t Index;
};

#define OB_FLAG_PERMANENT  0x01u
#define OB_FLAG_IN_DIRECTORY 0x02u
#define OB_FLAG_KERNEL_ONLY 0x04u
#define OB_FLAG_SECURITY_EXPLICIT 0x08u   // SecurityDescriptor: the creator's, not assigned yet

typedef struct OBJECT_HEADER {
    volatile int64_t PointerCount;
    volatile int64_t HandleCount;
    OBJECT_TYPE *Type;
    OBJECT_DIRECTORY *Directory;        // parent directory while named
    struct OBJECT_HEADER *NextInBucket; // directory hash chain
    UNICODE_STRING Name;                // last path component (owned buffer)
    uint32_t Flags;                     // OB_FLAG_*
    uint32_t Attributes;                // OBJ_* given at creation
    uint64_t Reserved;                  // root directory captured at creation
    void *SecurityDescriptor;           // counted self-relative descriptor (se/), or NULL
    // The object body follows (16-byte aligned).
} OBJECT_HEADER;

_Static_assert(sizeof(OBJECT_HEADER) % 16 == 0, "object bodies must stay 16-byte aligned");

static inline OBJECT_HEADER *ObpHeader(const void *Object)
{
    return (OBJECT_HEADER *)Object - 1;
}

#define OB_DIRECTORY_BUCKETS 37

struct OBJECT_DIRECTORY {
    OBJECT_HEADER *Buckets[OB_DIRECTORY_BUCKETS];
};

typedef struct {
    UNICODE_STRING Target;              // full target path
    LARGE_INTEGER CreationTime;
} OBJECT_SYMBOLIC_LINK;

// Handle table of a process (KPROCESS.ObjectTable).
typedef struct {
    void *Object;                       // body pointer, NULL when free
    ACCESS_MASK GrantedAccess;
    uint32_t Attributes;                // OBJ_INHERIT, OB_HANDLE_PROTECT_FROM_CLOSE
} HANDLE_TABLE_ENTRY;

#define OB_HANDLE_PROTECT_FROM_CLOSE 0x1u

struct HANDLE_TABLE {
    KSPIN_LOCK Lock;
    HANDLE_TABLE_ENTRY *Entries;
    uint32_t Capacity;
    uint32_t HandleCount;
    uint32_t FirstFree;                 // index hint
    KPROCESS *Process;
};

#define DUPLICATE_CLOSE_SOURCE    0x00000001u
#define DUPLICATE_SAME_ACCESS     0x00000002u
#define DUPLICATE_SAME_ATTRIBUTES 0x00000004u

// Built-in types and directories.
extern OBJECT_TYPE *ObpTypeObjectType;
extern OBJECT_TYPE *ObpDirectoryObjectType;
extern OBJECT_TYPE *ObpSymbolicLinkObjectType;
extern OBJECT_DIRECTORY *ObpRootDirectoryObject;
extern OBJECT_DIRECTORY *ObpBaseNamedObjectsDirectory;
extern OBJECT_DIRECTORY *ObpRpcControlDirectory;
// Set by ps/ when it creates its types; used for NtCurrentProcess() and
// NtCurrentThread() pseudo handles (the EPROCESS/ETHREAD start with the
// KPROCESS/KTHREAD, so the current KPROCESS/KTHREAD pointer is the object).
extern OBJECT_TYPE *PsProcessType;
extern OBJECT_TYPE *PsThreadType;

void ObInitSystem(void);

NTSTATUS ObCreateObjectType(const WCHAR *Name, const OBJECT_TYPE_INITIALIZER *Initializer, OBJECT_TYPE **ObjectType);
// Attributes may be NULL. Its ObjectName/RootDirectory/Attributes are captured
// (the caller has already copied user-mode OBJECT_ATTRIBUTES to kernel memory).
NTSTATUS ObCreateObject(KPROCESSOR_MODE Mode, OBJECT_TYPE *Type, const OBJECT_ATTRIBUTES *Attributes,
                        size_t BodySize, void **Object);
// Inserts the name (if any) and creates a handle in the current process (the
// system handle table for OBJ_KERNEL_HANDLE). With OBJ_OPENIF and an existing
// object of the same type, returns a handle to that one and
// STATUS_OBJECT_NAME_EXISTS.
NTSTATUS ObInsertObject(void *Object, ACCESS_MASK DesiredAccess, KPROCESSOR_MODE Mode, HANDLE *Handle);

void ObReferenceObject(void *Object);
// Takes a reference only if the object is not already being deleted (its
// count has not reached zero). For pointers kept without a reference, read
// under a lock that the object's delete routine also takes.
bool ObReferenceObjectSafe(void *Object);
void ObDereferenceObject(void *Object);
NTSTATUS ObReferenceObjectByPointer(void *Object, ACCESS_MASK DesiredAccess, OBJECT_TYPE *Type, KPROCESSOR_MODE Mode);
NTSTATUS ObReferenceObjectByHandle(HANDLE Handle, ACCESS_MASK DesiredAccess, OBJECT_TYPE *Type,
                                   KPROCESSOR_MODE Mode, void **Object, ACCESS_MASK *GrantedAccess);
NTSTATUS ObReferenceObjectByName(const UNICODE_STRING *Name, uint32_t Attributes, ACCESS_MASK DesiredAccess,
                                 OBJECT_TYPE *Type, KPROCESSOR_MODE Mode, void *ParseContext, void **Object);
NTSTATUS ObOpenObjectByName(const OBJECT_ATTRIBUTES *Attributes, OBJECT_TYPE *Type, KPROCESSOR_MODE Mode,
                            ACCESS_MASK DesiredAccess, void *ParseContext, HANDLE *Handle);
NTSTATUS ObOpenObjectByPointer(void *Object, uint32_t HandleAttributes, ACCESS_MASK DesiredAccess,
                               OBJECT_TYPE *Type, KPROCESSOR_MODE Mode, HANDLE *Handle);
NTSTATUS ObCloseHandle(HANDLE Handle, KPROCESSOR_MODE Mode);
NTSTATUS ObDuplicateObject(KPROCESS *SourceProcess, HANDLE SourceHandle, KPROCESS *TargetProcess,
                           HANDLE *TargetHandle, ACCESS_MASK DesiredAccess, uint32_t HandleAttributes,
                           uint32_t Options, KPROCESSOR_MODE Mode);
void ObMakeTemporaryObject(void *Object);

OBJECT_TYPE *ObGetObjectType(const void *Object);
const UNICODE_STRING *ObGetObjectName(const void *Object);
// The dispatcher object to wait on for Object, or NULL if it is not waitable.
DISPATCHER_HEADER *ObGetWaitableObject(void *Object);

// Handle tables. ObInitProcess gives Process a table, copying the inheritable
// handles of Parent if Parent is non-NULL; ObKillProcess closes every handle
// and frees it.
NTSTATUS ObInitProcess(KPROCESS *Parent, KPROCESS *Process);
void ObKillProcess(KPROCESS *Process);

// Namespace helpers.
NTSTATUS ObCreateDirectory(const WCHAR *Path, OBJECT_DIRECTORY **Directory);   // permanent
NTSTATUS ObCreateSymbolicLink(const WCHAR *Path, const WCHAR *Target);         // permanent

#define OB_KERNEL_HANDLE_BIT 0x80000000ULL
static inline bool ObIsKernelHandle(HANDLE Handle)
{
    int64_t V = (int64_t)Handle;
    return V < 0 && V > -0x100000000LL && V != -1 && V != -2 && ((uint64_t)V & OB_KERNEL_HANDLE_BIT);
}

#endif
