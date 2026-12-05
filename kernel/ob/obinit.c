// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Object manager: object types, object creation and reference counting, the
// namespace (directories, symbolic links, parse procedures).

#include <onoos/ob.h>
#include <onoos/ex.h>
#include <onoos/se.h>
#include <onoos/sb.h>

#define OB_TAG      POOL_TAG('O', 'b', 'j', ' ')
#define OB_NAME_TAG POOL_TAG('O', 'b', 'N', 'm')
#define OB_MAX_REPARSE 32

OBJECT_TYPE *ObpTypeObjectType;
OBJECT_TYPE *ObpDirectoryObjectType;
OBJECT_TYPE *ObpSymbolicLinkObjectType;
OBJECT_DIRECTORY *ObpRootDirectoryObject;
OBJECT_DIRECTORY *ObpBaseNamedObjectsDirectory;   // swapped for an app's own directory (sb/)
OBJECT_DIRECTORY *ObpRpcControlDirectory;         // sandboxed apps connect there, never create
OBJECT_TYPE *PsProcessType;
OBJECT_TYPE *PsThreadType;

static OBJECT_DIRECTORY *ObpTypeDirectory;
KSPIN_LOCK ObpNamespaceLock;            // also read by obsec.c
static uint32_t ObpTypeCount;

// Objects whose last reference went away above APC_LEVEL are deleted by a
// worker thread (chained through NextInBucket).
static KSPIN_LOCK ObpDeferredLock;
static OBJECT_HEADER *ObpDeferredList;
static WORK_QUEUE_ITEM ObpDeferredItem;
static bool ObpDeferredQueued;

void ObpInitializeHandleTables(void);

// Security glue (obsec.c).
NTSTATUS ObpCaptureCreationSecurity(void *Object, void *Explicit);
void ObpDeleteObjectSecurity(OBJECT_HEADER *H);
bool ObpNeedsSecurity(void *Object);
NTSTATUS ObpAssignSecurity(void *Object, void *Parent, void *Explicit, struct TOKEN *Token, KPROCESSOR_MODE Mode);
void ObpLockSecurityChanges(void);
void ObpUnlockSecurityChanges(void);
void ObpInitializeSecurityChanges(void);
NTSTATUS ObCheckObjectAccess(void *Object, ACCESS_MASK DesiredAccess, KPROCESSOR_MODE Mode, struct TOKEN *Token,
                             ACCESS_MASK *GrantedAccess);

// Kernel-mode requests are trusted unless the caller asks for a check.
static KPROCESSOR_MODE AccessMode(KPROCESSOR_MODE Mode, uint32_t Attributes)
{
    return (Mode == UserMode || (Attributes & OBJ_FORCE_ACCESS_CHECK)) ? UserMode : KernelMode;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

OBJECT_TYPE *ObGetObjectType(const void *Object) { return ObpHeader(Object)->Type; }
const UNICODE_STRING *ObGetObjectName(const void *Object) { return &ObpHeader(Object)->Name; }

DISPATCHER_HEADER *ObGetWaitableObject(void *Object)
{
    int32_t Offset = ObpHeader(Object)->Type->TypeInfo.WaitObjectOffset;
    return Offset < 0 ? NULL : (DISPATCHER_HEADER *)((uint8_t *)Object + Offset);
}

static bool IsDirectory(const void *Object) { return ObpHeader(Object)->Type == ObpDirectoryObjectType; }

static unsigned HashName(const UNICODE_STRING *Name)
{
    unsigned H = 0;
    for (size_t i = 0; i < Name->Length / sizeof(WCHAR); i++)
        H = H * 31 + RtlUpcaseUnicodeChar(Name->Buffer[i]);
    return H % OB_DIRECTORY_BUCKETS;
}

// Namespace lock held. Returns the object body or NULL.
static void *DirectoryFind(OBJECT_DIRECTORY *Dir, const UNICODE_STRING *Name, bool CaseInsensitive)
{
    for (OBJECT_HEADER *H = Dir->Buckets[HashName(Name)]; H; H = H->NextInBucket)
        if (RtlEqualUnicodeString(&H->Name, Name, CaseInsensitive || H->Type->TypeInfo.CaseInsensitive))
            return H + 1;
    return NULL;
}

static void DirectoryRemove(OBJECT_HEADER *H)
{
    OBJECT_DIRECTORY *Dir = H->Directory;
    OBJECT_HEADER **Link = &Dir->Buckets[HashName(&H->Name)];
    while (*Link && *Link != H)
        Link = &(*Link)->NextInBucket;
    if (*Link)
        *Link = H->NextInBucket;
    H->NextInBucket = NULL;
    H->Directory = NULL;
    H->Flags &= ~OB_FLAG_IN_DIRECTORY;
}

static ACCESS_MASK MapAccess(OBJECT_TYPE *Type, ACCESS_MASK Desired)
{
    const GENERIC_MAPPING *M = &Type->TypeInfo.GenericMapping;
    ACCESS_MASK A = Desired & ~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED);
    if (Desired & GENERIC_READ) A |= M->GenericRead;
    if (Desired & GENERIC_WRITE) A |= M->GenericWrite;
    if (Desired & GENERIC_EXECUTE) A |= M->GenericExecute;
    if (Desired & (GENERIC_ALL | MAXIMUM_ALLOWED)) A |= M->GenericAll | Type->TypeInfo.ValidAccessMask;
    if (Type->TypeInfo.ValidAccessMask)
        A &= Type->TypeInfo.ValidAccessMask | ACCESS_SYSTEM_SECURITY;
    return A;
}

// Access given to the creator of a new object (and to kernel-mode callers):
// what was asked, mapped. Opening an existing object goes through
// ObCheckObjectAccess instead.
ACCESS_MASK ObpGrantedAccess(void *Object, ACCESS_MASK Desired)
{
    return MapAccess(ObpHeader(Object)->Type, Desired);
}

ACCESS_MASK ObpMapAccess(OBJECT_TYPE *Type, ACCESS_MASK Desired)
{
    return MapAccess(Type, Desired);
}

// ---------------------------------------------------------------------------
// Reference counting and deletion
// ---------------------------------------------------------------------------

static void DeleteObject(OBJECT_HEADER *H)
{
    OBJECT_TYPE *Type = H->Type;
    if (Type->TypeInfo.DeleteProcedure)
        Type->TypeInfo.DeleteProcedure(H + 1);
    if (H->Reserved)
        ObDereferenceObject((void *)H->Reserved);   // creation-time root directory
    ObpDeleteObjectSecurity(H);
    RtlFreeUnicodeString(&H->Name, OB_NAME_TAG);
    __atomic_sub_fetch(&Type->TotalNumberOfObjects, 1, __ATOMIC_RELAXED);
    ExFreePoolWithTag(H, OB_TAG);
}

static void DeferredDeleteWorker(void *Parameter)
{
    for (;;) {
        KIRQL Old;
        KeAcquireSpinLock(&ObpDeferredLock, &Old);
        OBJECT_HEADER *H = ObpDeferredList;
        if (H)
            ObpDeferredList = H->NextInBucket;
        else
            ObpDeferredQueued = false;
        KeReleaseSpinLock(&ObpDeferredLock, Old);
        if (!H)
            return;
        DeleteObject(H);
    }
}

void ObReferenceObject(void *Object)
{
    if (__atomic_add_fetch(&ObpHeader(Object)->PointerCount, 1, __ATOMIC_RELAXED) <= 1)
        KeBugCheck(KE_STOP_OBJECT_MANAGER, (uint64_t)Object, 1, 0, 0);
}

bool ObReferenceObjectSafe(void *Object)
{
    volatile int64_t *Count = &ObpHeader(Object)->PointerCount;
    int64_t Value = __atomic_load_n(Count, __ATOMIC_RELAXED);
    while (Value > 0)
        if (__atomic_compare_exchange_n(Count, &Value, Value + 1, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return true;
    return false;
}

void ObDereferenceObject(void *Object)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    int64_t Count = __atomic_sub_fetch(&H->PointerCount, 1, __ATOMIC_ACQ_REL);
    if (Count > 0)
        return;
    if (Count < 0 || H->HandleCount)
        KeBugCheck(KE_STOP_OBJECT_MANAGER, (uint64_t)Object, 2, (uint64_t)Count, (uint64_t)H->HandleCount);
    if (KeGetCurrentIrql() <= APC_LEVEL) {
        DeleteObject(H);
        return;
    }
    KIRQL Old;
    KeAcquireSpinLock(&ObpDeferredLock, &Old);
    H->NextInBucket = ObpDeferredList;
    ObpDeferredList = H;
    bool Queue = !ObpDeferredQueued;
    ObpDeferredQueued = true;
    KeReleaseSpinLock(&ObpDeferredLock, Old);
    if (Queue)
        ExQueueWorkItem(&ObpDeferredItem, DelayedWorkQueue);
}

// Called when a handle to Object goes away (after the handle entry is gone).
void ObpDecrementHandleCount(void *Object)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    __atomic_sub_fetch(&H->Type->TotalNumberOfHandles, 1, __ATOMIC_RELAXED);
    KIRQL Old;
    KeAcquireSpinLock(&ObpNamespaceLock, &Old);
    int64_t Left = --H->HandleCount;
    OBJECT_DIRECTORY *Parent = NULL;
    if (Left == 0 && (H->Flags & OB_FLAG_IN_DIRECTORY) && !(H->Flags & OB_FLAG_PERMANENT)) {
        Parent = H->Directory;
        DirectoryRemove(H);
    }
    KeReleaseSpinLock(&ObpNamespaceLock, Old);
    if (Parent)
        ObDereferenceObject(Parent);
}

void ObpIncrementHandleCount(void *Object)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    KIRQL Old;
    KeAcquireSpinLock(&ObpNamespaceLock, &Old);
    H->HandleCount++;
    KeReleaseSpinLock(&ObpNamespaceLock, Old);
    __atomic_add_fetch(&H->Type->TotalNumberOfHandles, 1, __ATOMIC_RELAXED);
}

void ObMakeTemporaryObject(void *Object)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    KIRQL Old;
    KeAcquireSpinLock(&ObpNamespaceLock, &Old);
    bool WasPermanent = H->Flags & OB_FLAG_PERMANENT;
    H->Flags &= ~OB_FLAG_PERMANENT;
    OBJECT_DIRECTORY *Parent = NULL;
    if (WasPermanent && H->HandleCount == 0 && (H->Flags & OB_FLAG_IN_DIRECTORY)) {
        Parent = H->Directory;
        DirectoryRemove(H);
    }
    KeReleaseSpinLock(&ObpNamespaceLock, Old);
    if (Parent)
        ObDereferenceObject(Parent);
    if (WasPermanent)
        ObDereferenceObject(Object);           // the namespace's reference
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

static NTSTATUS AllocateObject(OBJECT_TYPE *Type, size_t BodySize, void **Object)
{
    OBJECT_HEADER *H = ExAllocatePoolWithTag(sizeof(OBJECT_HEADER) + BodySize, OB_TAG);
    if (!H)
        return STATUS_INSUFFICIENT_RESOURCES;
    memset(H, 0, sizeof(OBJECT_HEADER) + BodySize);
    H->PointerCount = 1;
    H->Type = Type;
    if (Type)
        __atomic_add_fetch(&Type->TotalNumberOfObjects, 1, __ATOMIC_RELAXED);
    *Object = H + 1;
    return STATUS_SUCCESS;
}

NTSTATUS ObCreateObject(KPROCESSOR_MODE Mode, OBJECT_TYPE *Type, const OBJECT_ATTRIBUTES *Attributes,
                        size_t BodySize, void **Object)
{
    if (!Type || !Object)
        return STATUS_INVALID_PARAMETER;
    void *Root = NULL;
    if (Attributes) {
        if (Attributes->Attributes & ~OBJ_VALID_ATTRIBUTES)
            return STATUS_INVALID_PARAMETER;
        if (Attributes->RootDirectory) {
            NTSTATUS S = ObReferenceObjectByHandle(Attributes->RootDirectory, 0, NULL, Mode, &Root, NULL);
            if (!NT_SUCCESS(S))
                return S;
        }
    }
    NTSTATUS Status = AllocateObject(Type, BodySize, Object);
    if (!NT_SUCCESS(Status)) {
        if (Root)
            ObDereferenceObject(Root);
        return Status;
    }
    OBJECT_HEADER *H = ObpHeader(*Object);
    H->Reserved = (uint64_t)Root;
    if (Attributes) {
        H->Attributes = Attributes->Attributes;
        if (Attributes->ObjectName && Attributes->ObjectName->Length) {
            Status = RtlDuplicateUnicodeString(Attributes->ObjectName, &H->Name, OB_NAME_TAG);
            if (!NT_SUCCESS(Status)) {
                ObDereferenceObject(*Object);
                return Status;
            }
        }
    }
    if (Mode == KernelMode && (H->Attributes & OBJ_KERNEL_HANDLE))
        H->Flags |= OB_FLAG_KERNEL_ONLY;
    // The caller's explicit security descriptor (already in kernel memory).
    if (Attributes && Attributes->SecurityDescriptor) {
        Status = ObpCaptureCreationSecurity(*Object, Attributes->SecurityDescriptor);
        if (!NT_SUCCESS(Status)) {
            ObDereferenceObject(*Object);
            return Status;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS ObCreateObjectType(const WCHAR *Name, const OBJECT_TYPE_INITIALIZER *Initializer, OBJECT_TYPE **ObjectType)
{
    void *Body;
    NTSTATUS Status = AllocateObject(ObpTypeObjectType, sizeof(OBJECT_TYPE), &Body);
    if (!NT_SUCCESS(Status))
        return Status;
    OBJECT_TYPE *Type = Body;
    UNICODE_STRING N;
    RtlInitUnicodeString(&N, Name);
    if (!NT_SUCCESS(RtlDuplicateUnicodeString(&N, &Type->Name, OB_NAME_TAG))) {
        ObDereferenceObject(Type);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Type->TypeInfo = *Initializer;
    Type->Index = ++ObpTypeCount;

    // Types live forever in \ObjectTypes.
    OBJECT_HEADER *H = ObpHeader(Type);
    RtlDuplicateUnicodeString(&N, &H->Name, OB_NAME_TAG);
    if (ObpTypeDirectory) {
        KIRQL Old;
        KeAcquireSpinLock(&ObpNamespaceLock, &Old);
        unsigned B = HashName(&H->Name);
        H->NextInBucket = ObpTypeDirectory->Buckets[B];
        ObpTypeDirectory->Buckets[B] = H;
        H->Directory = ObpTypeDirectory;
        H->Flags |= OB_FLAG_IN_DIRECTORY | OB_FLAG_PERMANENT;
        KeReleaseSpinLock(&ObpNamespaceLock, Old);
        ObReferenceObject(ObpTypeDirectory);
    }
    *ObjectType = Type;
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Name lookup
// ---------------------------------------------------------------------------

typedef struct {
    WCHAR *Buffer;              // owned copy of the path being resolved
    size_t Length;              // characters
} OB_PATH;

static NTSTATUS PathFrom(OB_PATH *P, const WCHAR *A, size_t ALen, const WCHAR *B, size_t BLen)
{
    WCHAR *Buf = ExAllocatePoolWithTag((ALen + BLen + 1) * sizeof(WCHAR), OB_NAME_TAG);
    if (!Buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    memcpy(Buf, A, ALen * sizeof(WCHAR));
    memcpy(Buf + ALen, B, BLen * sizeof(WCHAR));
    Buf[ALen + BLen] = 0;
    if (P->Buffer)
        ExFreePoolWithTag(P->Buffer, OB_NAME_TAG);
    P->Buffer = Buf;
    P->Length = ALen + BLen;
    return STATUS_SUCCESS;
}

// Resolves Path from Start (a referenced object, or NULL for the root with
// an absolute path). StopBeforeLast: resolve only the parent of the last
// component, returned in *LastComponent (pointing into *Owned).
// Returns a referenced object.
// App Sandbox (docs/APP-SANDBOX.md): for a sandboxed app, the directory
// \BaseNamedObjects is its own private directory, however the walk reaches
// it (absolute name, RootDirectory handle, symbolic link such as
// \??\GLOBALROOT). The swap is one pointer compare per directory crossed.
static void *RedirectDirectory(void *Cur, void *Redirect)
{
    if (Redirect && Cur == ObpBaseNamedObjectsDirectory) {
        ObReferenceObject(Redirect);
        ObDereferenceObject(Cur);
        return Redirect;
    }
    return Cur;
}

static NTSTATUS Lookup(void *Start, const UNICODE_STRING *Path, uint32_t Attributes, OBJECT_TYPE *Type,
                       ACCESS_MASK Access, KPROCESSOR_MODE Mode, void *ParseContext, bool StopBeforeLast,
                       UNICODE_STRING *LastComponent, OB_PATH *Owned, void *Redirect, void **Result)
{
    bool CaseInsensitive = Attributes & OBJ_CASE_INSENSITIVE;
    NTSTATUS Status = PathFrom(Owned, Path->Buffer, Path->Length / sizeof(WCHAR), NULL, 0);
    if (!NT_SUCCESS(Status)) {
        if (Start)
            ObDereferenceObject(Start);
        return Status;
    }

    for (int Reparse = 0; Reparse <= OB_MAX_REPARSE; Reparse++) {
        size_t Pos = 0, Len = Owned->Length;
        WCHAR *S = Owned->Buffer;
        void *Cur = Start;
        Start = NULL;
        if (!Cur) {
            if (Len == 0 || S[0] != '\\')
                return STATUS_OBJECT_PATH_SYNTAX_BAD;
            Cur = ObpRootDirectoryObject;
            ObReferenceObject(Cur);
        }
        Cur = RedirectDirectory(Cur, Redirect);

        bool Restart = false;
        for (;;) {
            while (Pos < Len && S[Pos] == '\\')
                Pos++;
            if (Pos >= Len)
                break;                                  // nothing left: Cur is the result

            if (!IsDirectory(Cur)) {
                OB_PARSE_METHOD Parse = ObpHeader(Cur)->Type->TypeInfo.ParseProcedure;
                if (!Parse || StopBeforeLast) {
                    ObDereferenceObject(Cur);
                    return STATUS_OBJECT_PATH_NOT_FOUND;
                }
                size_t From = Pos > 0 && S[Pos - 1] == '\\' ? Pos - 1 : Pos;
                UNICODE_STRING Complete = { (uint16_t)(Len * sizeof(WCHAR)), (uint16_t)(Len * sizeof(WCHAR)), 0, S };
                UNICODE_STRING Remaining = { (uint16_t)((Len - From) * sizeof(WCHAR)),
                                             (uint16_t)((Len - From) * sizeof(WCHAR)), 0, S + From };
                void *Object = NULL;
                Status = Parse(Cur, Type, Access, Mode, Attributes, &Complete, &Remaining, ParseContext, &Object);
                ObDereferenceObject(Cur);
                if (Status == STATUS_REPARSE) {
                    // The parse routine rewrote Complete (it may point to its own buffer).
                    if (!NT_SUCCESS(PathFrom(Owned, Complete.Buffer, Complete.Length / sizeof(WCHAR), NULL, 0)))
                        return STATUS_INSUFFICIENT_RESOURCES;
                    Restart = true;
                    break;
                }
                if (!NT_SUCCESS(Status))
                    return Status;
                *Result = Object;
                return Status;
            }

            size_t End = Pos;
            while (End < Len && S[End] != '\\')
                End++;
            bool Last = true;
            for (size_t k = End; k < Len; k++)
                if (S[k] != '\\') {
                    Last = false;
                    break;
                }
            UNICODE_STRING Comp = { (uint16_t)((End - Pos) * sizeof(WCHAR)), (uint16_t)((End - Pos) * sizeof(WCHAR)),
                                    0, S + Pos };
            if (Last && StopBeforeLast) {
                *LastComponent = Comp;
                *Result = Cur;
                return STATUS_SUCCESS;
            }

            KIRQL Old;
            KeAcquireSpinLock(&ObpNamespaceLock, &Old);
            void *Child = DirectoryFind((OBJECT_DIRECTORY *)Cur, &Comp, CaseInsensitive);
            if (Child)
                ObReferenceObject(Child);
            KeReleaseSpinLock(&ObpNamespaceLock, Old);
            ObDereferenceObject(Cur);
            if (!Child)
                return Last ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_OBJECT_PATH_NOT_FOUND;
            Cur = RedirectDirectory(Child, Redirect);
            Pos = End;

            if (ObpHeader(Cur)->Type == ObpSymbolicLinkObjectType && (!Last || !(Attributes & OBJ_OPENLINK))) {
                OBJECT_SYMBOLIC_LINK *Link = Cur;
                Status = PathFrom(Owned, Link->Target.Buffer, Link->Target.Length / sizeof(WCHAR), S + End, Len - End);
                ObDereferenceObject(Cur);
                if (!NT_SUCCESS(Status))
                    return Status;
                Restart = true;
                break;
            }
        }
        if (Restart)
            continue;

        if (StopBeforeLast) {
            ObDereferenceObject(Cur);
            return STATUS_OBJECT_NAME_INVALID;          // no last component (e.g. "\")
        }
        *Result = Cur;
        return STATUS_SUCCESS;
    }
    return STATUS_OBJECT_PATH_NOT_FOUND;               // too many symbolic links
}

NTSTATUS ObReferenceObjectByName(const UNICODE_STRING *Name, uint32_t Attributes, ACCESS_MASK DesiredAccess,
                                 OBJECT_TYPE *Type, KPROCESSOR_MODE Mode, void *ParseContext, void **Object)
{
    if (!Name || !Name->Length)
        return STATUS_OBJECT_NAME_INVALID;
    OB_PATH Path = { 0 };
    void *Found = NULL;
    NTSTATUS Status = Lookup(NULL, Name, Attributes, Type, DesiredAccess, Mode, ParseContext, false, NULL, &Path,
                             AccessMode(Mode, Attributes) == UserMode ? SbNamedObjectsRedirect() : NULL, &Found);
    if (Path.Buffer)
        ExFreePoolWithTag(Path.Buffer, OB_NAME_TAG);
    if (!NT_SUCCESS(Status))
        return Status;
    if (Type && ObpHeader(Found)->Type != Type) {
        ObDereferenceObject(Found);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    *Object = Found;
    return Status;
}

NTSTATUS ObpCreateHandle(void *Object, ACCESS_MASK GrantedAccess, uint32_t Attributes, KPROCESSOR_MODE Mode,
                         HANDLE *Handle);

NTSTATUS ObOpenObjectByName(const OBJECT_ATTRIBUTES *Attributes, OBJECT_TYPE *Type, KPROCESSOR_MODE Mode,
                            ACCESS_MASK DesiredAccess, void *ParseContext, HANDLE *Handle)
{
    if (!Attributes || !Handle)
        return STATUS_INVALID_PARAMETER;
    void *Root = NULL;
    if (Attributes->RootDirectory) {
        NTSTATUS S = ObReferenceObjectByHandle(Attributes->RootDirectory, 0, NULL, Mode, &Root, NULL);
        if (!NT_SUCCESS(S))
            return S;
    }
    UNICODE_STRING Empty = { 0, 0, 0, NULL };
    const UNICODE_STRING *Name = Attributes->ObjectName ? Attributes->ObjectName : &Empty;
    if (!Root && !Name->Length)
        return STATUS_OBJECT_NAME_INVALID;
    OB_PATH Path = { 0 };
    void *Found = NULL;
    NTSTATUS Status = Lookup(Root, Name, Attributes->Attributes, Type, DesiredAccess, Mode, ParseContext, false,
                             NULL, &Path,
                             AccessMode(Mode, Attributes->Attributes) == UserMode ? SbNamedObjectsRedirect() : NULL,
                             &Found);
    if (Path.Buffer)
        ExFreePoolWithTag(Path.Buffer, OB_NAME_TAG);
    if (!NT_SUCCESS(Status))
        return Status;
    if (Type && ObpHeader(Found)->Type != Type) {
        ObDereferenceObject(Found);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    ACCESS_MASK Granted;
    NTSTATUS HStatus = ObCheckObjectAccess(Found, DesiredAccess, AccessMode(Mode, Attributes->Attributes), NULL,
                                           &Granted);
    if (NT_SUCCESS(HStatus))
        HStatus = ObpCreateHandle(Found, Granted, Attributes->Attributes, Mode, Handle);
    if (!NT_SUCCESS(HStatus)) {
        ObDereferenceObject(Found);
        return HStatus;
    }
    return Status;
}

// ---------------------------------------------------------------------------
// Insertion
// ---------------------------------------------------------------------------

static NTSTATUS InsertName(void *Object, KPROCESSOR_MODE Mode, void **Existing)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    void *Root = (void *)H->Reserved;
    if (Root)
        ObReferenceObject(Root);
    OB_PATH Path = { 0 };
    UNICODE_STRING Leaf;
    void *Parent = NULL;
    bool Locked = false;
    NTSTATUS Status = Lookup(Root, &H->Name, H->Attributes, NULL, 0, KernelMode, NULL, true, &Leaf, &Path,
                             Mode == UserMode ? SbNamedObjectsRedirect() : NULL, &Parent);
    if (!NT_SUCCESS(Status))
        goto Out;
    if (!IsDirectory(Parent)) {
        ObDereferenceObject(Parent);
        Status = STATUS_OBJECT_TYPE_MISMATCH;
        goto Out;
    }
    // The creator needs the right to add to the directory, then the object
    // gets its security (inherited from the directory, or the creator's
    // default) before anyone can find it.
    if (Mode == UserMode) {
        ACCESS_MASK Granted;
        Status = ObCheckObjectAccess(Parent, IsDirectory(Object) ? DIRECTORY_CREATE_SUBDIRECTORY
                                                                 : DIRECTORY_CREATE_OBJECT,
                                     UserMode, NULL, &Granted);
        // App Sandbox: \RPC Control holds the brokers' and services' ports.
        // A sandboxed app may connect to them (their DACLs decide) but never
        // put a name there, so it cannot squat a service's port name.
        if (NT_SUCCESS(Status) && Parent == ObpRpcControlDirectory && SbCurrentSandbox())
            Status = STATUS_ACCESS_DENIED;
        if (!NT_SUCCESS(Status)) {
            ObDereferenceObject(Parent);
            goto Out;
        }
    }
    // Held until the object is in the directory, so a change of the
    // directory's security that propagates meanwhile cannot miss it.
    ObpLockSecurityChanges();
    Locked = true;
    Status = ObpAssignSecurity(Object, Parent, NULL, NULL, Mode);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(Parent);
        goto Out;
    }
    UNICODE_STRING LeafCopy;
    Status = RtlDuplicateUnicodeString(&Leaf, &LeafCopy, OB_NAME_TAG);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(Parent);
        goto Out;
    }

    KIRQL Old;
    KeAcquireSpinLock(&ObpNamespaceLock, &Old);
    void *Other = DirectoryFind(Parent, &LeafCopy, H->Attributes & OBJ_CASE_INSENSITIVE);
    if (Other) {
        bool OpenIf = (H->Attributes & OBJ_OPENIF) && ObpHeader(Other)->Type == H->Type;
        if (OpenIf)
            ObReferenceObject(Other);
        KeReleaseSpinLock(&ObpNamespaceLock, Old);
        RtlFreeUnicodeString(&LeafCopy, OB_NAME_TAG);
        ObDereferenceObject(Parent);
        if (OpenIf) {
            *Existing = Other;
            Status = STATUS_OBJECT_NAME_EXISTS;
        } else {
            Status = STATUS_OBJECT_NAME_COLLISION;
        }
        goto Out;
    }
    // The header keeps only the leaf name; the parent holds the rest.
    RtlFreeUnicodeString(&H->Name, OB_NAME_TAG);
    H->Name = LeafCopy;
    unsigned B = HashName(&H->Name);
    H->NextInBucket = ((OBJECT_DIRECTORY *)Parent)->Buckets[B];
    ((OBJECT_DIRECTORY *)Parent)->Buckets[B] = H;
    H->Directory = Parent;                              // keeps the Lookup reference
    H->Flags |= OB_FLAG_IN_DIRECTORY;
    if (H->Attributes & OBJ_PERMANENT) {
        H->Flags |= OB_FLAG_PERMANENT;
        H->PointerCount++;                              // the namespace's reference
    }
    KeReleaseSpinLock(&ObpNamespaceLock, Old);
    Status = STATUS_SUCCESS;
Out:
    if (Locked)
        ObpUnlockSecurityChanges();
    if (Path.Buffer)
        ExFreePoolWithTag(Path.Buffer, OB_NAME_TAG);
    return Status;
}

NTSTATUS ObInsertObject(void *Object, ACCESS_MASK DesiredAccess, KPROCESSOR_MODE Mode, HANDLE *Handle)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    if (!Handle && !(H->Name.Length && (H->Attributes & OBJ_PERMANENT))) {
        ObDereferenceObject(Object);
        return STATUS_INVALID_PARAMETER;
    }
    // A permanent object outlives every handle: from user mode it needs
    // SeCreatePermanentPrivilege (Microsoft Learn, "Privilege Constants"),
    // else any program could fill kernel memory for good. Found by the
    // system call fuzzer (pool left behind after its runs).
    if ((H->Attributes & OBJ_PERMANENT) && AccessMode(Mode, H->Attributes) == UserMode &&
        !SeSinglePrivilegeCheck(SeLuid(SE_CREATE_PERMANENT_PRIVILEGE), UserMode)) {
        ObDereferenceObject(Object);
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    NTSTATUS NameStatus = STATUS_SUCCESS;
    KPROCESSOR_MODE CheckMode = AccessMode(Mode, H->Attributes);
    if (H->Name.Length) {
        void *Existing = NULL;
        NameStatus = InsertName(Object, CheckMode, &Existing);
        if (NameStatus == STATUS_OBJECT_NAME_EXISTS) {
            uint32_t Attr = H->Attributes;
            ObDereferenceObject(Object);                // the new one was never visible
            Object = Existing;
            if (!Handle) {
                ObDereferenceObject(Object);
                return NameStatus;
            }
            // Opening the existing object: a normal access check.
            ACCESS_MASK Granted;
            NTSTATUS S = ObCheckObjectAccess(Object, DesiredAccess, CheckMode, NULL, &Granted);
            if (NT_SUCCESS(S))
                S = ObpCreateHandle(Object, Granted, Attr, Mode, Handle);
            if (!NT_SUCCESS(S)) {
                ObDereferenceObject(Object);
                return S;
            }
            return NameStatus;
        }
        if (!NT_SUCCESS(NameStatus)) {
            ObDereferenceObject(Object);
            return NameStatus;
        }
    } else if (ObpNeedsSecurity(Object)) {
        // Unnamed object with an explicit descriptor, or of a type that
        // always has security.
        NTSTATUS S = ObpAssignSecurity(Object, NULL, NULL, NULL, CheckMode);
        if (!NT_SUCCESS(S)) {
            ObDereferenceObject(Object);
            return S;
        }
    }
    if (!Handle) {
        ObDereferenceObject(Object);                   // permanent: the namespace keeps it
        return STATUS_SUCCESS;
    }
    NTSTATUS Status = ObpCreateHandle(Object, ObpGrantedAccess(Object, DesiredAccess), H->Attributes, Mode, Handle);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(Object);
        return Status;
    }
    return NameStatus;
}

// ---------------------------------------------------------------------------
// Built-in types, directories and symbolic links
// ---------------------------------------------------------------------------

static void SymbolicLinkDelete(void *Object)
{
    RtlFreeUnicodeString(&((OBJECT_SYMBOLIC_LINK *)Object)->Target, OB_NAME_TAG);
}

static NTSTATUS CreateNamedPermanent(OBJECT_TYPE *Type, const WCHAR *Path, size_t BodySize, void **Body)
{
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, Path);
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_PERMANENT | OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    NTSTATUS Status = ObCreateObject(KernelMode, Type, &Oa, BodySize, Body);
    if (!NT_SUCCESS(Status))
        return Status;
    return STATUS_SUCCESS;
}

NTSTATUS ObCreateDirectory(const WCHAR *Path, OBJECT_DIRECTORY **Directory)
{
    void *Body;
    NTSTATUS Status = CreateNamedPermanent(ObpDirectoryObjectType, Path, sizeof(OBJECT_DIRECTORY), &Body);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = ObInsertObject(Body, 0, KernelMode, NULL);
    if (NT_SUCCESS(Status) && Directory)
        *Directory = Body;
    return Status;
}

NTSTATUS ObCreateSymbolicLink(const WCHAR *Path, const WCHAR *Target)
{
    void *Body;
    NTSTATUS Status = CreateNamedPermanent(ObpSymbolicLinkObjectType, Path, sizeof(OBJECT_SYMBOLIC_LINK), &Body);
    if (!NT_SUCCESS(Status))
        return Status;
    OBJECT_SYMBOLIC_LINK *Link = Body;
    UNICODE_STRING T;
    RtlInitUnicodeString(&T, Target);
    Status = RtlDuplicateUnicodeString(&T, &Link->Target, OB_NAME_TAG);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(Body);
        return Status;
    }
    KeQuerySystemTime(&Link->CreationTime);
    return ObInsertObject(Body, 0, KernelMode, NULL);
}

void ObInitSystem(void)
{
    ExInitializeWorkItem(&ObpDeferredItem, DeferredDeleteWorker, NULL);
    ObpInitializeSecurityChanges();

    OBJECT_TYPE_INITIALIZER Init = { 0 };
    Init.WaitObjectOffset = -1;
    Init.PoolTag = POOL_TAG('O', 'b', 'T', 'y');
    Init.GenericMapping = (GENERIC_MAPPING){ STANDARD_RIGHTS_READ, STANDARD_RIGHTS_WRITE,
                                             STANDARD_RIGHTS_EXECUTE, STANDARD_RIGHTS_REQUIRED | 1 };
    Init.ValidAccessMask = STANDARD_RIGHTS_REQUIRED | 1;
    // The "Type" type describes itself.
    void *Body;
    if (!NT_SUCCESS(AllocateObject(NULL, sizeof(OBJECT_TYPE), &Body)))
        KeBugCheck(KE_STOP_OBJECT_MANAGER, 0, 10, 0, 0);
    ObpTypeObjectType = Body;
    ObpHeader(Body)->Type = ObpTypeObjectType;
    ObpTypeObjectType->TotalNumberOfObjects = 1;
    ObpTypeObjectType->TypeInfo = Init;
    ObpTypeObjectType->Index = ++ObpTypeCount;
    RtlInitUnicodeString(&ObpTypeObjectType->Name, u"Type");

    Init.PoolTag = POOL_TAG('D', 'i', 'r', 'e');
    Init.CaseInsensitive = true;
    Init.SecurityRequired = true;
    Init.GenericMapping = (GENERIC_MAPPING){ STANDARD_RIGHTS_READ | DIRECTORY_QUERY | DIRECTORY_TRAVERSE,
                                             STANDARD_RIGHTS_WRITE | DIRECTORY_CREATE_OBJECT | DIRECTORY_CREATE_SUBDIRECTORY,
                                             STANDARD_RIGHTS_EXECUTE | DIRECTORY_QUERY | DIRECTORY_TRAVERSE,
                                             DIRECTORY_ALL_ACCESS };
    Init.ValidAccessMask = DIRECTORY_ALL_ACCESS;
    ObCreateObjectType(u"Directory", &Init, &ObpDirectoryObjectType);

    Init.PoolTag = POOL_TAG('S', 'y', 'm', 'b');
    Init.GenericMapping = (GENERIC_MAPPING){ STANDARD_RIGHTS_READ | SYMBOLIC_LINK_QUERY,
                                             STANDARD_RIGHTS_WRITE, STANDARD_RIGHTS_EXECUTE | SYMBOLIC_LINK_QUERY,
                                             SYMBOLIC_LINK_ALL_ACCESS };
    Init.ValidAccessMask = SYMBOLIC_LINK_ALL_ACCESS;
    Init.DeleteProcedure = SymbolicLinkDelete;
    ObCreateObjectType(u"SymbolicLink", &Init, &ObpSymbolicLinkObjectType);

    // Root directory (unnamed, kept forever).
    if (!NT_SUCCESS(AllocateObject(ObpDirectoryObjectType, sizeof(OBJECT_DIRECTORY), &Body)))
        KeBugCheck(KE_STOP_OBJECT_MANAGER, 0, 11, 0, 0);
    ObpRootDirectoryObject = Body;
    ObpHeader(Body)->Flags |= OB_FLAG_PERMANENT;

    ObpInitializeHandleTables();

    // \ObjectTypes, then file the three types created before it.
    ObCreateDirectory(u"\\ObjectTypes", &ObpTypeDirectory);
    OBJECT_TYPE *Early[3] = { ObpTypeObjectType, ObpDirectoryObjectType, ObpSymbolicLinkObjectType };
    for (int i = 0; i < 3; i++) {
        OBJECT_HEADER *H = ObpHeader(Early[i]);
        if (!H->Name.Length)
            RtlDuplicateUnicodeString(&Early[i]->Name, &H->Name, OB_NAME_TAG);
        unsigned B = HashName(&H->Name);
        H->NextInBucket = ObpTypeDirectory->Buckets[B];
        ObpTypeDirectory->Buckets[B] = H;
        H->Directory = ObpTypeDirectory;
        H->Flags |= OB_FLAG_IN_DIRECTORY | OB_FLAG_PERMANENT;
        ObReferenceObject(ObpTypeDirectory);
    }

    static const WCHAR *const Dirs[] = {
        u"\\BaseNamedObjects", u"\\Device", u"\\Driver", u"\\FileSystem", u"\\KernelObjects",
        u"\\GLOBAL??", u"\\Sessions", u"\\Callback", u"\\RPC Control",
    };
    for (unsigned i = 0; i < ARRAY_SIZE(Dirs); i++)
        if (!NT_SUCCESS(ObCreateDirectory(Dirs[i], i == 0   ? &ObpBaseNamedObjectsDirectory
                                                   : i == 8 ? &ObpRpcControlDirectory
                                                            : NULL)))
            KeBugCheck(KE_STOP_OBJECT_MANAGER, 0, 12, i, 0);
    // \?? is the DOS device directory; \DosDevices is the classic alias.
    ObCreateSymbolicLink(u"\\??", u"\\GLOBAL??");
    ObCreateSymbolicLink(u"\\DosDevices", u"\\??");
    ObCreateSymbolicLink(u"\\GLOBAL??\\GLOBALROOT", u"");
    KdPrint("ob: object manager ready (namespace \\, \\ObjectTypes, \\BaseNamedObjects, \\Device, \\?\?)\n");
}
