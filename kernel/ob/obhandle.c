// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Handle tables. A handle is (index + 1) * 4, so 0 is never valid and the
// low two bits stay free, as documented for NT handles. Handles in the
// system process's table are kernel handles: bit 31 set and sign extended
// (0xFFFFFFFF8000000x), so user mode can never name them. NtCurrentProcess()
// (-1) and NtCurrentThread() (-2) are pseudo handles.

#include <onoos/ob.h>

#define HT_TAG POOL_TAG('O', 'b', 'H', 't')
#define HT_INITIAL 32
#define HT_MAX (1u << 24)

ACCESS_MASK ObpGrantedAccess(void *Object, ACCESS_MASK Desired);
ACCESS_MASK ObpMapAccess(OBJECT_TYPE *Type, ACCESS_MASK Desired);
void ObpIncrementHandleCount(void *Object);
void ObpDecrementHandleCount(void *Object);
NTSTATUS ObCheckObjectAccess(void *Object, ACCESS_MASK DesiredAccess, KPROCESSOR_MODE Mode, struct TOKEN *Token,
                             ACCESS_MASK *GrantedAccess);

static HANDLE_TABLE *ObpKernelHandleTable;

static HANDLE_TABLE *CreateTable(KPROCESS *Process)
{
    HANDLE_TABLE *T = ExAllocatePoolZero(sizeof(HANDLE_TABLE), HT_TAG);
    if (!T)
        return NULL;
    T->Entries = ExAllocatePoolZero(HT_INITIAL * sizeof(HANDLE_TABLE_ENTRY), HT_TAG);
    if (!T->Entries) {
        ExFreePoolWithTag(T, HT_TAG);
        return NULL;
    }
    T->Capacity = HT_INITIAL;
    T->Process = Process;
    return T;
}

void ObpInitializeHandleTables(void)
{
    ObpKernelHandleTable = CreateTable(&KiSystemProcess);
    if (!ObpKernelHandleTable)
        KeBugCheck(KE_STOP_OBJECT_MANAGER, 0, 20, 0, 0);
    KiSystemProcess.ObjectTable = ObpKernelHandleTable;
}

static HANDLE EncodeHandle(HANDLE_TABLE *T, uint32_t Index)
{
    uint64_t V = (uint64_t)(Index + 1) * 4;
    if (T == ObpKernelHandleTable)
        V = (uint64_t)(int64_t)(int32_t)(uint32_t)(V | OB_KERNEL_HANDLE_BIT);
    return (HANDLE)V;
}

// Table and index for Handle, or NULL.
static HANDLE_TABLE *DecodeHandle(HANDLE Handle, KPROCESSOR_MODE Mode, uint32_t *Index)
{
    HANDLE_TABLE *T;
    uint64_t V = (uint64_t)Handle;
    if (ObIsKernelHandle(Handle)) {
        if (Mode == UserMode)
            return NULL;
        T = ObpKernelHandleTable;
        V &= 0x7FFFFFFFULL;
    } else {
        if (V > 0xFFFFFFFFULL)
            return NULL;
        T = KeGetCurrentThread()->ActiveProcess->ObjectTable;
    }
    if (!T || V == 0 || (V & 3))
        return NULL;
    *Index = (uint32_t)(V / 4 - 1);
    return T;
}

static HANDLE_TABLE *TableForCreate(uint32_t Attributes, KPROCESSOR_MODE Mode)
{
    if (Mode == KernelMode && (Attributes & OBJ_KERNEL_HANDLE))
        return ObpKernelHandleTable;
    return KeGetCurrentThread()->ActiveProcess->ObjectTable;
}

static NTSTATUS InsertEntry(HANDLE_TABLE *T, void *Object, ACCESS_MASK Granted, uint32_t Attributes, HANDLE *Handle)
{
    HANDLE_TABLE_ENTRY *Spare = NULL;
    for (;;) {
        KIRQL Old;
        KeAcquireSpinLock(&T->Lock, &Old);
        for (uint32_t i = T->FirstFree; i < T->Capacity; i++) {
            if (!T->Entries[i].Object) {
                T->Entries[i].Object = Object;
                T->Entries[i].GrantedAccess = Granted;
                T->Entries[i].Attributes = Attributes & OBJ_INHERIT;
                T->FirstFree = i + 1;
                T->HandleCount++;
                KeReleaseSpinLock(&T->Lock, Old);
                if (Spare)
                    ExFreePoolWithTag(Spare, HT_TAG);
                *Handle = EncodeHandle(T, i);
                return STATUS_SUCCESS;
            }
        }
        // Full: grow (allocated outside the lock, swapped in under it).
        uint32_t Capacity = T->Capacity;
        if (Spare) {
            HANDLE_TABLE_ENTRY *OldEntries = T->Entries;
            memcpy(Spare, OldEntries, Capacity * sizeof(HANDLE_TABLE_ENTRY));
            T->Entries = Spare;
            T->FirstFree = Capacity;
            T->Capacity = Capacity * 2;
            Spare = NULL;
            KeReleaseSpinLock(&T->Lock, Old);
            ExFreePoolWithTag(OldEntries, HT_TAG);
            continue;
        }
        KeReleaseSpinLock(&T->Lock, Old);
        if (Capacity * 2 > HT_MAX)
            return STATUS_INSUFFICIENT_RESOURCES;
        Spare = ExAllocatePoolZero(Capacity * 2 * sizeof(HANDLE_TABLE_ENTRY), HT_TAG);
        if (!Spare)
            return STATUS_INSUFFICIENT_RESOURCES;
        // If the table grew meanwhile, the spare is too small: retry.
        KeAcquireSpinLock(&T->Lock, &Old);
        bool Stale = T->Capacity != Capacity;
        KeReleaseSpinLock(&T->Lock, Old);
        if (Stale) {
            ExFreePoolWithTag(Spare, HT_TAG);
            Spare = NULL;
        }
    }
}

// Consumes one pointer reference of Object (it moves into the handle).
NTSTATUS ObpCreateHandle(void *Object, ACCESS_MASK GrantedAccess, uint32_t Attributes, KPROCESSOR_MODE Mode,
                         HANDLE *Handle)
{
    HANDLE_TABLE *T = TableForCreate(Attributes, Mode);
    if (!T)
        return STATUS_INVALID_HANDLE;
    ObpIncrementHandleCount(Object);
    NTSTATUS Status = InsertEntry(T, Object, GrantedAccess, Attributes, Handle);
    if (!NT_SUCCESS(Status))
        ObpDecrementHandleCount(Object);
    return Status;
}

NTSTATUS ObOpenObjectByPointerAs(void *Object, uint32_t HandleAttributes, ACCESS_MASK DesiredAccess,
                                 OBJECT_TYPE *Type, KPROCESSOR_MODE Mode, struct TOKEN *Subject, HANDLE *Handle)
{
    if (Type && ObGetObjectType(Object) != Type)
        return STATUS_OBJECT_TYPE_MISMATCH;
    ACCESS_MASK Granted;
    KPROCESSOR_MODE CheckMode = (Mode == UserMode || (HandleAttributes & OBJ_FORCE_ACCESS_CHECK)) ? UserMode
                                                                                                 : KernelMode;
    NTSTATUS Status = ObCheckObjectAccess(Object, DesiredAccess, CheckMode, Subject, &Granted);
    if (!NT_SUCCESS(Status))
        return Status;
    ObReferenceObject(Object);
    Status = ObpCreateHandle(Object, Granted, HandleAttributes, Mode, Handle);
    if (!NT_SUCCESS(Status))
        ObDereferenceObject(Object);
    return Status;
}

NTSTATUS ObOpenObjectByPointer(void *Object, uint32_t HandleAttributes, ACCESS_MASK DesiredAccess,
                               OBJECT_TYPE *Type, KPROCESSOR_MODE Mode, HANDLE *Handle)
{
    return ObOpenObjectByPointerAs(Object, HandleAttributes, DesiredAccess, Type, Mode, NULL, Handle);
}

// The current process/thread, if it is an object (the system process and
// plain kernel threads are not).
static void *PseudoHandleObject(HANDLE Handle)
{
    if (Handle == NtCurrentProcess() && PsProcessType) {
        KPROCESS *P = KeGetCurrentProcess();
        return P != &KiSystemProcess && ObGetObjectType(P) == PsProcessType ? P : NULL;
    }
    if (Handle == NtCurrentThread() && PsThreadType) {
        KTHREAD *T = KeGetCurrentThread();
        return !T->SystemThread && ObGetObjectType(T) == PsThreadType ? T : NULL;
    }
    return NULL;
}

NTSTATUS ObReferenceObjectByPointer(void *Object, ACCESS_MASK DesiredAccess, OBJECT_TYPE *Type, KPROCESSOR_MODE Mode)
{
    if (Type && ObGetObjectType(Object) != Type)
        return STATUS_OBJECT_TYPE_MISMATCH;
    ObReferenceObject(Object);
    return STATUS_SUCCESS;
}

NTSTATUS ObReferenceObjectByHandle(HANDLE Handle, ACCESS_MASK DesiredAccess, OBJECT_TYPE *Type,
                                   KPROCESSOR_MODE Mode, void **Object, ACCESS_MASK *GrantedAccess)
{
    if (Handle == NtCurrentProcess() || Handle == NtCurrentThread()) {
        void *O = PseudoHandleObject(Handle);
        OBJECT_TYPE *PseudoType = Handle == NtCurrentProcess() ? PsProcessType : PsThreadType;
        if (!O)
            return STATUS_INVALID_HANDLE;
        if (Type && Type != PseudoType)
            return STATUS_OBJECT_TYPE_MISMATCH;
        ObReferenceObject(O);
        *Object = O;
        if (GrantedAccess)
            *GrantedAccess = PseudoType->TypeInfo.ValidAccessMask;
        return STATUS_SUCCESS;
    }

    uint32_t Index;
    HANDLE_TABLE *T = DecodeHandle(Handle, Mode, &Index);
    if (!T)
        return STATUS_INVALID_HANDLE;
    KIRQL Old;
    KeAcquireSpinLock(&T->Lock, &Old);
    if (Index >= T->Capacity || !T->Entries[Index].Object) {
        KeReleaseSpinLock(&T->Lock, Old);
        return STATUS_INVALID_HANDLE;
    }
    HANDLE_TABLE_ENTRY E = T->Entries[Index];
    if (Type && ObGetObjectType(E.Object) != Type) {
        KeReleaseSpinLock(&T->Lock, Old);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (Mode == UserMode) {
        ACCESS_MASK Wanted = ObpMapAccess(ObGetObjectType(E.Object), DesiredAccess);
        if ((E.GrantedAccess & Wanted) != Wanted) {
            KeReleaseSpinLock(&T->Lock, Old);
            return STATUS_ACCESS_DENIED;
        }
    }
    ObReferenceObject(E.Object);
    KeReleaseSpinLock(&T->Lock, Old);
    *Object = E.Object;
    if (GrantedAccess)
        *GrantedAccess = E.GrantedAccess;
    return STATUS_SUCCESS;
}

static void CloseEntry(HANDLE_TABLE *T, HANDLE_TABLE_ENTRY E)
{
    OBJECT_TYPE *Type = ObGetObjectType(E.Object);
    if (Type->TypeInfo.CloseProcedure)
        Type->TypeInfo.CloseProcedure(T->Process, E.Object, E.GrantedAccess, 1,
                                      (uint64_t)ObpHeader(E.Object)->HandleCount);
    ObpDecrementHandleCount(E.Object);
    ObDereferenceObject(E.Object);
}

NTSTATUS ObCloseHandle(HANDLE Handle, KPROCESSOR_MODE Mode)
{
    uint32_t Index;
    HANDLE_TABLE *T = DecodeHandle(Handle, Mode, &Index);
    if (!T)
        return STATUS_INVALID_HANDLE;
    KIRQL Old;
    KeAcquireSpinLock(&T->Lock, &Old);
    if (Index >= T->Capacity || !T->Entries[Index].Object) {
        KeReleaseSpinLock(&T->Lock, Old);
        return STATUS_INVALID_HANDLE;
    }
    if (T->Entries[Index].Attributes & OB_HANDLE_PROTECT_FROM_CLOSE) {
        KeReleaseSpinLock(&T->Lock, Old);
        return STATUS_INVALID_HANDLE;
    }
    HANDLE_TABLE_ENTRY E = T->Entries[Index];
    T->Entries[Index].Object = NULL;
    T->HandleCount--;
    if (Index < T->FirstFree)
        T->FirstFree = Index;
    KeReleaseSpinLock(&T->Lock, Old);
    CloseEntry(T, E);
    return STATUS_SUCCESS;
}

NTSTATUS ObDuplicateObject(KPROCESS *SourceProcess, HANDLE SourceHandle, KPROCESS *TargetProcess,
                           HANDLE *TargetHandle, ACCESS_MASK DesiredAccess, uint32_t HandleAttributes,
                           uint32_t Options, KPROCESSOR_MODE Mode)
{
    // Resolve the source in its process.
    KAPC_STATE Apc;
    bool Attach = SourceProcess && SourceProcess != KeGetCurrentThread()->ActiveProcess;
    if (Attach)
        KeStackAttachProcess(SourceProcess, &Apc);
    void *Object;
    ACCESS_MASK Granted;
    NTSTATUS Status = ObReferenceObjectByHandle(SourceHandle, 0, NULL, Mode, &Object, &Granted);
    if (NT_SUCCESS(Status) && (Options & DUPLICATE_CLOSE_SOURCE))
        ObCloseHandle(SourceHandle, Mode);
    if (Attach)
        KeUnstackDetachProcess(&Apc);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!TargetHandle) {
        ObDereferenceObject(Object);
        return STATUS_SUCCESS;                   // close-source only
    }

    // Same access, or a subset of it: no check. Asking for more than the
    // source handle has is an access check against the object's security.
    ACCESS_MASK Access = (Options & DUPLICATE_SAME_ACCESS) ? Granted : ObpGrantedAccess(Object, DesiredAccess);
    if (Mode == UserMode && (Access & ~Granted)) {
        Status = ObCheckObjectAccess(Object, DesiredAccess, UserMode, NULL, &Access);
        if (!NT_SUCCESS(Status)) {
            ObDereferenceObject(Object);
            return Status;
        }
    }

    bool AttachTarget = TargetProcess && TargetProcess != KeGetCurrentThread()->ActiveProcess;
    if (AttachTarget)
        KeStackAttachProcess(TargetProcess, &Apc);
    Status = ObpCreateHandle(Object, Access, HandleAttributes, Mode, TargetHandle);
    if (AttachTarget)
        KeUnstackDetachProcess(&Apc);
    if (!NT_SUCCESS(Status))
        ObDereferenceObject(Object);
    return Status;
}

NTSTATUS ObInitProcess(KPROCESS *Parent, KPROCESS *Process)
{
    HANDLE_TABLE *T = CreateTable(Process);
    if (!T)
        return STATUS_INSUFFICIENT_RESOURCES;
    HANDLE_TABLE *P = Parent ? Parent->ObjectTable : NULL;
    if (P && P != ObpKernelHandleTable) {
        KIRQL Old;
        KeAcquireSpinLock(&P->Lock, &Old);
        uint32_t Capacity = P->Capacity;
        KeReleaseSpinLock(&P->Lock, Old);
        HANDLE_TABLE_ENTRY *Copy = ExAllocatePoolZero(Capacity * sizeof(HANDLE_TABLE_ENTRY), HT_TAG);
        if (!Copy) {
            ExFreePoolWithTag(T->Entries, HT_TAG);
            ExFreePoolWithTag(T, HT_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        KeAcquireSpinLock(&P->Lock, &Old);
        uint32_t N = P->Capacity < Capacity ? P->Capacity : Capacity;
        for (uint32_t i = 0; i < N; i++) {
            HANDLE_TABLE_ENTRY E = P->Entries[i];
            if (E.Object && (E.Attributes & OBJ_INHERIT)) {
                Copy[i] = E;
                ObReferenceObject(E.Object);
            }
        }
        KeReleaseSpinLock(&P->Lock, Old);
        // Inherited handles keep their values in the child.
        ExFreePoolWithTag(T->Entries, HT_TAG);
        T->Entries = Copy;
        T->Capacity = Capacity;
        for (uint32_t i = 0; i < Capacity; i++)
            if (Copy[i].Object) {
                T->HandleCount++;
                ObpIncrementHandleCount(Copy[i].Object);
            }
    }
    Process->ObjectTable = T;
    return STATUS_SUCCESS;
}

void ObKillProcess(KPROCESS *Process)
{
    HANDLE_TABLE *T = Process->ObjectTable;
    if (!T || T == ObpKernelHandleTable)
        return;
    for (;;) {
        KIRQL Old;
        KeAcquireSpinLock(&T->Lock, &Old);
        uint32_t i = 0;
        while (i < T->Capacity && !T->Entries[i].Object)
            i++;
        if (i == T->Capacity) {
            KeReleaseSpinLock(&T->Lock, Old);
            break;
        }
        HANDLE_TABLE_ENTRY E = T->Entries[i];
        T->Entries[i].Object = NULL;
        T->HandleCount--;
        KeReleaseSpinLock(&T->Lock, Old);
        CloseEntry(T, E);
    }
    Process->ObjectTable = NULL;
    ExFreePoolWithTag(T->Entries, HT_TAG);
    ExFreePoolWithTag(T, HT_TAG);
}
