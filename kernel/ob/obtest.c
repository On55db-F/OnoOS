// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot self-tests for the object manager, handle tables and worker threads.

#include <onoos/ex.h>
#include <onoos/mm.h>

void KiSelfTestCheck(bool Ok, const char *What);
#define Check KiSelfTestCheck

static volatile int Deleted;
static void CountDelete(void *Object) { Deleted++; }

static KEVENT WorkDone;
static volatile KIRQL WorkIrql = 0xFF;
static void WorkRoutine(void *Parameter)
{
    WorkIrql = KeGetCurrentIrql();
    KeSetEvent(&WorkDone, 0, false);
}

void ObRunSelfTests(void)
{
    // Worker thread, queued from DISPATCH_LEVEL.
    WORK_QUEUE_ITEM Item;
    KeInitializeEvent(&WorkDone, NotificationEvent, false);
    ExInitializeWorkItem(&Item, WorkRoutine, NULL);
    KIRQL Old;
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    ExQueueWorkItem(&Item, DelayedWorkQueue);
    KeLowerIrql(Old);
    LARGE_INTEGER Timeout = { .QuadPart = -10000000LL };
    Check(KeWaitForSingleObject(&WorkDone, Executive, KernelMode, false, &Timeout) == STATUS_WAIT_0 &&
          WorkIrql == PASSIVE_LEVEL, "ex: work item queued at DISPATCH_LEVEL runs in a worker at PASSIVE_LEVEL");

    // A private type with a delete procedure.
    OBJECT_TYPE_INITIALIZER Init = { 0 };
    Init.WaitObjectOffset = -1;
    Init.ValidAccessMask = 0x001F0003;
    Init.GenericMapping = (GENERIC_MAPPING){ 0x00020001, 0x00020002, 0x00020000, 0x001F0003 };
    Init.DeleteProcedure = CountDelete;
    OBJECT_TYPE *TestType;
    Check(NT_SUCCESS(ObCreateObjectType(u"OnoTest", &Init, &TestType)), "ob: create an object type");

    // Named event: create, open by name (case-insensitive, through \??
    // and a symbolic link), wait through the handle, close.
    UNICODE_STRING Name = RTL_CONSTANT_STRING(u"\\BaseNamedObjects\\OnoTestEvent");
    OBJECT_ATTRIBUTES Oa;
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    void *Body;
    HANDLE H1 = NULL, H2 = NULL, H3 = NULL;
    NTSTATUS S = ObCreateObject(KernelMode, ExEventObjectType, &Oa, sizeof(KEVENT), &Body);
    KeInitializeEvent(Body, NotificationEvent, false);
    S = NT_SUCCESS(S) ? ObInsertObject(Body, EVENT_ALL_ACCESS, KernelMode, &H1) : S;
    Check(NT_SUCCESS(S) && H1 && ObIsKernelHandle(H1), "ob: insert a named event, kernel handle");

    UNICODE_STRING Upper = RTL_CONSTANT_STRING(u"\\BASENAMEDOBJECTS\\ONOTESTEVENT");
    InitializeObjectAttributes(&Oa, &Upper, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    S = ObOpenObjectByName(&Oa, ExEventObjectType, KernelMode, SYNCHRONIZE, NULL, &H2);
    void *ByHandle = NULL;
    NTSTATUS S2 = ObReferenceObjectByHandle(H2, SYNCHRONIZE, ExEventObjectType, KernelMode, &ByHandle, NULL);
    Check(NT_SUCCESS(S) && NT_SUCCESS(S2) && ByHandle == Body, "ob: open by name (case-insensitive) and by handle");

    ObCreateSymbolicLink(u"\\??\\OnoTestLink", u"\\BaseNamedObjects");
    UNICODE_STRING ViaLink = RTL_CONSTANT_STRING(u"\\DosDevices\\OnoTestLink\\OnoTestEvent");
    void *ViaLinkObj = NULL;
    S = ObReferenceObjectByName(&ViaLink, OBJ_CASE_INSENSITIVE, 0, ExEventObjectType, KernelMode, NULL, &ViaLinkObj);
    Check(NT_SUCCESS(S) && ViaLinkObj == Body, "ob: name lookup follows symbolic links (\\DosDevices -> \\?? -> \\GLOBAL?\?)");
    ObDereferenceObject(ViaLinkObj);

    KeSetEvent(Body, 0, false);
    Check(KeWaitForSingleObject(ObGetWaitableObject(ByHandle), Executive, KernelMode, false, NULL) == STATUS_WAIT_0,
          "ob: wait on an object referenced through a handle");
    ObDereferenceObject(ByHandle);

    // OBJ_OPENIF and collisions.
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_KERNEL_HANDLE, NULL, NULL);
    void *Second;
    ObCreateObject(KernelMode, ExEventObjectType, &Oa, sizeof(KEVENT), &Second);
    KeInitializeEvent(Second, NotificationEvent, false);
    S = ObInsertObject(Second, EVENT_ALL_ACCESS, KernelMode, &H3);
    void *Third;
    InitializeObjectAttributes(&Oa, &Name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    ObCreateObject(KernelMode, ExEventObjectType, &Oa, sizeof(KEVENT), &Third);
    HANDLE H4 = NULL;
    NTSTATUS Collide = ObInsertObject(Third, EVENT_ALL_ACCESS, KernelMode, &H4);
    void *Check3 = NULL;
    ObReferenceObjectByHandle(H3, 0, NULL, KernelMode, &Check3, NULL);
    Check(S == STATUS_OBJECT_NAME_EXISTS && Check3 == Body && Collide == STATUS_OBJECT_NAME_COLLISION,
          "ob: OBJ_OPENIF opens the existing object, otherwise a name collision");
    ObDereferenceObject(Check3);

    // Closing every handle removes a temporary name.
    ObCloseHandle(H1, KernelMode);
    ObCloseHandle(H2, KernelMode);
    ObCloseHandle(H3, KernelMode);
    void *Gone = NULL;
    S = ObReferenceObjectByName(&Name, OBJ_CASE_INSENSITIVE, 0, NULL, KernelMode, NULL, &Gone);
    Check(S == STATUS_OBJECT_NAME_NOT_FOUND && ObCloseHandle(H1, KernelMode) == STATUS_INVALID_HANDLE,
          "ob: the name goes away with the last handle; closed handles are invalid");

    // Reference counting and the delete procedure; type checks.
    Deleted = 0;
    void *Obj;
    ObCreateObject(KernelMode, TestType, NULL, 64, &Obj);
    HANDLE Ht;
    ObReferenceObject(Obj);                    // keep our own pointer
    ObInsertObject(Obj, GENERIC_READ, KernelMode, &Ht);
    void *Wrong;
    NTSTATUS Mismatch = ObReferenceObjectByHandle(Ht, 0, ExEventObjectType, KernelMode, &Wrong, NULL);
    ObCloseHandle(Ht, KernelMode);
    bool Alive = Deleted == 0;
    ObDereferenceObject(Obj);
    Check(Mismatch == STATUS_OBJECT_TYPE_MISMATCH && Alive && Deleted == 1,
          "ob: type mismatch refused; object deleted after the last handle and reference");

    // Deferred delete when the last reference goes at DISPATCH_LEVEL.
    ObCreateObject(KernelMode, TestType, NULL, 16, &Obj);
    KeRaiseIrql(DISPATCH_LEVEL, &Old);
    ObDereferenceObject(Obj);
    bool NotYet = Deleted == 1;
    KeLowerIrql(Old);
    for (int i = 0; i < 100 && Deleted != 2; i++) {
        LARGE_INTEGER Ms = { .QuadPart = -10000 };
        KeDelayExecutionThread(KernelMode, false, &Ms);
    }
    Check(NotYet && Deleted == 2, "ob: deletion requested at DISPATCH_LEVEL runs later in a worker");

    // Per-process handle table, user-mode access checks, inheritance,
    // duplication.
    KPROCESS *P = ExAllocatePoolZero(sizeof(KPROCESS), POOL_TAG('T', 'e', 's', 't'));
    KPROCESS *C = ExAllocatePoolZero(sizeof(KPROCESS), POOL_TAG('T', 'e', 's', 't'));
    KeInitializeProcess(P, 8, "ObTest");
    KeInitializeProcess(C, 8, "ObChild");
    ObInitProcess(NULL, P);
    KAPC_STATE Apc;
    KeStackAttachProcess(P, &Apc);
    ObCreateObject(KernelMode, TestType, NULL, 16, &Obj);
    HANDLE Hu = NULL, Hi = NULL, Hd = NULL;
    ObInsertObject(Obj, GENERIC_READ, UserMode, &Hu);
    void *Ref;
    NTSTATUS Read = ObReferenceObjectByHandle(Hu, GENERIC_READ, TestType, UserMode, &Ref, NULL);
    if (NT_SUCCESS(Read))
        ObDereferenceObject(Ref);
    NTSTATUS Write = ObReferenceObjectByHandle(Hu, GENERIC_WRITE, TestType, UserMode, &Ref, NULL);
    NTSTATUS KernelFromUser = ObReferenceObjectByHandle((HANDLE)0xFFFFFFFF80000004ULL, 0, NULL, UserMode, &Ref, NULL);
    Check(!ObIsKernelHandle(Hu) && ((uint64_t)Hu & 3) == 0 && NT_SUCCESS(Read) && Write == STATUS_ACCESS_DENIED &&
          KernelFromUser == STATUS_INVALID_HANDLE,
          "ob: process handles, granted-access checks, kernel handles hidden from user mode");

    ObOpenObjectByPointer(Obj, OBJ_INHERIT, GENERIC_READ, TestType, KernelMode, &Hi);
    ObDuplicateObject(NULL, Hu, NULL, &Hd, 0, 0, DUPLICATE_SAME_ACCESS, UserMode);
    KeUnstackDetachProcess(&Apc);
    ObInitProcess(P, C);
    KeStackAttachProcess(C, &Apc);
    NTSTATUS Inherited = ObReferenceObjectByHandle(Hi, 0, TestType, UserMode, &Ref, NULL);
    if (NT_SUCCESS(Inherited))
        ObDereferenceObject(Ref);
    NTSTATUS NotInherited = ObReferenceObjectByHandle(Hu, 0, TestType, UserMode, &Ref, NULL);
    KeUnstackDetachProcess(&Apc);
    Check(Hd && Hd != Hu && NT_SUCCESS(Inherited) && NotInherited == STATUS_INVALID_HANDLE,
          "ob: duplicate handles; children inherit only OBJ_INHERIT handles, at the same value");

    int Before = Deleted;
    ObKillProcess(P);
    bool StillAlive = Deleted == Before;
    ObKillProcess(C);
    Check(StillAlive && Deleted == Before + 1, "ob: killing handle tables closes every handle");
    ExFreePoolWithTag(P, 0);
    ExFreePoolWithTag(C, 0);
}
