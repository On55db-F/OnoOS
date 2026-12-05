// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Object, wait and event system services on top of the object manager and
// the dispatcher: NtClose, NtDuplicateObject, NtWaitForSingleObject,
// NtWaitForMultipleObjects, NtDelayExecution, NtCreateEvent, NtOpenEvent,
// NtSetEvent, NtResetEvent, NtClearEvent. Semantics follow the Microsoft
// Learn documentation of the matching Zw* routines.

#include <onoos/ex.h>
#include <onoos/mm.h>
#include <onoos/ps.h>
#include <onoos/se.h>

#define CAPTURE_TAG      0x70614378u   // "xCap"
#define MAX_NAME_BYTES   1024

// --- Argument capture -------------------------------------------------------

typedef EX_CAPTURED_ATTRIBUTES CAPTURED_ATTRIBUTES;   // see ex.h
#define CaptureAttributes ExCaptureObjectAttributes
#define ReleaseAttributes ExReleaseObjectAttributes

static NTSTATUS CaptureAttributesInner(const OBJECT_ATTRIBUTES *User, CAPTURED_ATTRIBUTES *C,
                                       const OBJECT_ATTRIBUTES **Out);

// Copies OBJECT_ATTRIBUTES, its name, security descriptor and quality of
// service into kernel memory. On failure nothing stays allocated, whether or
// not the caller then calls ExReleaseObjectAttributes (found by the system
// call fuzzer: a captured descriptor leaked when the quality of service or
// the name that follow it were invalid, and some callers return at once).
NTSTATUS ExCaptureObjectAttributes(const OBJECT_ATTRIBUTES *User, CAPTURED_ATTRIBUTES *C,
                                   const OBJECT_ATTRIBUTES **Out)
{
    NTSTATUS Status = CaptureAttributesInner(User, C, Out);
    if (!NT_SUCCESS(Status)) {
        ExReleaseObjectAttributes(C);
        *Out = NULL;
    }
    return Status;
}

static NTSTATUS CaptureAttributesInner(const OBJECT_ATTRIBUTES *User, CAPTURED_ATTRIBUTES *C,
                                       const OBJECT_ATTRIBUTES **Out)
{
    memset(C, 0, sizeof(*C));
    *Out = NULL;
    if (!User)
        return STATUS_SUCCESS;

    NTSTATUS Status = MmCopyFromUser(&C->Attributes, User, sizeof(C->Attributes));
    if (!NT_SUCCESS(Status))
        return Status;
    if (C->Attributes.Length != sizeof(OBJECT_ATTRIBUTES) || (C->Attributes.Attributes & ~OBJ_VALID_ATTRIBUTES))
        return STATUS_INVALID_PARAMETER;
    // User mode never creates kernel handles.
    C->Attributes.Attributes &= ~OBJ_KERNEL_HANDLE;
    void *UserSd = C->Attributes.SecurityDescriptor, *UserQos = C->Attributes.SecurityQualityOfService;
    C->Attributes.SecurityDescriptor = NULL;
    C->Attributes.SecurityQualityOfService = NULL;
    UNICODE_STRING *UserName = C->Attributes.ObjectName;
    C->Attributes.ObjectName = NULL;

    if (UserSd) {
        if (!NT_SUCCESS(Status = SeCaptureSecurityDescriptor(UserSd, UserMode, &C->SecurityDescriptor)))
            return Status;
        C->Attributes.SecurityDescriptor = C->SecurityDescriptor;
    }
    if (UserQos) {
        SECURITY_QUALITY_OF_SERVICE Qos;
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Qos, UserQos, sizeof(Qos))))
            return Status;
        if (Qos.Length != sizeof(Qos) || (uint32_t)Qos.ImpersonationLevel > SecurityDelegation)
            return STATUS_INVALID_PARAMETER;
        memcpy(C->QualityOfService, &Qos, sizeof(Qos));
        C->Attributes.SecurityQualityOfService = C->QualityOfService;
    }

    if (UserName) {
        UNICODE_STRING Name;
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Name, UserName, sizeof(Name))))
            return Status;
        if ((Name.Length & 1) || Name.Length > MAX_NAME_BYTES)
            return STATUS_OBJECT_NAME_INVALID;
        C->Name.Length = C->Name.MaximumLength = Name.Length;
        if (Name.Length) {
            C->Name.Buffer = ExAllocatePoolWithTag(Name.Length, CAPTURE_TAG);
            if (!C->Name.Buffer)
                return STATUS_INSUFFICIENT_RESOURCES;
            if (!NT_SUCCESS(Status = MmCopyFromUser(C->Name.Buffer, Name.Buffer, Name.Length))) {
                ExFreePoolWithTag(C->Name.Buffer, CAPTURE_TAG);
                C->Name.Buffer = NULL;
                return Status;
            }
        }
        C->Attributes.ObjectName = &C->Name;
    }
    *Out = &C->Attributes;
    return STATUS_SUCCESS;
}

void ExReleaseObjectAttributes(CAPTURED_ATTRIBUTES *C)
{
    if (C->Name.Buffer)
        ExFreePoolWithTag(C->Name.Buffer, CAPTURE_TAG);
    C->Name.Buffer = NULL;
    SeReleaseSecurityDescriptor(C->SecurityDescriptor);
    C->SecurityDescriptor = NULL;
}

// Copies an optional timeout. *Timeout is NULL for "infinite".
static NTSTATUS CaptureTimeout(const LARGE_INTEGER *User, LARGE_INTEGER *Copy, const LARGE_INTEGER **Timeout)
{
    *Timeout = NULL;
    if (!User)
        return STATUS_SUCCESS;
    NTSTATUS Status = MmCopyFromUser(Copy, User, sizeof(*Copy));
    if (NT_SUCCESS(Status))
        *Timeout = Copy;
    return Status;
}

// --- Handles ----------------------------------------------------------------

NTSTATUS NtClose(HANDLE Handle)
{
    return ObCloseHandle(Handle, UserMode);
}

NTSTATUS NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle,
                           HANDLE *UserTargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes,
                           ULONG Options)
{
    EPROCESS *Source, *Target = NULL;
    NTSTATUS Status = ObReferenceObjectByHandle(SourceProcessHandle, PROCESS_DUP_HANDLE, PsProcessType,
                                                UserMode, (void **)&Source, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    if (TargetProcessHandle) {
        Status = ObReferenceObjectByHandle(TargetProcessHandle, PROCESS_DUP_HANDLE, PsProcessType, UserMode,
                                           (void **)&Target, NULL);
        if (!NT_SUCCESS(Status)) {
            ObDereferenceObject(Source);
            return Status;
        }
    }

    HANDLE NewHandle = NULL;
    Status = ObDuplicateObject(&Source->Pcb, SourceHandle, Target ? &Target->Pcb : NULL,
                               Target ? &NewHandle : NULL, DesiredAccess, HandleAttributes & ~OBJ_KERNEL_HANDLE,
                               Options, UserMode);
    ObDereferenceObject(Source);
    if (Target)
        ObDereferenceObject(Target);
    if (NT_SUCCESS(Status) && UserTargetHandle) {
        NTSTATUS CopyStatus = MmCopyToUser(UserTargetHandle, &NewHandle, sizeof(NewHandle));
        if (!NT_SUCCESS(CopyStatus))
            return CopyStatus;
    }
    return Status;
}

// --- Waits --------------------------------------------------------------------

NTSTATUS NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, const LARGE_INTEGER *UserTimeout)
{
    LARGE_INTEGER Copy;
    const LARGE_INTEGER *Timeout;
    NTSTATUS Status = CaptureTimeout(UserTimeout, &Copy, &Timeout);
    if (!NT_SUCCESS(Status))
        return Status;

    void *Object;
    Status = ObReferenceObjectByHandle(Handle, SYNCHRONIZE, NULL, UserMode, &Object, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    DISPATCHER_HEADER *Waitable = ObGetWaitableObject(Object);
    if (Waitable)
        Status = KeWaitForSingleObject(Waitable, UserRequest, UserMode, Alertable != 0, Timeout);
    else
        Status = STATUS_OBJECT_TYPE_MISMATCH;
    ObDereferenceObject(Object);
    return Status;
}

NTSTATUS NtWaitForMultipleObjects(ULONG Count, const HANDLE *UserHandles, WAIT_TYPE WaitType,
                                  BOOLEAN Alertable, const LARGE_INTEGER *UserTimeout)
{
    if (!Count || Count > MAXIMUM_WAIT_OBJECTS || (WaitType != WaitAll && WaitType != WaitAny))
        return STATUS_INVALID_PARAMETER;

    LARGE_INTEGER Copy;
    const LARGE_INTEGER *Timeout;
    HANDLE Handles[MAXIMUM_WAIT_OBJECTS];
    NTSTATUS Status = CaptureTimeout(UserTimeout, &Copy, &Timeout);
    if (!NT_SUCCESS(Status) || !NT_SUCCESS(Status = MmCopyFromUser(Handles, UserHandles, Count * sizeof(HANDLE))))
        return Status;

    void *Objects[MAXIMUM_WAIT_OBJECTS];
    void *Waitables[MAXIMUM_WAIT_OBJECTS];
    ULONG Referenced = 0;
    for (; Referenced < Count; Referenced++) {
        Status = ObReferenceObjectByHandle(Handles[Referenced], SYNCHRONIZE, NULL, UserMode,
                                           &Objects[Referenced], NULL);
        if (!NT_SUCCESS(Status))
            goto Out;
        Waitables[Referenced] = ObGetWaitableObject(Objects[Referenced]);
        if (!Waitables[Referenced]) {
            ObDereferenceObject(Objects[Referenced]);
            Status = STATUS_OBJECT_TYPE_MISMATCH;
            goto Out;
        }
    }

    KWAIT_BLOCK *Blocks = NULL;
    if (Count > THREAD_WAIT_OBJECTS) {
        Blocks = ExAllocatePoolWithTag(Count * sizeof(KWAIT_BLOCK), CAPTURE_TAG);
        if (!Blocks) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto Out;
        }
    }
    Status = KeWaitForMultipleObjects(Count, Waitables, WaitType, UserRequest, UserMode, Alertable != 0,
                                      Timeout, Blocks);
    if (Blocks)
        ExFreePoolWithTag(Blocks, CAPTURE_TAG);

Out:
    while (Referenced)
        ObDereferenceObject(Objects[--Referenced]);
    return Status;
}

NTSTATUS NtDelayExecution(BOOLEAN Alertable, const LARGE_INTEGER *UserInterval)
{
    LARGE_INTEGER Interval;
    NTSTATUS Status = MmCopyFromUser(&Interval, UserInterval, sizeof(Interval));
    if (!NT_SUCCESS(Status))
        return Status;
    return KeDelayExecutionThread(UserMode, Alertable != 0, &Interval);
}

// --- Events -------------------------------------------------------------------

static NTSTATUS ReturnHandle(HANDLE *UserHandle, HANDLE Handle, NTSTATUS Status)
{
    NTSTATUS CopyStatus = MmCopyToUser(UserHandle, &Handle, sizeof(Handle));
    if (!NT_SUCCESS(CopyStatus)) {
        ObCloseHandle(Handle, UserMode);
        return CopyStatus;
    }
    return Status;
}

NTSTATUS NtCreateEvent(HANDLE *UserHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *UserAttributes,
                       EVENT_TYPE EventType, BOOLEAN InitialState)
{
    if (EventType != NotificationEvent && EventType != SynchronizationEvent)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS Status = MmProbeForWrite(UserHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;

    CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    if (!NT_SUCCESS(Status = CaptureAttributes(UserAttributes, &Captured, &Attributes)))
        goto Out;

    KEVENT *Event;
    Status = ObCreateObject(UserMode, ExEventObjectType, Attributes, sizeof(KEVENT), (void **)&Event);
    if (!NT_SUCCESS(Status))
        goto Out;
    KeInitializeEvent(Event, EventType, InitialState != 0);

    HANDLE Handle;
    Status = ObInsertObject(Event, DesiredAccess, UserMode, &Handle);   // frees the event on failure
    if (NT_SUCCESS(Status))
        Status = ReturnHandle(UserHandle, Handle, Status);
Out:
    ReleaseAttributes(&Captured);
    return Status;
}

NTSTATUS NtOpenEvent(HANDLE *UserHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *UserAttributes)
{
    NTSTATUS Status = MmProbeForWrite(UserHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    if (!NT_SUCCESS(Status = CaptureAttributes(UserAttributes, &Captured, &Attributes)))
        goto Out;
    if (!Attributes || !Attributes->ObjectName) {
        Status = STATUS_OBJECT_NAME_INVALID;
        goto Out;
    }
    HANDLE Handle;
    Status = ObOpenObjectByName(Attributes, ExEventObjectType, UserMode, DesiredAccess, NULL, &Handle);
    if (NT_SUCCESS(Status))
        Status = ReturnHandle(UserHandle, Handle, Status);
Out:
    ReleaseAttributes(&Captured);
    return Status;
}

static NTSTATUS ChangeEvent(HANDLE Handle, LONG *UserPreviousState, int Operation)
{
    KEVENT *Event;
    NTSTATUS Status = ObReferenceObjectByHandle(Handle, EVENT_MODIFY_STATE, ExEventObjectType, UserMode,
                                                (void **)&Event, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    LONG Previous = 0;
    if (Operation == 0)
        Previous = KeSetEvent(Event, 1, false);
    else if (Operation == 1)
        Previous = KeResetEvent(Event);
    else
        KeClearEvent(Event);
    ObDereferenceObject(Event);
    if (UserPreviousState)
        return MmCopyToUser(UserPreviousState, &Previous, sizeof(Previous));
    return STATUS_SUCCESS;
}

NTSTATUS NtSetEvent(HANDLE Handle, LONG *PreviousState)   { return ChangeEvent(Handle, PreviousState, 0); }
NTSTATUS NtResetEvent(HANDLE Handle, LONG *PreviousState) { return ChangeEvent(Handle, PreviousState, 1); }
NTSTATUS NtClearEvent(HANDLE Handle)                      { return ChangeEvent(Handle, NULL, 2); }

// --- Helpers for the services of other components (ex.h) ------------------

NTSTATUS ExReturnHandle(HANDLE *UserHandle, HANDLE Handle, NTSTATUS Status)
{
    return ReturnHandle(UserHandle, Handle, Status);
}
