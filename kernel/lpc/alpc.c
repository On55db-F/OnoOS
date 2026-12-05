// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Ports: local procedure calls between processes (include/onoos/ntlpcapi.h,
// docs/SECURITY.md "Ports (ALPC)"). Written from the public descriptions of
// NT's (advanced) local procedure calls (Windows Internals, "Advanced Local
// Procedure Call"; Microsoft Learn on SECURITY_QUALITY_OF_SERVICE and client
// impersonation); no other implementation was looked at.
//
// Objects:
//   - a connection port (named, created by the server) receives connection
//     requests, requests and datagrams from all its clients;
//   - each accepted connection has two communication ports, the client's
//     and the server's; closing either ends the connection.
//
// Rules:
//   - the kernel sets a message's type, sender (ClientId) and id; a reply is
//     matched to its request by id and goes only to the thread that is
//     waiting for it;
//   - a server sees the client's identity only as the client allowed in its
//     SECURITY_QUALITY_OF_SERVICE (identification, static, by default);
//   - every queue is bounded, every length checked; nothing in user memory
//     is read twice;
//   - a thread that dies while waiting for a reply leaves nothing behind
//     (AlpcRundownThread).
//
// One spin lock (AlpcLock) guards every port, connection and message
// field that changes; copies to and from user memory are made outside it.

#include <onoos/kernel.h>
#include <onoos/ke.h>
#include <onoos/ob.h>
#include <onoos/ex.h>
#include <onoos/mm.h>
#include <onoos/ps.h>
#include <onoos/se.h>
#include <onoos/ntlpcapi.h>
#include <onoos/alpc.h>

NTSTATUS SepCaptureSid(const void *User, uint8_t Buffer[SECURITY_MAX_SID_SIZE]);

#define ALPC_TAG POOL_TAG('A', 'l', 'p', 'c')
#define ALPC_MAX_QUEUE 256              // messages waiting on one port
#define ALPC_MAX_NAME 512               // bytes of a port name

typedef enum { AlpcConnectionPort = 1, AlpcClientPort, AlpcServerPort } ALPC_KIND;

struct ALPC_CONNECTION;

typedef struct ALPC_PORT {
    ALPC_KIND Kind;
    struct ALPC_CONNECTION *Connection; // communication ports: referenced
    uint32_t MaxMessageLength;
    // Connection ports.
    LIST_ENTRY Queue;                   // messages to receive
    uint32_t QueueCount;
    KEVENT QueueEvent;                  // synchronization: set when a message is queued
    LIST_ENTRY Pending;                 // received, not yet replied to / accepted
    LIST_ENTRY Connections;
    bool Closed;                        // last handle closed
    uint8_t ServerSid[SECURITY_MAX_SID_SIZE];
} ALPC_PORT;

typedef struct ALPC_CONNECTION {
    volatile int64_t RefCount;
    ALPC_PORT *ConnectionPort;          // referenced
    ALPC_PORT *ClientPort, *ServerPort; // not referenced; cleared when deleted
    LIST_ENTRY Entry;                   // in ConnectionPort->Connections once accepted
    bool Accepted, Disconnected;
    SECURITY_QUALITY_OF_SERVICE Qos;
    SE_CLIENT_CONTEXT Static;           // static tracking: captured at connection
    CLIENT_ID Client;
    void *PortContext;
} ALPC_CONNECTION;

#define ALPC_OWNER_LIST   1u            // in a queue or the pending list
#define ALPC_OWNER_SENDER 2u            // its sender waits for the reply

typedef struct ALPC_MESSAGE {
    LIST_ENTRY Entry;
    ALPC_CONNECTION *Connection;        // referenced
    ETHREAD *Sender;                    // referenced while it may be impersonated
    uint32_t Owners;
    bool Done;                          // replied, refused or failed
    NTSTATUS Completion;
    KEVENT DoneEvent;                   // notification
    struct ALPC_MESSAGE *Reply;         // owned
    void *HandleObject;                 // referenced handle attribute
    ACCESS_MASK HandleAccess;
    PORT_MESSAGE Header;
    uint8_t Data[];
} ALPC_MESSAGE;

static KSPIN_LOCK AlpcLock;
static OBJECT_TYPE *AlpcPortType;
static volatile uint32_t AlpcNextMessageId;

// --- Messages --------------------------------------------------------------------------

static ALPC_MESSAGE *AllocateMessage(uint32_t DataLength)
{
    ALPC_MESSAGE *M = ExAllocatePoolWithTag(sizeof(ALPC_MESSAGE) + DataLength, ALPC_TAG);
    if (!M)
        return NULL;
    memset(M, 0, sizeof(*M));
    KeInitializeEvent(&M->DoneEvent, NotificationEvent, false);
    M->Header.DataLength = (uint16_t)DataLength;
    M->Header.TotalLength = (uint16_t)(sizeof(PORT_MESSAGE) + DataLength);
    return M;
}

static void ReleaseConnection(ALPC_CONNECTION *C);

static void FreeMessage(ALPC_MESSAGE *M)
{
    while (M) {
        ALPC_MESSAGE *Reply = M->Reply;
        if (M->HandleObject)
            ObDereferenceObject(M->HandleObject);
        if (M->Sender)
            ObDereferenceObject(M->Sender);
        if (M->Connection)
            ReleaseConnection(M->Connection);
        ExFreePoolWithTag(M, ALPC_TAG);
        M = Reply;
    }
}

// Drops an owner; frees the message when it has none left. Lock held on
// entry; returns the message to free (after releasing the lock), or NULL.
static ALPC_MESSAGE *DropOwnerLocked(ALPC_MESSAGE *M, uint32_t Owner)
{
    M->Owners &= ~Owner;
    return M->Owners ? NULL : M;
}

// Completes a message whose sender waits. Lock held.
static void CompleteLocked(ALPC_MESSAGE *M, NTSTATUS Status, ALPC_MESSAGE *Reply)
{
    if (M->Done) {
        if (Reply)
            M->Reply = M->Reply ? M->Reply : Reply;   // never happens: one reply per request
        return;
    }
    M->Done = true;
    M->Completion = Status;
    M->Reply = Reply;
    KeSetEvent(&M->DoneEvent, 0, false);
}

static void EnqueueLocked(ALPC_PORT *Port, ALPC_MESSAGE *M)
{
    M->Owners |= ALPC_OWNER_LIST;
    InsertTailList(&Port->Queue, &M->Entry);
    Port->QueueCount++;
    KeSetEvent(&Port->QueueEvent, 0, false);
}

// --- Connections -----------------------------------------------------------------------

static void ReferenceConnection(ALPC_CONNECTION *C)
{
    __atomic_add_fetch(&C->RefCount, 1, __ATOMIC_RELAXED);
}

static void ReleaseConnection(ALPC_CONNECTION *C)
{
    if (__atomic_sub_fetch(&C->RefCount, 1, __ATOMIC_ACQ_REL))
        return;
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    if (C->Accepted)
        RemoveEntryList(&C->Entry);
    KeReleaseSpinLock(&AlpcLock, Old);
    SeDeleteClientSecurity(&C->Static);
    ObDereferenceObject(C->ConnectionPort);
    ExFreePoolWithTag(C, ALPC_TAG);
}

// Fails every message of connection C (or of every connection, C == NULL)
// still in Port's queue or pending list, with Status. Senders are woken;
// messages nobody waits for are moved to *Free. Lock held.
static void FailMessagesLocked(ALPC_PORT *Port, ALPC_CONNECTION *C, NTSTATUS Status, LIST_ENTRY *Free)
{
    LIST_ENTRY *Lists[2] = { &Port->Queue, &Port->Pending };
    for (int l = 0; l < 2; l++) {
        LIST_ENTRY *E = Lists[l]->Flink;
        while (E != Lists[l]) {
            ALPC_MESSAGE *M = CONTAINING_RECORD(E, ALPC_MESSAGE, Entry);
            E = E->Flink;
            if (C && M->Connection != C)
                continue;
            RemoveEntryList(&M->Entry);
            if (l == 0)
                Port->QueueCount--;
            if (M->Owners & ALPC_OWNER_SENDER)
                CompleteLocked(M, Status, NULL);
            if (DropOwnerLocked(M, ALPC_OWNER_LIST))
                InsertTailList(Free, &M->Entry);
        }
    }
}

static void FreeList(LIST_ENTRY *Free)
{
    while (!IsListEmpty(Free)) {
        LIST_ENTRY *E = RemoveHeadList(Free);
        FreeMessage(CONTAINING_RECORD(E, ALPC_MESSAGE, Entry));
    }
}

// Ends connection C. FromClient: the client closed or disconnected, and
// the server is told (LPC_PORT_CLOSED) if it accepted the connection.
static void Disconnect(ALPC_CONNECTION *C, bool FromClient)
{
    ALPC_MESSAGE *Notice = FromClient ? AllocateMessage(sizeof(void *)) : NULL;
    LIST_ENTRY Free;
    InitializeListHead(&Free);
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    ALPC_PORT *Port = C->ConnectionPort;
    bool Was = C->Disconnected;
    C->Disconnected = true;
    if (!Was) {
        FailMessagesLocked(Port, C, STATUS_PORT_DISCONNECTED, &Free);
        if (Notice && C->Accepted && !Port->Closed && Port->QueueCount < ALPC_MAX_QUEUE) {
            Notice->Header.Type = LPC_PORT_CLOSED;
            Notice->Header.ClientId = C->Client;
            memcpy(Notice->Data, &C->PortContext, sizeof(void *));
            Notice->Header.MessageId = __atomic_add_fetch(&AlpcNextMessageId, 1, __ATOMIC_RELAXED) | 1;
            ReferenceConnection(C);
            Notice->Connection = C;
            EnqueueLocked(Port, Notice);
            Notice = NULL;
        }
    }
    KeReleaseSpinLock(&AlpcLock, Old);
    if (Notice)
        FreeMessage(Notice);
    FreeList(&Free);
}

// --- Port objects ----------------------------------------------------------------------

static void PortDelete(void *Object)
{
    ALPC_PORT *Port = Object;
    if (Port->Kind == AlpcConnectionPort)
        return;                         // emptied when its last handle closed
    ALPC_CONNECTION *C = Port->Connection;
    if (!C)
        return;
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    if (C->ClientPort == Port)
        C->ClientPort = NULL;
    if (C->ServerPort == Port)
        C->ServerPort = NULL;
    KeReleaseSpinLock(&AlpcLock, Old);
    Disconnect(C, Port->Kind == AlpcClientPort);
    ReleaseConnection(C);
}

// The last handle of a connection port: no new connections, and every
// connection through it ends (nobody receives their requests any more).
static void ClosePort(ALPC_PORT *Port)
{
    LIST_ENTRY Free;
    InitializeListHead(&Free);
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    Port->Closed = true;
    FailMessagesLocked(Port, NULL, STATUS_PORT_DISCONNECTED, &Free);
    for (LIST_ENTRY *E = Port->Connections.Flink; E != &Port->Connections; E = E->Flink)
        CONTAINING_RECORD(E, ALPC_CONNECTION, Entry)->Disconnected = true;
    KeReleaseSpinLock(&AlpcLock, Old);
    FreeList(&Free);
}

static void PortClose(KPROCESS *Process, void *Object, ACCESS_MASK Granted, uint64_t ProcessHandles,
                      uint64_t SystemHandles)
{
    ALPC_PORT *Port = Object;
    if (SystemHandles != 1)
        return;
    if (Port->Kind == AlpcConnectionPort)
        ClosePort(Port);
    else if (Port->Connection)
        Disconnect(Port->Connection, Port->Kind == AlpcClientPort);
}

void AlpcInitSystem(void)
{
    KeInitializeSpinLock(&AlpcLock);
    OBJECT_TYPE_INITIALIZER Init = { 0 };
    Init.GenericMapping = (GENERIC_MAPPING){ STANDARD_RIGHTS_READ | PORT_CONNECT, STANDARD_RIGHTS_WRITE | PORT_CONNECT,
                                             STANDARD_RIGHTS_EXECUTE, PORT_ALL_ACCESS };
    Init.ValidAccessMask = PORT_ALL_ACCESS;
    Init.PoolTag = ALPC_TAG;
    Init.WaitObjectOffset = -1;
    Init.SecurityRequired = true;
    Init.DeleteProcedure = PortDelete;
    Init.CloseProcedure = PortClose;
    if (!NT_SUCCESS(ObCreateObjectType(u"ALPC Port", &Init, &AlpcPortType)))
        KeBugCheck(KE_STOP_OBJECT_MANAGER, 0, 40, 0, 0);
}

static NTSTATUS CreatePortObject(ALPC_KIND Kind, const OBJECT_ATTRIBUTES *Attributes, uint32_t MaxMessageLength,
                                 ALPC_PORT **Port)
{
    ALPC_PORT *P;
    NTSTATUS Status = ObCreateObject(KernelMode, AlpcPortType, Attributes, sizeof(ALPC_PORT), (void **)&P);
    if (!NT_SUCCESS(Status))
        return Status;
    memset(P, 0, sizeof(*P));
    P->Kind = Kind;
    P->MaxMessageLength = MaxMessageLength;
    InitializeListHead(&P->Queue);
    InitializeListHead(&P->Pending);
    InitializeListHead(&P->Connections);
    KeInitializeEvent(&P->QueueEvent, SynchronizationEvent, false);
    *Port = P;
    return STATUS_SUCCESS;
}

static NTSTATUS CaptureAttributes(const ALPC_PORT_ATTRIBUTES *User, ALPC_PORT_ATTRIBUTES *Attr)
{
    memset(Attr, 0, sizeof(*Attr));
    Attr->SecurityQos.Length = sizeof(SECURITY_QUALITY_OF_SERVICE);
    Attr->SecurityQos.ImpersonationLevel = SecurityIdentification;
    Attr->SecurityQos.ContextTrackingMode = SECURITY_STATIC_TRACKING;
    Attr->MaxMessageLength = ALPC_MAX_MESSAGE_LENGTH;
    if (!User)
        return STATUS_SUCCESS;
    NTSTATUS Status = MmCopyFromUser(Attr, User, sizeof(*Attr));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Attr->Flags)
        return STATUS_INVALID_PARAMETER;
    for (int i = 0; i < 6; i++)
        if (Attr->Reserved[i])
            return STATUS_INVALID_PARAMETER;
    if (Attr->SecurityQos.ImpersonationLevel < SecurityAnonymous ||
        Attr->SecurityQos.ImpersonationLevel > SecurityDelegation ||
        Attr->SecurityQos.ContextTrackingMode > SECURITY_DYNAMIC_TRACKING)
        return STATUS_INVALID_PARAMETER;
    if (!Attr->MaxMessageLength || Attr->MaxMessageLength > ALPC_MAX_MESSAGE_LENGTH)
        Attr->MaxMessageLength = ALPC_MAX_MESSAGE_LENGTH;
    if (Attr->MaxMessageLength < sizeof(PORT_MESSAGE))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

// --- Message attributes (handles) ------------------------------------------------------

// Reads the handle attribute to send, if any: the object, referenced, and
// the access the receiver's handle will have (never more than the sender's).
static NTSTATUS CaptureSendHandle(ALPC_MESSAGE_ATTRIBUTES *User, void **Object, ACCESS_MASK *Access)
{
    *Object = NULL;
    *Access = 0;
    if (!User)
        return STATUS_SUCCESS;
    ALPC_MESSAGE_HANDLE_ATTRIBUTES A;
    NTSTATUS Status = MmCopyFromUser(&A.Header, User, sizeof(A.Header));
    if (!NT_SUCCESS(Status))
        return Status;
    if ((A.Header.AllocatedAttributes & ~ALPC_MESSAGE_HANDLE_ATTRIBUTE) ||
        (A.Header.ValidAttributes & ~A.Header.AllocatedAttributes))
        return STATUS_INVALID_PARAMETER;
    if (!(A.Header.ValidAttributes & ALPC_MESSAGE_HANDLE_ATTRIBUTE))
        return STATUS_SUCCESS;
    if (!NT_SUCCESS(Status = MmCopyFromUser(&A, User, sizeof(A))))
        return Status;
    if ((A.Handle.Flags & ~ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS) || A.Handle.ObjectType || A.Handle.Reserved)
        return STATUS_INVALID_PARAMETER;
    ACCESS_MASK Granted;
    if (!NT_SUCCESS(Status = ObReferenceObjectByHandle(A.Handle.Handle, 0, NULL, UserMode, Object, &Granted)))
        return Status;
    ACCESS_MASK Want = (A.Handle.Flags & ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS) ? Granted : A.Handle.DesiredAccess;
    if (Want & ~Granted) {
        ObDereferenceObject(*Object);
        *Object = NULL;
        return STATUS_ACCESS_DENIED;
    }
    *Access = Want;
    return STATUS_SUCCESS;
}

// Checks a receive attribute buffer before anything is taken off a queue.
static NTSTATUS ProbeReceiveAttributes(ALPC_MESSAGE_ATTRIBUTES *User, bool *WantsHandle)
{
    *WantsHandle = false;
    if (!User)
        return STATUS_SUCCESS;
    ALPC_MESSAGE_ATTRIBUTES H;
    NTSTATUS Status = MmCopyFromUser(&H, User, sizeof(H));
    if (!NT_SUCCESS(Status))
        return Status;
    if (H.AllocatedAttributes & ~ALPC_MESSAGE_HANDLE_ATTRIBUTE)
        return STATUS_INVALID_PARAMETER;
    *WantsHandle = H.AllocatedAttributes & ALPC_MESSAGE_HANDLE_ATTRIBUTE;
    return MmProbeForWrite(User, *WantsHandle ? sizeof(ALPC_MESSAGE_HANDLE_ATTRIBUTES) : sizeof(H), 4);
}

// Gives the receiver (current process) the handle a message carries.
// Takes over *Object's reference.
static NTSTATUS DeliverHandle(ALPC_MESSAGE_ATTRIBUTES *User, bool WantsHandle, void **Object, ACCESS_MASK Access)
{
    ALPC_MESSAGE_HANDLE_ATTRIBUTES A = { { WantsHandle ? ALPC_MESSAGE_HANDLE_ATTRIBUTE : 0, 0 }, { 0 } };
    NTSTATUS Status = STATUS_SUCCESS;
    if (*Object && WantsHandle) {
        HANDLE H;
        // The sender held these rights: no new access check.
        Status = ObOpenObjectByPointer(*Object, 0, Access, NULL, KernelMode, &H);
        if (NT_SUCCESS(Status)) {
            A.Header.ValidAttributes = ALPC_MESSAGE_HANDLE_ATTRIBUTE;
            A.Handle.Handle = H;
            A.Handle.DesiredAccess = Access;
        }
    }
    if (*Object) {
        ObDereferenceObject(*Object);
        *Object = NULL;
    }
    if (User) {
        NTSTATUS S = MmCopyToUser(User, &A, WantsHandle ? sizeof(A) : sizeof(A.Header));
        if (!NT_SUCCESS(S) && A.Header.ValidAttributes)
            ObCloseHandle(A.Handle.Handle, UserMode);
        if (NT_SUCCESS(Status))
            Status = S;
    }
    return Status;
}

// --- Copying messages ------------------------------------------------------------------

// Captures a message to send from user memory (header checked, data
// copied once).
static NTSTATUS CaptureMessage(PORT_MESSAGE *User, uint32_t MaxLength, ALPC_MESSAGE **Message)
{
    PORT_MESSAGE H;
    NTSTATUS Status = MmCopyFromUser(&H, User, sizeof(H));
    if (!NT_SUCCESS(Status))
        return Status;
    if (H.TotalLength != sizeof(PORT_MESSAGE) + (uint32_t)H.DataLength || H.DataInfoOffset || H.Reserved ||
        H.CallbackId)
        return STATUS_INVALID_PARAMETER;
    if (H.TotalLength > MaxLength)
        return STATUS_PORT_MESSAGE_TOO_LONG;
    ALPC_MESSAGE *M = AllocateMessage(H.DataLength);
    if (!M)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (!NT_SUCCESS(Status = MmCopyFromUser(M->Data, User + 1, H.DataLength))) {
        FreeMessage(M);
        return Status;
    }
    M->Header.MessageId = H.MessageId;          // replies name their request; replaced otherwise
    *Message = M;
    return STATUS_SUCCESS;
}

// Writes a message to a user buffer of *Length bytes (Length may be NULL:
// the buffer is assumed to hold the largest message of the port).
static NTSTATUS CopyOut(PORT_MESSAGE *User, SIZE_T *UserLength, const PORT_MESSAGE *Header, const void *Data)
{
    if (UserLength) {
        SIZE_T Length;
        NTSTATUS Status = MmCopyFromUser(&Length, UserLength, sizeof(Length));
        if (!NT_SUCCESS(Status))
            return Status;
        if (Length < Header->TotalLength) {
            Length = Header->TotalLength;
            MmCopyToUser(UserLength, &Length, sizeof(Length));
            return STATUS_BUFFER_TOO_SMALL;
        }
    }
    NTSTATUS Status = MmCopyToUser(User, Header, sizeof(*Header));
    if (NT_SUCCESS(Status))
        Status = MmCopyToUser(User + 1, Data, Header->DataLength);
    if (NT_SUCCESS(Status) && UserLength) {
        SIZE_T Length = Header->TotalLength;
        Status = MmCopyToUser(UserLength, &Length, sizeof(Length));
    }
    return Status;
}

static NTSTATUS WaitFor(void *Object, bool Alertable, const LARGE_INTEGER *Timeout)
{
    return KeWaitForSingleObject(Object, UserRequest, UserMode, Alertable, Timeout);
}

static NTSTATUS CaptureTimeout(const LARGE_INTEGER *User, LARGE_INTEGER *Timeout, const LARGE_INTEGER **Use)
{
    *Use = NULL;
    if (!User)
        return STATUS_SUCCESS;
    NTSTATUS Status = MmCopyFromUser(Timeout, User, sizeof(*Timeout));
    if (NT_SUCCESS(Status))
        *Use = Timeout;
    return Status;
}

// Sends M (a request the current thread waits for, or a connection
// request) to Port and waits until it is done. On success *Reply is the
// reply (owned by the caller). The message is consumed.
static NTSTATUS SendAndWait(ALPC_PORT *Port, ALPC_MESSAGE *M, bool Alertable, const LARGE_INTEGER *Timeout,
                            ALPC_MESSAGE **Reply)
{
    ETHREAD *Self = PsGetCurrentThread();
    *Reply = NULL;
    ObReferenceObject(Self);
    M->Sender = Self;
    M->Owners = ALPC_OWNER_SENDER;
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    if (Port->Closed || (M->Connection && M->Connection->Disconnected)) {
        KeReleaseSpinLock(&AlpcLock, Old);
        FreeMessage(M);
        return STATUS_PORT_DISCONNECTED;
    }
    if (Port->QueueCount >= ALPC_MAX_QUEUE) {
        KeReleaseSpinLock(&AlpcLock, Old);
        FreeMessage(M);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Self->AlpcWaitMessage = M;
    EnqueueLocked(Port, M);
    KeReleaseSpinLock(&AlpcLock, Old);

    NTSTATUS Wait = WaitFor(&M->DoneEvent, Alertable, Timeout);

    KeAcquireSpinLock(&AlpcLock, &Old);
    Self->AlpcWaitMessage = NULL;
    NTSTATUS Status;
    if (M->Done) {
        Status = M->Completion;
        *Reply = M->Reply;
        M->Reply = NULL;
    } else {
        Status = Wait == STATUS_TIMEOUT || Wait == STATUS_ALERTED || Wait == STATUS_USER_APC ? Wait
                                                                                               : STATUS_CANCELLED;
        // Not received yet: take it back. Received: the reply, if any,
        // will be dropped.
        if ((M->Owners & ALPC_OWNER_LIST) && M->Header.Type != 0 && !M->Done) {
            bool Queued = false;
            for (LIST_ENTRY *E = Port->Queue.Flink; E != &Port->Queue; E = E->Flink)
                if (E == &M->Entry)
                    Queued = true;
            if (Queued) {
                RemoveEntryList(&M->Entry);
                Port->QueueCount--;
                M->Owners &= ~ALPC_OWNER_LIST;
            }
        }
        M->Done = true;
    }
    ALPC_MESSAGE *Free = DropOwnerLocked(M, ALPC_OWNER_SENDER);
    KeReleaseSpinLock(&AlpcLock, Old);
    if (Free)
        FreeMessage(Free);
    return Status;
}

void AlpcRundownThread(ETHREAD *Thread)
{
    // The thread dies inside SendAndWait: what it was waiting for is
    // abandoned (a reply that comes later is dropped).
    ALPC_MESSAGE *Free = NULL;
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    ALPC_MESSAGE *M = Thread->AlpcWaitMessage;
    if (M) {
        Thread->AlpcWaitMessage = NULL;
        if (M->Owners & ALPC_OWNER_LIST) {
            ALPC_PORT *Port = M->Connection ? M->Connection->ConnectionPort : NULL;
            for (LIST_ENTRY *E = Port ? Port->Queue.Flink : NULL; Port && E != &Port->Queue; E = E->Flink)
                if (E == &M->Entry) {
                    RemoveEntryList(&M->Entry);
                    Port->QueueCount--;
                    M->Owners &= ~ALPC_OWNER_LIST;
                    break;
                }
        }
        M->Done = true;
        Free = DropOwnerLocked(M, ALPC_OWNER_SENDER);
    }
    KeReleaseSpinLock(&AlpcLock, Old);
    if (Free)
        FreeMessage(Free);
}

// --- Services --------------------------------------------------------------------------

static NTSTATUS ReferencePort(HANDLE Handle, ALPC_PORT **Port)
{
    return ObReferenceObjectByHandle(Handle, 0, AlpcPortType, UserMode, (void **)Port, NULL);
}

NTSTATUS NtAlpcCreatePort(HANDLE *PortHandle, const OBJECT_ATTRIBUTES *UserAttributes,
                          const ALPC_PORT_ATTRIBUTES *UserPortAttributes)
{
    NTSTATUS Status = MmProbeForWrite(PortHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    ALPC_PORT_ATTRIBUTES Attr;
    if (!NT_SUCCESS(Status = CaptureAttributes(UserPortAttributes, &Attr)))
        return Status;
    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        goto Out;
    ALPC_PORT *Port;
    // The body is set up before ObInsertObject makes the name visible.
    if (!NT_SUCCESS(Status = ObCreateObject(UserMode, AlpcPortType, Attributes, sizeof(ALPC_PORT), (void **)&Port)))
        goto Out;
    memset(Port, 0, sizeof(*Port));
    Port->Kind = AlpcConnectionPort;
    Port->MaxMessageLength = (uint32_t)Attr.MaxMessageLength;
    InitializeListHead(&Port->Queue);
    InitializeListHead(&Port->Pending);
    InitializeListHead(&Port->Connections);
    KeInitializeEvent(&Port->QueueEvent, SynchronizationEvent, false);
    TOKEN *Server = SeReferencePrimaryToken();
    KIRQL Old;
    KeAcquireSpinLock(&Server->Lock, &Old);
    RtlCopySid(sizeof(Port->ServerSid), Port->ServerSid, Server->UserAndGroups[0].Sid);
    KeReleaseSpinLock(&Server->Lock, Old);
    ObDereferenceObject(Server);
    HANDLE Handle;
    Status = ObInsertObject(Port, PORT_ALL_ACCESS, UserMode, &Handle);
    if (NT_SUCCESS(Status))
        Status = ExReturnHandle(PortHandle, Handle, Status);
Out:
    ExReleaseObjectAttributes(&Captured);
    return Status;
}

static NTSTATUS CaptureName(const UNICODE_STRING *User, UNICODE_STRING *Name)
{
    UNICODE_STRING U;
    NTSTATUS Status = MmCopyFromUser(&U, User, sizeof(U));
    if (!NT_SUCCESS(Status))
        return Status;
    if (!U.Length || U.Length > ALPC_MAX_NAME || (U.Length & 1))
        return STATUS_OBJECT_NAME_INVALID;
    Name->Buffer = ExAllocatePoolWithTag(U.Length, ALPC_TAG);
    if (!Name->Buffer)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (!NT_SUCCESS(Status = MmCopyFromUser(Name->Buffer, U.Buffer, U.Length))) {
        ExFreePoolWithTag(Name->Buffer, ALPC_TAG);
        return Status;
    }
    Name->Length = Name->MaximumLength = U.Length;
    return STATUS_SUCCESS;
}

NTSTATUS NtAlpcConnectPort(HANDLE *PortHandle, const UNICODE_STRING *UserName, const OBJECT_ATTRIBUTES *UserAttributes,
                           const ALPC_PORT_ATTRIBUTES *UserPortAttributes, ULONG Flags, PSID UserServerSid,
                           PORT_MESSAGE *ConnectionMessage, SIZE_T *BufferLength,
                           ALPC_MESSAGE_ATTRIBUTES *OutAttributes, ALPC_MESSAGE_ATTRIBUTES *InAttributes,
                           const LARGE_INTEGER *UserTimeout)
{
    NTSTATUS Status = MmProbeForWrite(PortHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Flags || UserAttributes || OutAttributes || InAttributes)
        return STATUS_INVALID_PARAMETER;          // not supported for connections
    ALPC_PORT_ATTRIBUTES Attr;
    if (!NT_SUCCESS(Status = CaptureAttributes(UserPortAttributes, &Attr)))
        return Status;
    uint8_t ServerSid[SECURITY_MAX_SID_SIZE];
    if (UserServerSid && !NT_SUCCESS(Status = SepCaptureSid(UserServerSid, ServerSid)))
        return Status;
    LARGE_INTEGER TimeoutValue;
    const LARGE_INTEGER *Timeout;
    if (!NT_SUCCESS(Status = CaptureTimeout(UserTimeout, &TimeoutValue, &Timeout)))
        return Status;
    UNICODE_STRING Name;
    if (!NT_SUCCESS(Status = CaptureName(UserName, &Name)))
        return Status;
    ALPC_PORT *Server;
    Status = ObReferenceObjectByName(&Name, OBJ_CASE_INSENSITIVE, PORT_CONNECT, AlpcPortType, UserMode, NULL,
                                     (void **)&Server);
    ExFreePoolWithTag(Name.Buffer, ALPC_TAG);
    if (!NT_SUCCESS(Status))
        return Status;
    ALPC_MESSAGE *Request = NULL, *Reply = NULL;
    ALPC_PORT *ClientPort = NULL, *ServerPort = NULL;
    ALPC_CONNECTION *C = NULL;
    if (Server->Kind != AlpcConnectionPort) {
        Status = STATUS_OBJECT_TYPE_MISMATCH;
        goto Out;
    }
    if (UserServerSid && !RtlEqualSid(ServerSid, Server->ServerSid)) {
        Status = STATUS_SERVER_SID_MISMATCH;
        goto Out;
    }
    uint32_t MaxLength = (uint32_t)Attr.MaxMessageLength < Server->MaxMessageLength ? (uint32_t)Attr.MaxMessageLength
                                                                                   : Server->MaxMessageLength;
    if (ConnectionMessage) {
        if (!NT_SUCCESS(Status = CaptureMessage(ConnectionMessage, MaxLength, &Request)))
            goto Out;
    } else if (!(Request = AllocateMessage(0))) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto Out;
    }
    C = ExAllocatePoolWithTag(sizeof(*C), ALPC_TAG);
    if (!C) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto Out;
    }
    memset(C, 0, sizeof(*C));
    C->RefCount = 1;                            // the request's
    ObReferenceObject(Server);
    C->ConnectionPort = Server;
    C->Qos = Attr.SecurityQos;
    ETHREAD *Self = PsGetCurrentThread();
    C->Client = Self->Cid;
    if (C->Qos.ContextTrackingMode != SECURITY_DYNAMIC_TRACKING || C->Qos.EffectiveOnly ||
        C->Qos.ImpersonationLevel == SecurityAnonymous) {
        if (!NT_SUCCESS(Status = SeCreateClientSecurity(Self, &C->Qos, &C->Static)))
            goto Out;
    }
    if (!NT_SUCCESS(Status = CreatePortObject(AlpcClientPort, NULL, MaxLength, &ClientPort)) ||
        !NT_SUCCESS(Status = CreatePortObject(AlpcServerPort, NULL, MaxLength, &ServerPort)))
        goto Out;
    ReferenceConnection(C);
    ClientPort->Connection = C;
    ReferenceConnection(C);
    ServerPort->Connection = C;
    C->ClientPort = ClientPort;
    C->ServerPort = ServerPort;
    Request->Connection = C;
    C = NULL;                                   // the request holds it now
    Request->Header.Type = LPC_CONNECTION_REQUEST;
    Request->Header.ClientId = Self->Cid;
    Request->Header.MessageId = __atomic_add_fetch(&AlpcNextMessageId, 1, __ATOMIC_RELAXED) | 1;
    Request->HandleObject = ServerPort;         // handed to the server on acceptance
    ObReferenceObject(ServerPort);
    Status = SendAndWait(Server, Request, false, Timeout, &Reply);
    Request = NULL;
    if (Status != STATUS_SUCCESS)               // STATUS_TIMEOUT is not an error code
        goto Out;
    // Accepted: the client's end goes into the caller's handle table.
    HANDLE Handle;
    ObReferenceObject(ClientPort);              // ObInsertObject takes one over
    Status = ObInsertObject(ClientPort, PORT_ALL_ACCESS, KernelMode, &Handle);
    if (NT_SUCCESS(Status)) {
        Status = ExReturnHandle(PortHandle, Handle, Status);
        if (NT_SUCCESS(Status) && ConnectionMessage && Reply)
            Status = CopyOut(ConnectionMessage, BufferLength, &Reply->Header, Reply->Data);
    }
Out:
    if (Reply)
        FreeMessage(Reply);
    if (Request)
        FreeMessage(Request);
    if (C) {
        C->ClientPort = C->ServerPort = NULL;
        ReleaseConnection(C);
    }
    if (ServerPort)
        ObDereferenceObject(ServerPort);
    if (ClientPort)
        ObDereferenceObject(ClientPort);
    ObDereferenceObject(Server);
    return Status;
}

// Finds a received message (Pending) of Port's connection port by id. For
// a server communication port, only messages of its own connection.
// Lock held.
static ALPC_MESSAGE *FindPendingLocked(ALPC_PORT *Port, uint32_t Id, uint16_t Type)
{
    ALPC_PORT *Cp = Port->Kind == AlpcConnectionPort ? Port : Port->Connection->ConnectionPort;
    for (LIST_ENTRY *E = Cp->Pending.Flink; E != &Cp->Pending; E = E->Flink) {
        ALPC_MESSAGE *M = CONTAINING_RECORD(E, ALPC_MESSAGE, Entry);
        if (M->Header.MessageId == Id && M->Header.Type == Type &&
            (Port->Kind == AlpcConnectionPort || M->Connection == Port->Connection))
            return M;
    }
    return NULL;
}

NTSTATUS NtAlpcAcceptConnectPort(HANDLE *PortHandle, HANDLE ConnectionPortHandle, ULONG Flags,
                                 const OBJECT_ATTRIBUTES *UserAttributes, const ALPC_PORT_ATTRIBUTES *UserPortAttributes,
                                 void *PortContext, PORT_MESSAGE *ConnectionRequest,
                                 ALPC_MESSAGE_ATTRIBUTES *ConnectionMessageAttributes, BOOLEAN AcceptConnection)
{
    NTSTATUS Status = MmProbeForWrite(PortHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Flags || UserAttributes || ConnectionMessageAttributes || !ConnectionRequest)
        return STATUS_INVALID_PARAMETER;
    ALPC_PORT_ATTRIBUTES Attr;
    if (!NT_SUCCESS(Status = CaptureAttributes(UserPortAttributes, &Attr)))
        return Status;
    HANDLE None = NULL;
    if (!NT_SUCCESS(Status = MmCopyToUser(PortHandle, &None, sizeof(None))))
        return Status;
    ALPC_PORT *Port;
    if (!NT_SUCCESS(Status = ReferencePort(ConnectionPortHandle, &Port)))
        return Status;
    ALPC_MESSAGE *Reply = NULL;
    if (Port->Kind != AlpcConnectionPort) {
        Status = STATUS_INVALID_PORT_HANDLE;
        goto Out;
    }
    if (!NT_SUCCESS(Status = CaptureMessage(ConnectionRequest, Port->MaxMessageLength, &Reply)))
        goto Out;
    Reply->Header.Type = LPC_REPLY;
    // Take the request off the pending list.
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    ALPC_MESSAGE *M = FindPendingLocked(Port, Reply->Header.MessageId, LPC_CONNECTION_REQUEST);
    if (M) {
        RemoveEntryList(&M->Entry);
        M->Owners &= ~ALPC_OWNER_LIST;
        M->Owners |= ALPC_OWNER_SENDER << 4;    // ours until it is completed below
    }
    KeReleaseSpinLock(&AlpcLock, Old);
    if (!M) {
        Status = STATUS_REPLY_MESSAGE_MISMATCH;
        goto Out;
    }
    ALPC_CONNECTION *C = M->Connection;
    ALPC_PORT *ServerPort = M->HandleObject;
    NTSTATUS Completion = STATUS_PORT_CONNECTION_REFUSED;
    if (AcceptConnection) {
        HANDLE Handle;
        ObReferenceObject(ServerPort);          // ObInsertObject takes one over
        Status = ObInsertObject(ServerPort, PORT_ALL_ACCESS, KernelMode, &Handle);
        if (NT_SUCCESS(Status))
            Status = ExReturnHandle(PortHandle, Handle, Status);
        if (NT_SUCCESS(Status))
            Completion = STATUS_SUCCESS;
    } else {
        Status = STATUS_SUCCESS;
    }
    KeAcquireSpinLock(&AlpcLock, &Old);
    if (Completion == STATUS_SUCCESS && !C->Disconnected && !Port->Closed) {
        C->Accepted = true;
        C->PortContext = PortContext;
        InsertTailList(&Port->Connections, &C->Entry);
    } else if (Completion == STATUS_SUCCESS) {
        Completion = STATUS_PORT_DISCONNECTED;
    }
    if (M->Owners & ALPC_OWNER_SENDER) {
        Reply->Header.ClientId = PsGetCurrentThread()->Cid;
        CompleteLocked(M, Completion, Completion == STATUS_SUCCESS ? Reply : NULL);
        if (Completion == STATUS_SUCCESS)
            Reply = NULL;
    }
    ALPC_MESSAGE *Free = DropOwnerLocked(M, ALPC_OWNER_SENDER << 4);
    KeReleaseSpinLock(&AlpcLock, Old);
    if (Free)
        FreeMessage(Free);
Out:
    if (Reply)
        FreeMessage(Reply);
    ObDereferenceObject(Port);
    return Status;
}

// Takes the next message off Port's queue: requests and connection
// requests move to the pending list; *Copy receives a copy to hand out.
static NTSTATUS Receive(ALPC_PORT *Port, bool Alertable, const LARGE_INTEGER *Timeout, ALPC_MESSAGE *Copy,
                        void **HandleObject, ACCESS_MASK *HandleAccess)
{
    for (;;) {
        ALPC_MESSAGE *Free = NULL;
        bool Got = false;
        KIRQL Old;
        KeAcquireSpinLock(&AlpcLock, &Old);
        if (Port->Closed || (Port->Kind != AlpcConnectionPort && Port->Connection->Disconnected &&
                             IsListEmpty(&Port->Queue))) {
            KeReleaseSpinLock(&AlpcLock, Old);
            return STATUS_PORT_DISCONNECTED;
        }
        if (!IsListEmpty(&Port->Queue)) {
            ALPC_MESSAGE *M = CONTAINING_RECORD(RemoveHeadList(&Port->Queue), ALPC_MESSAGE, Entry);
            Port->QueueCount--;
            Copy->Header = M->Header;
            memcpy(Copy->Data, M->Data, M->Header.DataLength);
            if (M->Header.Type == LPC_REQUEST || M->Header.Type == LPC_CONNECTION_REQUEST) {
                InsertTailList(&Port->Pending, &M->Entry);
                // Only a connection request's server port, which goes with
                // the acceptance, stays on the message.
            } else {
                *HandleObject = M->HandleObject;
                *HandleAccess = M->HandleAccess;
                M->HandleObject = NULL;
                Free = DropOwnerLocked(M, ALPC_OWNER_LIST);
            }
            if (!IsListEmpty(&Port->Queue))
                KeSetEvent(&Port->QueueEvent, 0, false);
            Got = true;
        }
        KeReleaseSpinLock(&AlpcLock, Old);
        if (Free)
            FreeMessage(Free);
        if (Got)
            return STATUS_SUCCESS;
        NTSTATUS Wait = WaitFor(&Port->QueueEvent, Alertable, Timeout);
        if (Wait != STATUS_WAIT_0)
            return Wait;
    }
}

// A received request the caller had no room for goes back to the head of
// the queue, so that it is received again with a larger buffer.
static void Requeue(ALPC_PORT *Port, const PORT_MESSAGE *Header)
{
    if (Header->Type != LPC_REQUEST && Header->Type != LPC_CONNECTION_REQUEST)
        return;
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    ALPC_MESSAGE *M = FindPendingLocked(Port, Header->MessageId, Header->Type);
    if (M) {
        RemoveEntryList(&M->Entry);
        InsertHeadList(&Port->Queue, &M->Entry);
        Port->QueueCount++;
        KeSetEvent(&Port->QueueEvent, 0, false);
    }
    KeReleaseSpinLock(&AlpcLock, Old);
}

NTSTATUS NtAlpcSendWaitReceivePort(HANDLE PortHandle, ULONG Flags, PORT_MESSAGE *SendMessage,
                                   ALPC_MESSAGE_ATTRIBUTES *SendAttributes, PORT_MESSAGE *ReceiveMessage,
                                   SIZE_T *BufferLength, ALPC_MESSAGE_ATTRIBUTES *ReceiveAttributes,
                                   const LARGE_INTEGER *UserTimeout)
{
    if (Flags & ~(ALPC_MSGFLG_RELEASE_MESSAGE | ALPC_MSGFLG_SYNC_REQUEST | ALPC_MSGFLG_WAIT_ALERTABLE))
        return STATUS_INVALID_PARAMETER;
    bool Sync = Flags & ALPC_MSGFLG_SYNC_REQUEST;
    bool Alertable = Flags & ALPC_MSGFLG_WAIT_ALERTABLE;
    if (!SendMessage && !ReceiveMessage)
        return STATUS_INVALID_PARAMETER;
    if (Sync && (!SendMessage || !ReceiveMessage))
        return STATUS_INVALID_PARAMETER;
    LARGE_INTEGER TimeoutValue;
    const LARGE_INTEGER *Timeout;
    NTSTATUS Status = CaptureTimeout(UserTimeout, &TimeoutValue, &Timeout);
    if (!NT_SUCCESS(Status))
        return Status;
    bool WantsHandle;
    if (ReceiveMessage && !NT_SUCCESS(Status = ProbeReceiveAttributes(ReceiveAttributes, &WantsHandle)))
        return Status;
    ALPC_PORT *Port;
    if (!NT_SUCCESS(Status = ReferencePort(PortHandle, &Port)))
        return Status;
    ALPC_MESSAGE *Out = NULL, *Reply = NULL, *Copy = NULL;
    void *Handle = NULL;
    ACCESS_MASK HandleAccess = 0;

    if (SendMessage) {
        if (!NT_SUCCESS(Status = CaptureMessage(SendMessage, Port->MaxMessageLength, &Out)))
            goto Done;
        if (!NT_SUCCESS(Status = CaptureSendHandle(SendAttributes, &Out->HandleObject, &Out->HandleAccess)))
            goto Done;
        ETHREAD *Self = PsGetCurrentThread();
        Out->Header.ClientId = Self->Cid;
        if (Port->Kind == AlpcClientPort) {
            // A request (waits for its reply) or a datagram, to the server.
            ALPC_CONNECTION *C = Port->Connection;
            ReferenceConnection(C);
            Out->Connection = C;
            Out->Header.MessageId = __atomic_add_fetch(&AlpcNextMessageId, 1, __ATOMIC_RELAXED) | 1;
            ALPC_PORT *Server = C->ConnectionPort;
            if (Sync) {
                Out->Header.Type = LPC_REQUEST;
                Status = SendAndWait(Server, Out, Alertable, Timeout, &Reply);
                Out = NULL;
                if (Status != STATUS_SUCCESS || !Reply)  // timeouts and alerts are success codes
                    goto Done;
                Handle = Reply->HandleObject;
                HandleAccess = Reply->HandleAccess;
                Reply->HandleObject = NULL;
                Status = CopyOut(ReceiveMessage, BufferLength, &Reply->Header, Reply->Data);
                if (NT_SUCCESS(Status))
                    Status = DeliverHandle(ReceiveAttributes, WantsHandle, &Handle, HandleAccess);
                goto Done;
            }
            Out->Header.Type = LPC_DATAGRAM;
            KIRQL Old;
            KeAcquireSpinLock(&AlpcLock, &Old);
            if (C->Disconnected || Server->Closed)
                Status = STATUS_PORT_DISCONNECTED;
            else if (Server->QueueCount >= ALPC_MAX_QUEUE)
                Status = STATUS_INSUFFICIENT_RESOURCES;
            else {
                EnqueueLocked(Server, Out);
                Out = NULL;
            }
            KeReleaseSpinLock(&AlpcLock, Old);
            if (!NT_SUCCESS(Status))
                goto Done;
        } else {
            // Server side: a reply to a received request.
            if (Sync) {
                Status = STATUS_INVALID_PARAMETER;
                goto Done;
            }
            Out->Header.Type = LPC_REPLY;
            KIRQL Old;
            KeAcquireSpinLock(&AlpcLock, &Old);
            ALPC_MESSAGE *M = FindPendingLocked(Port, Out->Header.MessageId, LPC_REQUEST);
            ALPC_MESSAGE *Free = NULL;
            if (!M) {
                Status = STATUS_REPLY_MESSAGE_MISMATCH;
            } else {
                RemoveEntryList(&M->Entry);
                if (M->Owners & ALPC_OWNER_SENDER) {
                    CompleteLocked(M, STATUS_SUCCESS, Out);
                    Out = NULL;
                }
                Free = DropOwnerLocked(M, ALPC_OWNER_LIST);
            }
            KeReleaseSpinLock(&AlpcLock, Old);
            if (Free)
                FreeMessage(Free);
            if (!NT_SUCCESS(Status))
                goto Done;
        }
    }

    if (ReceiveMessage) {
        if (Port->Kind != AlpcConnectionPort) {
            Status = STATUS_INVALID_PARAMETER;      // servers receive on their connection port
            goto Done;
        }
        Copy = AllocateMessage(Port->MaxMessageLength - sizeof(PORT_MESSAGE));
        if (!Copy) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto Done;
        }
        if ((Status = Receive(Port, Alertable, Timeout, Copy, &Handle, &HandleAccess)) != STATUS_SUCCESS)
            goto Done;                          // timeouts and alerts are success codes
        Status = CopyOut(ReceiveMessage, BufferLength, &Copy->Header, Copy->Data);
        if (Status == STATUS_BUFFER_TOO_SMALL)
            Requeue(Port, &Copy->Header);       // a datagram that does not fit is lost
        if (NT_SUCCESS(Status))
            Status = DeliverHandle(ReceiveAttributes, WantsHandle, &Handle, HandleAccess);
    }
Done:
    if (Handle)
        ObDereferenceObject(Handle);
    if (Copy)
        FreeMessage(Copy);
    if (Reply)
        FreeMessage(Reply);
    if (Out)
        FreeMessage(Out);
    ObDereferenceObject(Port);
    return Status;
}

NTSTATUS AlpcReferenceRequestSender(HANDLE PortHandle, void *Message, ETHREAD **Sender)
{
    *Sender = NULL;
    PORT_MESSAGE H;
    NTSTATUS Status = MmCopyFromUser(&H, Message, sizeof(H));
    if (!NT_SUCCESS(Status))
        return Status;
    ALPC_PORT *Port;
    if (!NT_SUCCESS(Status = ReferencePort(PortHandle, &Port)))
        return Status;
    if (Port->Kind == AlpcClientPort) {
        ObDereferenceObject(Port);
        return STATUS_INVALID_PORT_HANDLE;
    }
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    ALPC_MESSAGE *M = FindPendingLocked(Port, H.MessageId, LPC_REQUEST);
    if (M && (M->Owners & ALPC_OWNER_SENDER) && !M->Connection->Disconnected) {
        *Sender = M->Sender;
        ObReferenceObject(*Sender);
    }
    KeReleaseSpinLock(&AlpcLock, Old);
    ObDereferenceObject(Port);
    return *Sender ? STATUS_SUCCESS : STATUS_REPLY_MESSAGE_MISMATCH;
}

NTSTATUS NtAlpcImpersonateClientOfPort(HANDLE PortHandle, PORT_MESSAGE *Message, void *Flags)
{
    if (Flags)
        return STATUS_INVALID_PARAMETER;
    PORT_MESSAGE H;
    NTSTATUS Status = MmCopyFromUser(&H, Message, sizeof(H));
    if (!NT_SUCCESS(Status))
        return Status;
    ALPC_PORT *Port;
    if (!NT_SUCCESS(Status = ReferencePort(PortHandle, &Port)))
        return Status;
    if (Port->Kind == AlpcClientPort) {
        ObDereferenceObject(Port);
        return STATUS_INVALID_PORT_HANDLE;
    }
    // The request must still wait for its reply: then its sender is alive
    // and is the thread whose identity is used.
    ALPC_CONNECTION *C = NULL;
    ETHREAD *Sender = NULL;
    KIRQL Old;
    KeAcquireSpinLock(&AlpcLock, &Old);
    ALPC_MESSAGE *M = FindPendingLocked(Port, H.MessageId, LPC_REQUEST);
    if (M && (M->Owners & ALPC_OWNER_SENDER) && !M->Connection->Disconnected) {
        C = M->Connection;
        ReferenceConnection(C);
        Sender = M->Sender;
        ObReferenceObject(Sender);
    }
    KeReleaseSpinLock(&AlpcLock, Old);
    ObDereferenceObject(Port);
    if (!C)
        return STATUS_REPLY_MESSAGE_MISMATCH;
    if (C->Static.Token || C->Static.Dynamic) {
        Status = SeImpersonateClientEx(&C->Static, PsGetCurrentThread(), UserMode);
    } else {
        SE_CLIENT_CONTEXT Dynamic = { C->Qos.ImpersonationLevel, true, false, Sender, NULL };
        Status = SeImpersonateClientEx(&Dynamic, PsGetCurrentThread(), UserMode);
    }
    ObDereferenceObject(Sender);
    ReleaseConnection(C);
    return Status;
}

NTSTATUS NtAlpcDisconnectPort(HANDLE PortHandle, ULONG Flags)
{
    if (Flags)
        return STATUS_INVALID_PARAMETER;
    ALPC_PORT *Port;
    NTSTATUS Status = ReferencePort(PortHandle, &Port);
    if (!NT_SUCCESS(Status))
        return Status;
    if (Port->Kind == AlpcConnectionPort)
        ClosePort(Port);
    else
        Disconnect(Port->Connection, Port->Kind == AlpcClientPort);
    ObDereferenceObject(Port);
    return STATUS_SUCCESS;
}
