// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Local procedure calls through ports (kernel/lpc/alpc.c, docs/SECURITY.md
// "Ports (ALPC)").
//
// The model follows the public descriptions of NT's (advanced) local
// procedure call facility (Windows Internals, "Advanced Local Procedure
// Call"): a server creates a named connection port; a client connects to
// it and gets a communication port; the server accepts and gets its own
// end. Requests and their replies are matched by message id, the kernel
// fills in who sent a message (process and thread ids), and the server may
// impersonate the client at the level the client allowed in its
// SECURITY_QUALITY_OF_SERVICE.
//
// The structures below are OnoOS's own definitions. The service numbers
// are private, as for every OnoOS service: call the ntdll exports.
// Only what OnoOS implements is defined: no views (shared sections), no
// completion lists, and the handle attribute is the only message attribute.

#ifndef ONOOS_NTLPCAPI_H
#define ONOOS_NTLPCAPI_H

#include <onoos/ntdef.h>
#include <onoos/ntseapi.h>

#ifndef NTSYSAPI
#define NTSYSAPI
#endif

// Every message starts with this header (40 bytes); the data follows it.
typedef struct {
    uint16_t DataLength;          // bytes after the header
    uint16_t TotalLength;         // sizeof(PORT_MESSAGE) + DataLength
    uint16_t Type;                // LPC_* (set by the kernel)
    uint16_t DataInfoOffset;      // must be 0
    CLIENT_ID ClientId;           // sender (set by the kernel)
    uint32_t MessageId;           // set by the kernel; a reply names its request's
    uint32_t Reserved;            // must be 0
    uint64_t CallbackId;          // must be 0
} PORT_MESSAGE;

_Static_assert(sizeof(PORT_MESSAGE) == 40, "PORT_MESSAGE layout");

// Message types.
#define LPC_REQUEST            1
#define LPC_REPLY              2
#define LPC_DATAGRAM           3
#define LPC_PORT_CLOSED        5   // to the server: a client closed its port; the data is
                                   // the PortContext given at acceptance (8 bytes)
#define LPC_CONNECTION_REQUEST 10

// Largest message, header included. A port may ask for less.
#define ALPC_MAX_MESSAGE_LENGTH 4096u

typedef struct {
    uint32_t Flags;                           // must be 0
    SECURITY_QUALITY_OF_SERVICE SecurityQos;  // client: what the server may do with its identity
    uint64_t MaxMessageLength;                // 0: ALPC_MAX_MESSAGE_LENGTH
    uint64_t Reserved[6];                     // must be 0
} ALPC_PORT_ATTRIBUTES;

_Static_assert(sizeof(ALPC_PORT_ATTRIBUTES) == 72, "ALPC_PORT_ATTRIBUTES layout");

// Message attributes: the header, then the attribute structures. OnoOS has
// one: a handle passed with the message. The kernel duplicates it into the
// receiver (ALPC_MESSAGE_HANDLE_ATTRIBUTE in ValidAttributes).
#define ALPC_MESSAGE_HANDLE_ATTRIBUTE 0x10000000u

typedef struct {
    uint32_t AllocatedAttributes;   // what follows (only ALPC_MESSAGE_HANDLE_ATTRIBUTE)
    uint32_t ValidAttributes;       // send: what to use; receive: what the kernel filled in
} ALPC_MESSAGE_ATTRIBUTES;

#define ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS 0x10000u

typedef struct {
    uint32_t Flags;                 // ALPC_HANDLEFLG_*
    uint32_t Reserved;
    HANDLE Handle;
    uint32_t ObjectType;            // must be 0
    ACCESS_MASK DesiredAccess;      // receive: the access the new handle has
} ALPC_HANDLE_ATTR;

typedef struct {
    ALPC_MESSAGE_ATTRIBUTES Header;
    ALPC_HANDLE_ATTR Handle;
} ALPC_MESSAGE_HANDLE_ATTRIBUTES;

// NtAlpcSendWaitReceivePort flags.
#define ALPC_MSGFLG_RELEASE_MESSAGE 0x00010000u   // a reply that expects nothing back
#define ALPC_MSGFLG_SYNC_REQUEST    0x00020000u   // send a request and wait for its reply
#define ALPC_MSGFLG_WAIT_ALERTABLE  0x00200000u

// Port access rights.
#define PORT_CONNECT    0x0001u
#define PORT_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | PORT_CONNECT)

// Directory for named ports (writable by everyone at medium integrity).
#define ALPC_PORT_DIRECTORY u"\\RPC Control"

NTSYSAPI NTSTATUS NtAlpcCreatePort(HANDLE *PortHandle, const OBJECT_ATTRIBUTES *ObjectAttributes,
                                   const ALPC_PORT_ATTRIBUTES *PortAttributes);
// ConnectionMessage (optional): sent with the request; on success it holds
// what the server returned on acceptance. BufferLength: its size in bytes.
NTSYSAPI NTSTATUS NtAlpcConnectPort(HANDLE *PortHandle, const UNICODE_STRING *PortName,
                                    const OBJECT_ATTRIBUTES *ObjectAttributes,
                                    const ALPC_PORT_ATTRIBUTES *PortAttributes, ULONG Flags, PSID RequiredServerSid,
                                    PORT_MESSAGE *ConnectionMessage, SIZE_T *BufferLength,
                                    ALPC_MESSAGE_ATTRIBUTES *OutMessageAttributes,
                                    ALPC_MESSAGE_ATTRIBUTES *InMessageAttributes, const LARGE_INTEGER *Timeout);
// ConnectionRequest: the LPC_CONNECTION_REQUEST as received (its MessageId),
// with the data to return to the client. PortHandle is NULL on refusal.
NTSYSAPI NTSTATUS NtAlpcAcceptConnectPort(HANDLE *PortHandle, HANDLE ConnectionPortHandle, ULONG Flags,
                                          const OBJECT_ATTRIBUTES *ObjectAttributes,
                                          const ALPC_PORT_ATTRIBUTES *PortAttributes, void *PortContext,
                                          PORT_MESSAGE *ConnectionRequest,
                                          ALPC_MESSAGE_ATTRIBUTES *ConnectionMessageAttributes,
                                          BOOLEAN AcceptConnection);
NTSYSAPI NTSTATUS NtAlpcSendWaitReceivePort(HANDLE PortHandle, ULONG Flags, PORT_MESSAGE *SendMessage,
                                            ALPC_MESSAGE_ATTRIBUTES *SendMessageAttributes,
                                            PORT_MESSAGE *ReceiveMessage, SIZE_T *BufferLength,
                                            ALPC_MESSAGE_ATTRIBUTES *ReceiveMessageAttributes,
                                            const LARGE_INTEGER *Timeout);
// The server thread impersonates the client that sent Message (a request
// it has received and not replied to yet).
NTSYSAPI NTSTATUS NtAlpcImpersonateClientOfPort(HANDLE PortHandle, PORT_MESSAGE *Message, void *Flags);
NTSYSAPI NTSTATUS NtAlpcDisconnectPort(HANDLE PortHandle, ULONG Flags);

#endif
