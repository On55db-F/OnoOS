// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Ports (lpc/alpc.c): kernel-internal entry points. The services and
// structures are in include/onoos/ntlpcapi.h.

#ifndef ONOOS_ALPC_H
#define ONOOS_ALPC_H

struct ETHREAD;

// Creates the "ALPC Port" object type (phase 1, after the object manager).
void AlpcInitSystem(void);
// A thread that dies while waiting for a reply abandons its request
// (called by PspExitThread).
void AlpcRundownThread(struct ETHREAD *Thread);
// The thread that sent Message (a request still waiting for its reply on
// the server port PortHandle), referenced. Message is in user memory.
NTSTATUS AlpcReferenceRequestSender(HANDLE PortHandle, void *Message, struct ETHREAD **Sender);

#endif
