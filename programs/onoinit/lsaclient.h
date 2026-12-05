// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Calls to the LSA process through its port (programs/onolsa/lsaproto.h).

#ifndef ONOINIT_LSACLIENT_H
#define ONOINIT_LSACLIENT_H

#include "lsaproto.h"

typedef struct {
    LUID LogonId;                 // the logon session of Token
    HANDLE Token;                 // primary token (the limited one for an administrator)
    bool OwnsSession;             // made by this logon: ended by LsaLogoff
} LSA_LOGON_RESULT;

// Connects to the LSA (waits up to 10 s for it to start). Only the SYSTEM
// account may serve the port.
NTSTATUS LsaConnect(HANDLE *Port);
NTSTATUS LsaAddAccount(HANDLE Port, const char *Name, uint32_t Rid, LSA_ACCOUNT_KIND Kind, const char *Password);
NTSTATUS LsaLogonUser(HANDLE Port, const char *Account, LSA_LOGON_TYPE Type, const void *Secret,
                      size_t SecretLength, LSA_LOGON_RESULT *Result);
// Closes the token handle and ends the session if the logon made it.
NTSTATUS LsaLogoff(HANDLE Port, LSA_LOGON_RESULT *Result);
// Current == NULL: reset (trusted callers).
NTSTATUS LsaSetPassword(HANDLE Port, const char *Account, const char *Current, const char *New);
NTSTATUS LsaInjectFault(HANDLE Port, int Step, LUID *AbandonedSession);
// User Account Control: asks the LSA for a full administrator token, which
// it gives only once the person at the console agreed (STATUS_CANCELLED
// otherwise). *How = LSA_ELEVATE_*, *Answer = ONO_PROMPT_* (0: no prompt).
NTSTATUS LsaElevate(HANDLE Port, uint32_t TimeoutMs, uint32_t *How, uint32_t *Answer, HANDLE *Token);

#endif
