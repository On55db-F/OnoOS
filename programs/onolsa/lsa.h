// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The local security authority (LSA), its own process (ONOLSA.EXE): it
// knows a small table of accounts, checks their passwords against the
// credential store (credstore.c), starts logon sessions and issues the
// tokens for them. Clients reach it through a port (lsaproto.h, lsasrv.c).
//
// Model, from the Microsoft Learn documentation of LsaLogonUser, LogonUser,
// "Logon Sessions", "Access Tokens", "How User Account Control works" and
// "Well-known SIDs":
//   - an interactive logon makes a new logon session and a primary token
//     for it; an administrator gets a limited (LUA) token, linked to the
//     full one, as with User Account Control;
//   - a service logon of LocalService or NetworkService uses that account's
//     well-known logon session and needs no secret;
//   - every token carries a fresh logon SID (S-1-5-5-X-Y).

#ifndef ONOLSA_LSA_H
#define ONOLSA_LSA_H

#include "lsaproto.h"

typedef struct {
    LUID LogonId;                 // the logon session of Token
    HANDLE Token;                 // primary token (the limited one for an administrator)
    bool OwnsSession;             // made by this logon: ended by LsaLogoff
} LSA_LOGON_RESULT;

// Adds a local account S-1-5-21-0-0-0-Rid (Rid >= 1000) with a password
// (an account without one can never log on interactively).
NTSTATUS LsaAddAccount(const char *Name, uint32_t Rid, LSA_ACCOUNT_KIND Kind, const void *Secret,
                       size_t SecretLength);

// Logs on Account. Every failure to prove the identity, unknown account
// included, is STATUS_LOGON_FAILURE (no account enumeration). Result is
// zeroed on failure.
NTSTATUS LsaLogonUser(const char *Account, LSA_LOGON_TYPE Type, const void *Secret, size_t SecretLength,
                      LSA_LOGON_RESULT *Result);

// Ends a session a logon made (it goes away with its last token).
NTSTATUS LsaLogoff(LUID LogonId);

// Changes Account's password. Current == NULL (trusted callers only):
// reset, with new keys.
NTSTATUS LsaSetPassword(const char *Account, const void *Current, size_t CurrentLength, const void *New,
                        size_t NewLength);

// A copy of the full token of LogonId, a session an administrator's
// interactive logon made (User Account Control, after the person agreed).
NTSTATUS LsaElevatedToken(LUID LogonId, HANDLE *Token);

// Asks the person at the console about Request (pending on Port), with
// SeTcbPrivilege enabled for the call (NtSecurePrompt).
NTSTATUS LsaSecurePrompt(HANDLE Port, PORT_MESSAGE *Request, ONO_SECURE_PROMPT *Prompt);

// Self-tests only: Step 1 fails a logon once its session exists, step 2
// once its tokens exist, 0 stops. Returns the session last abandoned.
void LsapInjectFault(int Step, LUID *AbandonedSession);

#endif
