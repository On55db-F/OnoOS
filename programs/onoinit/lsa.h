// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// A minimal local security authority (LSA), in user mode: it knows a small
// table of accounts, starts logon sessions and issues the tokens for them.
// It runs inside onoinit for now (single-threaded) and will move to its own
// process once there is a way to call it (LPC/ALPC).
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
//
// Checking a secret is not done here: a credential verifier is installed by
// the code that owns the credential store (LsaSetCredentialVerifier). With
// none installed, every interactive logon fails.

#ifndef ONOINIT_LSA_H
#define ONOINIT_LSA_H

#include <onoos/ntapi.h>

typedef enum {
    LsaLogonInteractive = 2,      // LOGON32_LOGON_INTERACTIVE
    LsaLogonService = 5,          // LOGON32_LOGON_SERVICE
} LSA_LOGON_TYPE;

typedef enum {
    LsaAccountUser,               // member of Users, medium integrity
    LsaAccountAdministrator,      // also Administrators: limited token linked to a full one
} LSA_ACCOUNT_KIND;

#define LSA_MAX_ACCOUNT_NAME 32   // characters, without the terminator
#define LSA_MAX_SECRET       1024 // bytes
#define LSA_MAX_ACCOUNTS     16

// Returns STATUS_SUCCESS if Secret proves the identity of the account.
typedef NTSTATUS LSA_VERIFY_CREDENTIALS(const char *Account, uint32_t Rid, const void *Secret, size_t SecretLength);

typedef struct {
    LUID LogonId;                 // the logon session of Token
    HANDLE Token;                 // primary token (the limited one for an administrator)
    bool OwnsSession;             // made by this logon: ended by LsaLogoff
} LSA_LOGON_RESULT;

void LsaSetCredentialVerifier(LSA_VERIFY_CREDENTIALS *Verifier);

// Adds a local account S-1-5-21-0-0-0-Rid (Rid >= 1000).
NTSTATUS LsaAddAccount(const char *Name, uint32_t Rid, LSA_ACCOUNT_KIND Kind);

// Logs on Account. Every failure to prove the identity, unknown account
// included, is STATUS_LOGON_FAILURE (no account enumeration). Result is
// zeroed on failure.
NTSTATUS LsaLogonUser(const char *Account, LSA_LOGON_TYPE Type, const void *Secret, size_t SecretLength,
                      LSA_LOGON_RESULT *Result);

// Closes the token handle and ends the session if the logon made it (it
// goes away with its last token).
NTSTATUS LsaLogoff(LSA_LOGON_RESULT *Result);

// Self-tests only: Step 1 fails a logon once its session exists, step 2
// once its tokens exist, 0 stops. Returns the session last abandoned.
void LsapInjectFault(int Step, LUID *AbandonedSession);

#endif
