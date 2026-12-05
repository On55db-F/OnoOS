// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The LSA's port protocol: one fixed-size message per call, request and
// reply (docs/SECURITY.md "Logon service (LSA)"). Shared by the LSA
// (onolsa) and its clients (onoinit's lsaclient.c).
//
// Every call is a synchronous request on \RPC Control\OnoLsa, a port the
// LSA creates as SYSTEM; clients connect with RequiredServerSid = S-1-5-18
// so that nothing else can pose as the LSA. The LSA identifies the caller
// by impersonating it (identification level is enough) and decides from
// its token:
//   - adding accounts, logging users on, logging off and the self-test hook
//     need SeTcbPrivilege (held, not necessarily enabled);
//   - changing a password needs the current one, or SeTcbPrivilege (a
//     reset, which replaces the account's keys);
//   - elevation (User Account Control) needs the person at the console:
//     the kernel's secure prompt (NtSecurePrompt) asks them to consent
//     (an administrator's limited token) or to type an administrator's
//     name and password (anyone else). Restricted, AppContainer and
//     below-medium callers are refused without asking.
// A logon's or an elevation's token comes back as a handle attribute of
// the reply.

#ifndef ONOLSA_PROTO_H
#define ONOLSA_PROTO_H

#include <onoos/ntapi.h>

#define LSA_PORT_NAME u"\\RPC Control\\OnoLsa"

#define LSA_MAX_ACCOUNT_NAME 32   // characters, without the terminator
#define LSA_MAX_SECRET       256  // bytes of a password
#define LSA_MAX_ACCOUNTS     16

typedef enum {
    LsaLogonInteractive = 2,      // LOGON32_LOGON_INTERACTIVE
    LsaLogonService = 5,          // LOGON32_LOGON_SERVICE
} LSA_LOGON_TYPE;

typedef enum {
    LsaAccountUser,               // member of Users, medium integrity
    LsaAccountAdministrator,      // also Administrators: limited token linked to a full one
} LSA_ACCOUNT_KIND;

typedef enum {
    LsaCallAddAccount = 1,        // Account, Kind, Rid, Secret
    LsaCallLogonUser,             // Account, Kind = type, Secret -> LogonId, Flags, token handle
    LsaCallLogoff,                // LogonId
    LsaCallSetPassword,           // Account, Secret = current (empty: reset), NewSecret
    LsaCallInjectFault,           // Flags = step; reply LogonId = session last abandoned
    LsaCallElevate,               // Flags = prompt timeout in ms (0: default) -> Kind = how it was
                                  // asked (LSA_ELEVATE_*), Flags = prompt answer, full token handle
} LSA_CALL;

#define LSA_ELEVATE_CONSENT     1 // ONO_PROMPT_CONSENT: an administrator's limited token
#define LSA_ELEVATE_CREDENTIALS 2 // ONO_PROMPT_CREDENTIALS: someone else, an administrator typed their password

#define LSA_LOGON_OWNS_SESSION 1u // the logon made its session (ended by logoff)

typedef struct {
    PORT_MESSAGE Header;
    uint32_t Call;                // LSA_CALL
    NTSTATUS Status;              // reply
    char Account[LSA_MAX_ACCOUNT_NAME + 1];
    uint8_t Pad[3];
    uint32_t Kind;
    uint32_t Rid;
    uint32_t SecretLength;
    uint32_t NewSecretLength;
    uint8_t Secret[LSA_MAX_SECRET];
    uint8_t NewSecret[LSA_MAX_SECRET];
    LUID LogonId;
    uint32_t Flags;
    uint32_t Reserved;
} LSA_API_MESSAGE;

#define LSA_API_DATA_LENGTH (sizeof(LSA_API_MESSAGE) - sizeof(PORT_MESSAGE))

#endif
