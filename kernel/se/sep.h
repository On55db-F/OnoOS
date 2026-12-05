// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Helpers shared by the security system services (se/*svc.c).

#ifndef ONOOS_SEP_H
#define ONOOS_SEP_H

#include <onoos/se.h>
#include <onoos/ex.h>
#include <onoos/mm.h>
#include <onoos/ps.h>

#define SVC_TAG        POOL_TAG('S', 'e', 'S', 'v')
#define MAX_INFO_BYTES (64u << 10)
#define MAX_PRIVILEGES 64u
#define MAX_GROUPS     256u

// Writes Handle to the caller; closes it if that fails.
NTSTATUS SepReturnHandle(HANDLE *UserHandle, HANDLE Handle);
// A token from a user handle, with Access.
NTSTATUS SepReferenceToken(HANDLE Handle, ACCESS_MASK Access, TOKEN **Token);
// Copies a SID from user memory (at most SECURITY_MAX_SID_SIZE bytes).
NTSTATUS SepCaptureSid(const void *User, uint8_t Buffer[SECURITY_MAX_SID_SIZE]);
// Copies an ACL from user memory into pool (free with SVC_TAG).
NTSTATUS SepCaptureAcl(const void *User, ACL **Acl);

// A captured TOKEN_GROUPS: entries and SIDs in one pool block (SVC_TAG).
typedef struct {
    uint32_t Count;
    SID_AND_ATTRIBUTES *Entries;    // kernel pointers to the copied SIDs
    void *Block;
} SEP_CAPTURED_GROUPS;
// Copies a user TOKEN_GROUPS (NULL allowed when Optional: Count 0). At most
// MAX_GROUPS entries.
NTSTATUS SepCaptureGroups(const TOKEN_GROUPS *User, bool Optional, SEP_CAPTURED_GROUPS *Groups);
void SepReleaseGroups(SEP_CAPTURED_GROUPS *Groups);

// A captured TOKEN_PRIVILEGES (pool, SVC_TAG), at most Max entries.
NTSTATUS SepCapturePrivileges(const TOKEN_PRIVILEGES *User, uint32_t Max, uint32_t *Count,
                              LUID_AND_ATTRIBUTES **Privileges);

#endif
