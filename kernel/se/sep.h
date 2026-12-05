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

// --- Security attributes (claims) and conditional ACEs ---------------------------

// A token's security attributes: one immutable pool block, shared by the
// tokens copied from one another (reference counted). Offsets are from the
// start of the block. Values: 8 bytes each at ValuesOffset; integers inline
// (little endian), strings / SIDs / octet strings as {u32 offset, u32 length}.
typedef struct {
    uint32_t NameOffset, NameBytes;     // UTF-16LE, no terminator
    uint16_t Type;                      // CLAIM_SECURITY_ATTRIBUTE_TYPE_*
    uint16_t Reserved;
    uint32_t Flags;                     // CLAIM_SECURITY_ATTRIBUTE_*
    uint32_t ValueCount;
    uint32_t ValuesOffset;
} SEP_CLAIM;

typedef struct SEP_CLAIMS {
    volatile int64_t RefCount;
    uint32_t Size;                      // bytes of the whole block
    uint32_t Count;
    SEP_CLAIM Claims[];
} SEP_CLAIMS;

#define SEP_MAX_CLAIMS        64u
#define SEP_MAX_CLAIM_VALUES  64u
#define SEP_MAX_CLAIM_NAME    256u      // UTF-16 code units
#define SEP_MAX_CLAIM_STRING  1024u     // UTF-16 code units
#define SEP_MAX_CLAIM_OCTETS  4096u
#define SEP_MAX_CLAIMS_BLOCK  (64u << 10)

void SepReferenceClaims(SEP_CLAIMS *Claims);
void SepReleaseClaims(SEP_CLAIMS *Claims);
// Builds a claims block from a CLAIM_SECURITY_ATTRIBUTES_INFORMATION in user
// (Mode == UserMode, every pointer read with MmCopyFromUser) or kernel
// memory. AttributeCount 0 gives *Claims == NULL.
NTSTATUS SepCaptureClaims(const CLAIM_SECURITY_ATTRIBUTES_INFORMATION *Info, KPROCESSOR_MODE Mode,
                          SEP_CLAIMS **Claims);
// Replaces the token's security attributes (takes over the reference).
void SepSetTokenClaims(TOKEN *Token, SEP_CLAIMS *Claims);

typedef enum { SEP_COND_FALSE = 0, SEP_COND_TRUE = 1, SEP_COND_UNKNOWN = 2 } SEP_COND;

// What a conditional expression can see (token lock held by the caller).
typedef struct {
    TOKEN *Token;
    const SEP_CLAIMS *Claims;           // the token's attributes, or NULL
    const ACL *Sacl;                    // the object's SACL (resource attributes), or NULL
    int Pass;                           // access.c pass (user/groups, restricting SIDs, AppContainer)
    bool Deny;                          // evaluating a deny ACE
} SEP_COND_ENV;

// Evaluates the application data of a callback ACE: TRUE, FALSE, or UNKNOWN
// (also for opaque data and malformed expressions). No allocation.
SEP_COND SepEvaluateCondition(const uint8_t *Data, uint32_t Length, const SEP_COND_ENV *Env);
// access.c: does the token hold Sid in this pass (deny: deny-only groups too)?
bool SepSidInTokenPass(TOKEN *Token, PSID Sid, bool Deny, int Pass);

#endif
