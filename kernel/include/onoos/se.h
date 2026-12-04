// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Security reference monitor (Se): access tokens, privileges, security
// descriptors, the access check and the assignment of security to new
// objects.
//
// The model is the publicly documented NT one (Microsoft Learn "Access
// Control Model", "Access Tokens", "Security Descriptors", "How DACLs
// Control Access to an Object", "ACE Inheritance Rules", "Mandatory
// Integrity Control", "Privileges"; the book Windows Internals). The
// structures are OnoOS's own. See docs/SECURITY.md.
//
// Rules:
//   - Kernel-mode callers are trusted: checks are made for user-mode
//     requests (PreviousMode == UserMode) or when OBJ_FORCE_ACCESS_CHECK
//     is given.
//   - Security descriptors kept by the kernel are self-relative blocks from
//     pool with a reference count (SeReferenceSecurityDescriptor /
//     SeReleaseSecurityDescriptor). They are never changed once built:
//     changing an object's security swaps in a new descriptor.
//   - There is no auditing and no security event log: audit ACEs are kept
//     in SACLs but never generate events (OnoOS records nothing about what
//     users do).

#ifndef ONOOS_SE_H
#define ONOOS_SE_H

#include <onoos/ob.h>
#include <onoos/rtlsec.h>

// --- Tokens ----------------------------------------------------------------

typedef struct TOKEN {
    KSPIN_LOCK Lock;                    // guards everything below that can change
    LUID TokenId;
    LUID AuthenticationId;              // logon session
    LUID ModifiedId;                    // changes on every adjustment
    TOKEN_SOURCE Source;
    TOKEN_TYPE TokenType;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    TOKEN_ELEVATION_TYPE ElevationType;
    uint32_t SessionId;
    uint32_t MandatoryPolicy;           // TOKEN_MANDATORY_POLICY_*
    uint32_t UserAndGroupCount;         // [0] is the user
    uint32_t PrivilegeCount;
    uint32_t DefaultOwnerIndex;         // in UserAndGroups
    uint32_t PrimaryGroupIndex;         // in UserAndGroups
    uint32_t IntegrityLevelIndex;       // the S-1-16-X group, or UINT32_MAX
    SID_AND_ATTRIBUTES *UserAndGroups;  // SIDs in Storage
    LUID_AND_ATTRIBUTES *Privileges;    // in Storage
    ACL *DefaultDacl;                   // separate pool block, or NULL
    void *Storage;                      // one pool block for the variable part
} TOKEN;

// Describes a token to build (SepCreateToken). SIDs are copied.
typedef struct {
    PSID User;
    uint32_t UserAttributes;
    uint32_t GroupCount;
    const SID_AND_ATTRIBUTES *Groups;   // may include one S-1-16-X integrity group
    uint32_t PrivilegeCount;
    const LUID_AND_ATTRIBUTES *Privileges;
    PSID Owner;                         // NULL: the user
    PSID PrimaryGroup;                  // NULL: the user
    const ACL *DefaultDacl;             // NULL: none
    TOKEN_TYPE TokenType;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    LUID AuthenticationId;
    const char *SourceName;             // up to 8 characters
    uint32_t SessionId;
} SE_TOKEN_TEMPLATE;

extern OBJECT_TYPE *SeTokenObjectType;
extern TOKEN *SeSystemToken;            // the local system account (S-1-5-18)

// Well-known SIDs (read-only, valid after SeInitSystem).
extern PSID SeNullSid, SeWorldSid, SeLocalSid, SeCreatorOwnerSid, SeCreatorGroupSid, SeOwnerRightsSid;
extern PSID SeInteractiveSid, SeAuthenticatedUsersSid, SeLocalSystemSid, SeLocalServiceSid, SeNetworkServiceSid;
extern PSID SeAliasAdminsSid, SeAliasUsersSid, SeAliasGuestsSid;
extern PSID SeUntrustedMandatorySid, SeLowMandatorySid, SeMediumMandatorySid, SeHighMandatorySid;
extern PSID SeSystemMandatorySid;

// Creates the token type, the system token and the namespace security.
// Called once, after ObInitSystem.
void SeInitSystem(void);
// Boot self-tests (se/setest.c).
void SeRunSelfTests(void);

// The token that applies to the current thread: its process's primary
// token (there is no impersonation yet), or the system token for system
// threads. Not referenced: valid while the current process lives.
TOKEN *SeGetCurrentToken(void);

NTSTATUS SepCreateToken(const SE_TOKEN_TEMPLATE *Template, TOKEN **Token);
// Copies Source into a new token object. EffectiveOnly drops the disabled
// groups and privileges.
NTSTATUS SeDuplicateToken(TOKEN *Source, TOKEN_TYPE Type, SECURITY_IMPERSONATION_LEVEL Level,
                          bool EffectiveOnly, TOKEN **NewToken);
// Integrity RID of the token (SECURITY_MANDATORY_*_RID).
uint32_t SeTokenIntegrityLevel(TOKEN *Token);
bool SeTokenIsAdmin(TOKEN *Token);
// Allocates a fresh locally unique identifier.
LUID SeAllocateLuid(void);

// --- Privileges --------------------------------------------------------------

static inline LUID SeLuid(uint32_t Value)
{
    LUID L = { Value, 0 };
    return L;
}

// True if the privilege is enabled in Token (kernel mode: always true).
bool SePrivilegeEnabled(TOKEN *Token, LUID Privilege, KPROCESSOR_MODE Mode);
// The documented SeSinglePrivilegeCheck: the current thread's token.
bool SeSinglePrivilegeCheck(LUID Privilege, KPROCESSOR_MODE Mode);
// Checks a privilege set (all or any, by Control) and marks the privileges
// found enabled with SE_PRIVILEGE_USED_FOR_ACCESS.
bool SePrivilegeCheck(PRIVILEGE_SET *RequiredPrivileges, TOKEN *Token, KPROCESSOR_MODE Mode);

// --- Security descriptors ------------------------------------------------------

// Allocates a counted self-relative descriptor of Length bytes (one reference).
PSECURITY_DESCRIPTOR SepAllocateSecurityDescriptor(uint32_t Length);
void SeReferenceSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor);
void SeReleaseSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor);
// Builds a counted self-relative descriptor from the parts of an absolute one.
NTSTATUS SepMakeCountedDescriptor(SECURITY_DESCRIPTOR *Absolute, PSECURITY_DESCRIPTOR *Result);

// Copies a security descriptor (absolute or self-relative) into a counted
// self-relative kernel descriptor and validates it. Mode says whether
// Source is a user-mode pointer.
NTSTATUS SeCaptureSecurityDescriptor(PSECURITY_DESCRIPTOR Source, KPROCESSOR_MODE Mode,
                                     PSECURITY_DESCRIPTOR *Captured);

// Builds the security descriptor of a new object from the explicit one the
// creator gave (may be NULL), the parent container's (may be NULL, for
// inheritance) and the creator's token (owner, group, default DACL,
// integrity level). Result: a counted self-relative descriptor.
NTSTATUS SeAssignSecurity(PSECURITY_DESCRIPTOR ParentDescriptor, PSECURITY_DESCRIPTOR ExplicitDescriptor,
                          PSECURITY_DESCRIPTOR *NewDescriptor, bool IsContainer, TOKEN *Token,
                          const GENERIC_MAPPING *GenericMapping, KPROCESSOR_MODE Mode);

// Builds a counted descriptor that only contains the parts named by
// SecurityInformation (NtQuerySecurityObject).
NTSTATUS SeQuerySecurityDescriptorInfo(PSECURITY_DESCRIPTOR ObjectDescriptor, SECURITY_INFORMATION Information,
                                       PSECURITY_DESCRIPTOR *Result);
// Builds the new descriptor of an object after NtSetSecurityObject.
NTSTATUS SeSetSecurityDescriptorInfo(PSECURITY_DESCRIPTOR ObjectDescriptor, SECURITY_INFORMATION Information,
                                     PSECURITY_DESCRIPTOR ModificationDescriptor, TOKEN *Token,
                                     const GENERIC_MAPPING *GenericMapping, KPROCESSOR_MODE Mode,
                                     PSECURITY_DESCRIPTOR *Result);
// Rights needed to query or change the given parts of a descriptor.
ACCESS_MASK SeQuerySecurityAccessMask(SECURITY_INFORMATION Information);
ACCESS_MASK SeSetSecurityAccessMask(SECURITY_INFORMATION Information);

// --- Access check -----------------------------------------------------------

#define SE_USED_SECURITY_PRIVILEGE        0x1u
#define SE_USED_TAKE_OWNERSHIP_PRIVILEGE  0x2u

// The access check. DesiredAccess may hold generic rights and
// MAXIMUM_ALLOWED; PreviouslyGrantedAccess is granted without a check. A
// NULL SecurityDescriptor means an object without security: everything is
// granted. Mode == KernelMode grants what is asked without a check.
// Returns true and *GrantedAccess, or false with *AccessStatus =
// STATUS_ACCESS_DENIED (or STATUS_PRIVILEGE_NOT_HELD for
// ACCESS_SYSTEM_SECURITY). *PrivilegesUsed (optional) gets SE_USED_*.
bool SeAccessCheck(PSECURITY_DESCRIPTOR SecurityDescriptor, TOKEN *Token, ACCESS_MASK DesiredAccess,
                   ACCESS_MASK PreviouslyGrantedAccess, const GENERIC_MAPPING *GenericMapping,
                   KPROCESSOR_MODE Mode, ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus,
                   uint32_t *PrivilegesUsed);

// --- Object manager glue (ob/obsec.c) -------------------------------------------

// The object's security descriptor, referenced (release with
// SeReleaseSecurityDescriptor), or NULL if it has none.
PSECURITY_DESCRIPTOR ObGetObjectSecurity(void *Object);
// Replaces the object's descriptor; takes over the caller's reference.
void ObSetObjectSecurity(void *Object, PSECURITY_DESCRIPTOR NewDescriptor);
// Gives Object its final descriptor (explicit one from creation, else
// inherited/default) as created by Token's owner. Done by ObInsertObject;
// call it for objects that are never inserted (processes, threads, tokens).
NTSTATUS ObAssignObjectSecurity(void *Object, PSECURITY_DESCRIPTOR ExplicitDescriptor, TOKEN *Token,
                                KPROCESSOR_MODE Mode);
// Keeps a creator's explicit descriptor (kernel memory) on an object that
// ObInsertObject will secure; ObCreateObject does it from OBJECT_ATTRIBUTES.
NTSTATUS ObpCaptureCreationSecurity(void *Object, PSECURITY_DESCRIPTOR Explicit);
// Access check for a new handle to Object with Token (NULL: the current
// thread's token).
NTSTATUS ObCheckObjectAccess(void *Object, ACCESS_MASK DesiredAccess, KPROCESSOR_MODE Mode, TOKEN *Token,
                             ACCESS_MASK *GrantedAccess);

#endif
