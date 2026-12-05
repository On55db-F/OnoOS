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

struct ETHREAD;
typedef struct ETHREAD *PETHREAD_OPAQUE;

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
    uint32_t RestrictedSidCount;        // restricted token: second access check
    SID_AND_ATTRIBUTES *RestrictedSids; // in Storage
    uint32_t TokenFlags;                // SEP_TOKEN_*
    LUID OriginatingLogonSession;       // logon session of the creator
    struct SEP_LOGON_SESSION *LogonSession; // referenced (AuthenticationId's session)
    // Linked token (elevation pairs), guarded by the global link lock: the
    // limited token holds a reference on its full token; the full token
    // points back without one.
    struct TOKEN *LinkedToken;
    bool LinkHeld;                      // LinkedToken is referenced by this token
    // AppContainer (lowbox) tokens: the package SID and the capabilities,
    // in Storage; never change after creation.
    PSID AppContainerSid;               // S-1-15-2-*, or NULL
    uint32_t AppContainerNumber;        // per-boot number of the package, 0 if none
    uint32_t CapabilityCount;
    SID_AND_ATTRIBUTES *Capabilities;   // S-1-15-3-*
    // Security attributes (claims) seen by conditional ACEs: a shared,
    // immutable, counted block (se/claims.c), swapped under Lock, or NULL.
    struct SEP_CLAIMS *Claims;
} TOKEN;

#define SEP_TOKEN_WRITE_RESTRICTED  0x1u
#define SEP_TOKEN_SANDBOX_INERT     0x2u
#define SEP_TOKEN_LUA               0x4u
#define SEP_TOKEN_FILTERED          0x8u    // made by NtFilterToken
#define SEP_TOKEN_LOWBOX            0x10u   // AppContainer token (NtCreateLowBoxToken)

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
    uint32_t RestrictedSidCount;
    const SID_AND_ATTRIBUTES *RestrictedSids;
    uint32_t TokenFlags;                // SEP_TOKEN_*
    LUID OriginatingLogonSession;
    bool HaveSource;                    // Source below replaces SourceName
    TOKEN_SOURCE Source;
    PSID AppContainerSid;               // NULL: not an AppContainer token
    uint32_t AppContainerNumber;
    uint32_t CapabilityCount;
    const SID_AND_ATTRIBUTES *Capabilities;
} SE_TOKEN_TEMPLATE;

extern OBJECT_TYPE *SeTokenObjectType;
extern TOKEN *SeSystemToken;            // the local system account (S-1-5-18)

// Well-known SIDs (read-only, valid after SeInitSystem).
extern PSID SeNullSid, SeWorldSid, SeLocalSid, SeCreatorOwnerSid, SeCreatorGroupSid, SeOwnerRightsSid;
extern PSID SeInteractiveSid, SeAuthenticatedUsersSid, SeLocalSystemSid, SeLocalServiceSid, SeNetworkServiceSid;
extern PSID SeAliasAdminsSid, SeAliasUsersSid, SeAliasGuestsSid;
extern PSID SeUntrustedMandatorySid, SeLowMandatorySid, SeMediumMandatorySid, SeHighMandatorySid;
extern PSID SeSystemMandatorySid;
extern PSID SePrincipalSelfSid, SeAnonymousLogonSid, SeRestrictedCodeSid;
extern PSID SeAllAppPackagesSid, SeAllRestrictedAppPackagesSid;   // S-1-15-2-1, S-1-15-2-2

// Creates the token type, the system token and the namespace security.
// Called once, after ObInitSystem.
void SeInitSystem(void);
// Boot self-tests (se/setest.c).
void SeRunSelfTests(void);

// The token that applies to the current thread, referenced (release with
// ObDereferenceObject): the token it impersonates, else its process's
// primary token, else (system threads) the system token.
TOKEN *SeReferenceEffectiveToken(void);
// The current process's primary token (the system token for system
// threads), referenced.
TOKEN *SeReferencePrimaryToken(void);
// Same as SeReferenceEffectiveToken, but also says whether the token is an
// impersonation token and at which level.
TOKEN *SeReferenceEffectiveTokenEx(bool *Impersonating, SECURITY_IMPERSONATION_LEVEL *Level);

NTSTATUS SepCreateToken(const SE_TOKEN_TEMPLATE *Template, TOKEN **Token);
// Copies Source into a new token object. EffectiveOnly drops the disabled
// groups and privileges. Restricting SIDs, flags and logon session are
// kept.
NTSTATUS SeDuplicateToken(TOKEN *Source, TOKEN_TYPE Type, SECURITY_IMPERSONATION_LEVEL Level,
                          bool EffectiveOnly, TOKEN **NewToken);
// NtFilterToken: a copy of Source with SidsToDisable made deny-only, the
// listed privileges deleted (all but SeChangeNotifyPrivilege with
// DISABLE_MAX_PRIVILEGE), RestrictingSids added, and the flags
// (SANDBOX_INERT, LUA_TOKEN, WRITE_RESTRICTED) applied.
NTSTATUS SeFilterToken(TOKEN *Source, uint32_t Flags, uint32_t DisableCount, const SID_AND_ATTRIBUTES *SidsToDisable,
                       uint32_t DeleteCount, const LUID_AND_ATTRIBUTES *PrivilegesToDelete,
                       uint32_t RestrictCount, const SID_AND_ATTRIBUTES *RestrictingSids, TOKEN **NewToken);
bool SeTokenIsRestricted(TOKEN *Token);
// Links an elevated (full) token and its filtered (limited) token: their
// elevation types become Full and Limited and TokenLinkedToken returns the
// other one. Refused (STATUS_INVALID_PARAMETER) unless Limited is a strict
// reduction of Full (SeTokenIsSubset): linking never lets a token reach a
// more powerful one it was not derived from.
NTSTATUS SeLinkTokens(TOKEN *Full, TOKEN *Limited);
// True if everything Small can do, Large can do: same user, every group
// Small may use (enabled or deny-only) is in Large, every privilege Small
// holds is in Large, Small's integrity is not above Large's, and if Large
// is restricted, Small is restricted to a subset of the same SIDs.
bool SeTokenIsSubset(TOKEN *Small, TOKEN *Large);
// The token linked to Token, referenced, or NULL.
TOKEN *SeReferenceLinkedToken(TOKEN *Token);

// --- AppContainers -------------------------------------------------------------

// A package SID (S-1-15-2-X..., not one of the two "all packages" SIDs) and
// a capability SID (S-1-15-3-X...).
bool SeIsAppContainerSid(PSID Sid);
bool SeIsCapabilitySid(PSID Sid);
// NtCreateLowBoxToken: a copy of Existing that runs inside the AppContainer
// Package with the given capabilities: low integrity (never above
// Existing's), only the privileges of a standard user's lowbox
// (SeChangeNotify, SeIncreaseWorkingSet, SeShutdown, SeUndock, SeTimeZone),
// and a second access check pass with the package SID, ALL APPLICATION
// PACKAGES and the capabilities. An AppContainer token can only make a
// token for the same package with a subset of its capabilities. Same type
// and level as Existing. At most SE_MAX_CAPABILITIES capabilities.
#define SE_MAX_CAPABILITIES 64u
NTSTATUS SeCreateLowBoxToken(TOKEN *Existing, PSID Package, uint32_t CapabilityCount,
                             const SID_AND_ATTRIBUTES *Capabilities, TOKEN **NewToken);
bool SeTokenIsAppContainer(TOKEN *Token);
// Copies the package SID of an AppContainer token; false if Token is not one.
bool SeQueryAppContainerSid(TOKEN *Token, uint8_t Sid[SECURITY_MAX_SID_SIZE]);
// The per-boot number of the token's package (the same for every token of
// one package), 0 if Token is not an AppContainer token.
uint32_t SeQueryAppContainerNumber(TOKEN *Token);

// --- Logon sessions ----------------------------------------------------------

// A logon session groups the tokens made for one logon (AuthenticationId).
// The well-known sessions (system, local service, network service,
// anonymous) always exist; others are created by the kernel for a logon
// and live while a token refers to them.
NTSTATUS SeCreateLogonSession(LUID *LogonId);
// Ends a session made by SeCreateLogonSession once its last token is gone.
NTSTATUS SeDeleteLogonSession(LUID LogonId);
bool SeLogonSessionExists(LUID LogonId);
// Number of tokens that refer to the session (self-tests).
uint32_t SeLogonSessionTokenCount(LUID LogonId);

// --- Impersonation ---------------------------------------------------------------

// Makes Thread impersonate Token (an impersonation token), or stop
// impersonating if Token is NULL. The rules of "Client Impersonation" and
// SeImpersonatePrivilege apply: when the caller may not impersonate the
// client at the token's level, the thread gets an identification-level copy
// instead. The caller's effective token decides (Mode == UserMode).
NTSTATUS SeImpersonateClient(PETHREAD_OPAQUE Thread, TOKEN *Token, bool EffectiveOnly, KPROCESSOR_MODE Mode);
// The token Thread impersonates, referenced, or NULL.
TOKEN *SeReferenceThreadToken(PETHREAD_OPAQUE Thread, bool *EffectiveOnly);
// Drops the impersonation token of a dying thread (ps delete routine).
void SeReleaseThreadSecurity(PETHREAD_OPAQUE Thread);
// Stops Thread impersonating, whatever it held (thread exit: a dead thread
// must not keep its client's identity for whoever still has a handle).
void SeRevertThreadImpersonation(PETHREAD_OPAQUE Thread);

// Scoped impersonation for kernel code that acts for a client: the current
// thread impersonates Client until the scope ends, then gets back exactly
// the token it had before (or none). Declare the scope with
// SE_SCOPED_IMPERSONATION so that SeEndImpersonation runs on every path out
// of the block, error paths and early returns included:
//
//     SE_SCOPED_IMPERSONATION(Scope);
//     if (!NT_SUCCESS(Status = SeBeginImpersonation(&Scope, Client, UserMode)))
//         return Status;
//     ... work as the client; any return reverts ...
//
// SeEndImpersonation may also be called early; it does nothing the second
// time. Never ends with the client's identity left on the thread.
typedef struct {
    PETHREAD_OPAQUE Thread;
    TOKEN *Previous;                    // referenced while the scope is active
    bool PreviousEffectiveOnly;
    bool PreviousDynamic;
    SECURITY_IMPERSONATION_LEVEL PreviousLevel;
    bool Active;
} SE_IMPERSONATION_SCOPE;
NTSTATUS SeBeginImpersonation(SE_IMPERSONATION_SCOPE *Scope, TOKEN *Client, KPROCESSOR_MODE Mode);
void SeEndImpersonation(SE_IMPERSONATION_SCOPE *Scope);
#define SE_SCOPED_IMPERSONATION(Name) \
    SE_IMPERSONATION_SCOPE Name __attribute__((cleanup(SeEndImpersonation))) = { 0 }

// --- Client security contexts (servers: ports, NtImpersonateThread) -------------
//
// What a server may later impersonate of a client, from the client's
// SECURITY_QUALITY_OF_SERVICE (Microsoft Learn "SECURITY_QUALITY_OF_SERVICE",
// "Client Impersonation", SeCreateClientSecurity):
//   - static tracking: a copy of the client's effective token at the
//     requested level is taken now; later changes on the client side are
//     not seen;
//   - dynamic tracking: the context follows the client thread; every
//     impersonation uses the token the client acts with at that moment
//     (its own live token object, so privileges it enables or disables
//     later are seen), never above the requested level nor above the
//     client's own impersonation level. EffectiveOnly needs a copy without
//     what is disabled, so it always tracks statically.
// The rules on what the server may impersonate (SeImpersonateClient) apply
// at each impersonation.
typedef struct {
    SECURITY_IMPERSONATION_LEVEL Level; // requested
    bool Dynamic;
    bool EffectiveOnly;
    PETHREAD_OPAQUE ClientThread;       // dynamic: referenced
    TOKEN *Token;                       // static: referenced copy
} SE_CLIENT_CONTEXT;
NTSTATUS SeCreateClientSecurity(PETHREAD_OPAQUE ClientThread, const SECURITY_QUALITY_OF_SERVICE *Qos,
                                SE_CLIENT_CONTEXT *Context);
void SeDeleteClientSecurity(SE_CLIENT_CONTEXT *Context);
// Server starts impersonating the client.
NTSTATUS SeImpersonateClientEx(SE_CLIENT_CONTEXT *Context, PETHREAD_OPAQUE Server, KPROCESSOR_MODE Mode);
// The same as a scope on the current thread (see SE_SCOPED_IMPERSONATION).
NTSTATUS SeBeginClientImpersonation(SE_IMPERSONATION_SCOPE *Scope, SE_CLIENT_CONTEXT *Context, KPROCESSOR_MODE Mode);
// The thread's impersonation token (referenced, or NULL), the level it acts
// at and whether it is a client's live token (dynamic tracking).
TOKEN *SeReferenceThreadTokenEx(PETHREAD_OPAQUE Thread, SECURITY_IMPERSONATION_LEVEL *Level, bool *Dynamic);
// The anonymous logon token (S-1-5-7), referenced.
TOKEN *SeReferenceAnonymousToken(void);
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
// Auto-inheritance: a new descriptor for a child whose parent's descriptor
// is (now) ParentDescriptor. The child's own ACEs (not INHERITED_ACE) are
// kept, first; its inherited ones are replaced by what the parent passes on
// now. Only DACLs / SACLs that take part in auto-inheritance
// (SE_DACL_AUTO_INHERITED / SE_SACL_AUTO_INHERITED) are recomputed, or with
// Force every unprotected DACL; protected ones never change. A child with
// nothing to recompute gets its own descriptor back, referenced.
NTSTATUS SeComputeInheritedSecurity(PSECURITY_DESCRIPTOR ParentDescriptor, PSECURITY_DESCRIPTOR ChildDescriptor,
                                    bool IsContainer, bool Force, const GENERIC_MAPPING *GenericMapping,
                                    PSECURITY_DESCRIPTOR *NewDescriptor);
// Same bytes (two counted descriptors, or NULL).
bool SeSameSecurityDescriptor(PSECURITY_DESCRIPTOR A, PSECURITY_DESCRIPTOR B);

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

// NtAccessCheckByType: the object type tree, captured (pre-order, Level 0
// first). At most SE_MAX_OBJECT_TYPES nodes.
#define SE_MAX_OBJECT_TYPES 256
typedef struct {
    uint16_t Level;
    SE_GUID Guid;
} SE_OBJECT_TYPE_NODE;
bool SepValidObjectTypeList(const SE_OBJECT_TYPE_NODE *Nodes, uint32_t Count);
// The access check over an object type tree (Nodes may be NULL: the object
// alone). With ResultList, GrantedAccess and AccessStatus have NodeCount
// entries, one per node; otherwise one, for the whole object. PrincipalSelf
// replaces S-1-5-10 in the ACEs (may be NULL). Returns
// STATUS_INVALID_PARAMETER for a malformed tree, else STATUS_SUCCESS with
// the results in the arrays.
NTSTATUS SeAccessCheckByType(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID PrincipalSelf, TOKEN *Token,
                             ACCESS_MASK DesiredAccess, ACCESS_MASK PreviouslyGrantedAccess,
                             const SE_OBJECT_TYPE_NODE *Nodes, uint32_t NodeCount,
                             const GENERIC_MAPPING *GenericMapping, KPROCESSOR_MODE Mode, bool ResultList,
                             ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus, uint32_t *PrivilegesUsed);

// --- Object manager glue (ob/obsec.c) -------------------------------------------

// The object's security descriptor, referenced (release with
// SeReleaseSecurityDescriptor), or NULL if it has none.
PSECURITY_DESCRIPTOR ObGetObjectSecurity(void *Object);
// Replaces the object's descriptor; takes over the caller's reference.
void ObSetObjectSecurity(void *Object, PSECURITY_DESCRIPTOR NewDescriptor);
// NtSetSecurityObject's work: applies Modification (SeSetSecurityDescriptorInfo),
// re-merges the object's inherited ACEs with its directory's descriptor and,
// for a directory, pushes the change down to every auto-inherited child.
NTSTATUS ObSetSecurityObjectEx(void *Object, SECURITY_INFORMATION Information, PSECURITY_DESCRIPTOR Modification,
                               TOKEN *Subject, KPROCESSOR_MODE Mode);
// Gives Object its final descriptor (explicit one from creation, else
// inherited/default) as created by Token's owner. Done by ObInsertObject;
// call it for objects that are never inserted (processes, threads, tokens).
NTSTATUS ObAssignObjectSecurity(void *Object, PSECURITY_DESCRIPTOR ExplicitDescriptor, TOKEN *Token,
                                KPROCESSOR_MODE Mode);
// Keeps a creator's explicit descriptor (kernel memory) on an object that
// ObInsertObject will secure; ObCreateObject does it from OBJECT_ATTRIBUTES.
NTSTATUS ObpCaptureCreationSecurity(void *Object, PSECURITY_DESCRIPTOR Explicit);
// Access check for a new handle to Object with Token (NULL: the current
// thread's effective token; an impersonation token below
// SecurityImpersonation cannot open objects: STATUS_BAD_IMPERSONATION_LEVEL).
NTSTATUS ObCheckObjectAccess(void *Object, ACCESS_MASK DesiredAccess, KPROCESSOR_MODE Mode, TOKEN *Token,
                             ACCESS_MASK *GrantedAccess);
// ObOpenObjectByPointer with the access check made for Subject (NULL: the
// current thread's effective token).
NTSTATUS ObOpenObjectByPointerAs(void *Object, uint32_t HandleAttributes, ACCESS_MASK DesiredAccess,
                                 OBJECT_TYPE *Type, KPROCESSOR_MODE Mode, TOKEN *Subject, HANDLE *Handle);

#endif
