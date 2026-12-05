# Security model

This note describes the OnoOS security reference monitor: access tokens, privileges, security descriptors, the access check, and how the object manager uses them. It is for contributors and for the parts of the system that create or open objects. The headers are the reference: `include/onoos/ntseapi.h` (shared types), `include/onoos/rtlsec.h` (Rtl routines), `kernel/include/onoos/se.h` (kernel interface).

## Provenance (clean room)

Written for OnoOS from public documentation only:

- Microsoft Learn: "Access Control Model", "Access Tokens", "Security Identifiers" and "Well-known SIDs", "Security Descriptors", "Access Control Lists", "ACE Inheritance Rules", "How DACLs Control Access to an Object", "Mandatory Integrity Control", "Privilege Constants", "Impersonation Levels", "Client Impersonation", "Restricted Tokens", "User Account Control" (linked tokens), "Object-specific ACEs", "LUID" and logon sessions, the `TOKEN_INFORMATION_CLASS` and `SECURITY_INFORMATION` references, and the documentation of the `Nt*`/`Zw*`, `Se*` and `Rtl*` routines used here (and of the Win32 functions built on them: `OpenProcessToken`, `GetTokenInformation`, `AdjustTokenPrivileges`, `AccessCheck`, `AccessCheckByType(ResultList)`, `OBJECT_TYPE_LIST`, `PrivilegeCheck`, `Get/SetKernelObjectSecurity`, `CreateRestrictedToken`, `ImpersonateSelf`, `SetThreadToken`, `ImpersonateLoggedOnUser`, `ImpersonateAnonymousToken`, `AdjustTokenGroups`, `AllocateLocallyUniqueId`, `TOKEN_LINKED_TOKEN`);
- the [MS-DTYP] specification (SID, ACL, ACE and security descriptor formats);
- the book *Windows Internals* for the general design.

No code from Windows, ReactOS, Wine or any other NT reimplementation was used or read. Formats and numeric values (SIDs, ACE types and flags, access masks, privilege values, information classes, status codes) follow the documentation so that applications see what they expect; the kernel structures are OnoOS's own.

## Privacy

The security reference monitor never records what users do. Audit ACEs are accepted and stored in SACLs (applications set them), but OnoOS has no security event log and generates no audit events. Nothing leaves the machine.

## Pieces

| Piece | Where | What |
| --- | --- | --- |
| Shared types | `include/onoos/ntseapi.h` | `SID`, `ACL`, ACEs, `SECURITY_DESCRIPTOR` (absolute and self-relative), `TOKEN_*` structures, privilege values, x64 layouts checked with static asserts |
| Rtl routines | `dll/ntdll/rtlsec.c` | SIDs, ACLs, security descriptors, generic mapping. One LGPL implementation exported by ntdll **and** compiled into the kernel (LGPL code may be used in the GPL kernel, `docs/LICENSING.md` rule 3), so both sides agree on every format |
| Descriptors | `kernel/se/sd.c` | Counted self-relative descriptors, capture from callers, security of new objects, query/set of parts |
| Access check | `kernel/se/access.c` | `SeAccessCheck`, `SeAccessCheckByType` (object type trees), restricted tokens, privilege checks, integrity |
| Tokens | `kernel/se/token.c` | Token objects, well-known SIDs, duplication and filtering, linked tokens, system and anonymous tokens, `SeInitSystem` |
| Logon sessions | `kernel/se/logon.c` | Well-known and new logon sessions, counted by their tokens |
| Impersonation | `kernel/se/impersonate.c` | Thread tokens, the effective token, the rules of who may impersonate whom |
| Services | `kernel/se/tokensvc.c`, `impsvc.c`, `logonsvc.c` | The system services below |
| Object glue | `kernel/ob/obsec.c` | Descriptor of each object, checks on handle creation, namespace security |
| Self-tests | `kernel/se/setest.c`, `programs/onoinit` | About 75 boot checks in the kernel, and end-to-end tests from user mode (impersonation, `NtCreateToken`, restricted and linked tokens, `NtAccessCheckByType`) |

## Tokens

A token holds the user SID, groups with their attributes (enabled, deny-only, owner, integrity), privileges with their attributes (enabled, enabled by default, removed), the default owner and primary group, the default DACL for new objects, the integrity level (an `S-1-16-X` group), the mandatory policy, the type (primary or impersonation) and impersonation level, the logon session and the source.

- **System token** (`SeSystemToken`): user `S-1-5-18` (local system), groups Administrators (owner), Everyone, Authenticated Users, integrity *System*; default owner Administrators; default DACL *SYSTEM: full control, Administrators: read and execute*; logon session `SYSTEM_LUID`; source `*SYSTEM*`. System threads and the kernel use it.
- **Every privilege, but not all enabled.** The system token holds privileges 2 to 36. Those that change the machine, read anything or bypass checks (`SeDebug`, `SeTakeOwnership`, `SeSecurity`, `SeBackup`, `SeRestore`, `SeLoadDriver`, `SeShutdown`, `SeSystemtime`, `SeRelabel`, …) start **disabled**: a component enables the one it needs (`NtAdjustTokenPrivileges`, `RtlAdjustPrivilege`) for the time it needs it. This is OnoOS's choice, for least privilege.
- **Processes** get a copy of their creator's primary token (`PsCreateUserProcess`). `onoinit` therefore runs as local system. The process and thread objects are protected by that token's default DACL.
- **Anonymous token**: user ANONYMOUS LOGON (`S-1-5-7`), Everyone as a **deny-only** group (OnoOS's choice: anonymous clients never get in through an Everyone ACE), untrusted integrity, no privileges, logon session `ANONYMOUS_LOGON_LUID`. `NtImpersonateAnonymousToken` puts it on a thread.
- **The effective token** of a thread is the token it impersonates, else its process's primary token, else (system threads) the system token. `SeReferenceEffectiveToken` returns it with a reference, so a token replaced by another thread stays valid for whoever is using it. Access checks, privilege checks and the owner of new objects use the effective token; a new process always gets a copy of its creator's **primary** token.

### Logon sessions

Every token belongs to a logon session (its `AuthenticationId`). The well-known sessions (system `0x3E7`, anonymous `0x3E6`, local service `0x3E5`, network service `0x3E4`) always exist. The kernel creates a session for a logon (`SeCreateLogonSession`) and ends it (`SeDeleteLogonSession`); an ended session takes no new token and goes away with its last token. `NtCreateToken` only accepts an existing session (`STATUS_NO_SUCH_LOGON_SESSION`). Nothing is recorded about who logged on or when.

### Impersonation

A thread impersonates by holding an impersonation token (`NtSetInformationThread(ThreadImpersonationToken)`, `NtImpersonateThread`, `RtlImpersonateSelf`; a NULL token reverts). The rules (`kernel/se/impersonate.c`):

- Anonymous and identification-level tokens can always be set. They only tell a server who its client is: **opening an object with one fails** with `STATUS_BAD_IMPERSONATION_LEVEL`, and `NtOpenThreadToken` refuses an anonymous-level token (`STATUS_CANT_OPEN_ANONYMOUS`).
- An impersonation- or delegation-level token is used at its level only if the caller holds `SeImpersonatePrivilege` **or** the token's user is the caller's own user. Otherwise the thread gets an identification-level copy (as documented for `ImpersonateLoggedOnUser`).
- OnoOS also reduces to identification, **even with `SeImpersonatePrivilege`**: a token above the caller's integrity level, and an unrestricted token for a restricted caller. A sandboxed or low-integrity process can therefore never act with more rights than it has by impersonating.
- `NtImpersonateThread` gives the server a static copy of the client's effective token, never above the client's own impersonation level.
- `NtOpenThreadToken(OpenAsSelf)` checks access with the process token instead of the impersonated one.

### Restricted, filtered and linked tokens

- `NtFilterToken` (`CreateRestrictedToken`) copies a token and: makes the listed SIDs **deny-only**; deletes the listed privileges (`DISABLE_MAX_PRIVILEGE`: all but `SeChangeNotifyPrivilege`); adds **restricting SIDs** (intersected with the existing ones when the token is already restricted); `WRITE_RESTRICTED`, `SANDBOX_INERT`; `LUA_TOKEN` makes the limited token of an administrator (Administrators deny-only, at most medium integrity, only the privileges of a standard user, elevation type *Limited*).
- A restricted token passes **two access checks**: one with its user and groups, one with its restricting SIDs, and gets only what both grant. A write-restricted token makes the second check for the write rights only (the same set as no-write-up).
- **Linked tokens** (UAC-style elevation pairs): the full token and its limited token point at each other (`SeLinkTokens`, or `NtSetInformationToken(TokenLinkedToken)` with `SeCreateTokenPrivilege`; the token whose handle is given becomes the *Full* one). `TokenLinkedToken` returns the other token: the token itself to a caller with `SeTcbPrivilege`, an identification-level copy to others. The limited token holds a reference on the full one; the full one points back without a reference (no cycle).
- `NtCreateToken` (with `SeCreateTokenPrivilege`) builds any token for a logon process: user, groups (attributes validated), privileges (well-known values only), owner, primary group, default DACL, source, existing logon session. A token made without an integrity group is *untrusted* (OnoOS's choice: fail closed). Its originating logon session is the creator's.

## Security descriptors

Objects keep a **self-relative descriptor with a reference count**, in `OBJECT_HEADER.SecurityDescriptor`. A descriptor is never changed once built; `NtSetSecurityObject` builds a new one and swaps it in. Callers' descriptors (absolute or self-relative, from user or kernel memory) are captured with `SeCaptureSecurityDescriptor`: every part is copied, then checked again in kernel memory.

**Which objects have one.** As on NT: named objects, objects created with an explicit descriptor, and objects of types that require security (`Process`, `Thread`, `Token`, `Directory`, `SymbolicLink`). Unnamed events, mutants and so on without an explicit descriptor have none and can be opened with any valid right (only through handle duplication, since they have no name).

**Security of a new object** (`SeAssignSecurity`):

1. Owner: the explicit one if given (it must be the caller or a group with `SE_GROUP_OWNER`, unless `SeRestorePrivilege` is enabled), otherwise the token's default owner. Group: explicit, otherwise the token's primary group.
2. DACL: an explicit DACL that is not "defaulted"; otherwise the ACEs inherited from the parent directory (documented inheritance rules: `OBJECT_INHERIT_ACE`, `CONTAINER_INHERIT_ACE`, `NO_PROPAGATE_INHERIT_ACE`, `INHERIT_ONLY_ACE`, CREATOR OWNER/GROUP replaced, generic rights mapped in effective ACEs); otherwise an explicit defaulted DACL; otherwise the token's default DACL.
3. SACL: explicit ACEs (audit ACEs need `SeSecurityPrivilege`; a label above the caller's integrity needs `SeRelabelPrivilege`) plus inherited ones. A creator below medium integrity labels its objects with its own level.

**Object ACEs** (`ACCESS_ALLOWED_OBJECT_ACE`, `ACCESS_DENIED_OBJECT_ACE`, `SYSTEM_AUDIT_OBJECT_ACE`, in `ACL_REVISION_DS` ACLs) are kept, copied and inherited with their object type GUID. The kernel assigns security without an object type, so an inheritable object ACE that names an *inherited object type* never applies to the new object itself; a container passes it on, inherit-only.

Not implemented yet: merging inherited ACEs into an explicit DACL (auto-inheritance), callback ACEs (kept, never match).

## The access check

`SeAccessCheck` (`kernel/se/access.c`):

1. Generic rights are mapped with the object type's generic mapping.
2. `ACCESS_SYSTEM_SECURITY` needs `SeSecurityPrivilege` (`STATUS_PRIVILEGE_NOT_HELD` otherwise); the DACL never grants it.
3. **Mandatory integrity.** The object's level comes from its first label ACE (`SYSTEM_MANDATORY_LABEL_ACE`); without one it is medium with no-write-up. If the token's level is lower, the label's policy removes rights that the DACL cannot give back. OnoOS's definition: no-write-up removes the type's generic-write rights plus `DELETE`, `WRITE_DAC` and `WRITE_OWNER`; no-read-up and no-execute-up remove the generic read and execute rights; `READ_CONTROL` and `SYNCHRONIZE` are never removed. No-write-up applies only if the token's mandatory policy has `TOKEN_MANDATORY_POLICY_NO_WRITE_UP` (the default).
4. The owner always gets `READ_CONTROL` and `WRITE_DAC`, unless the DACL has an OWNER RIGHTS (`S-1-3-4`) ACE, which then decides. `SeTakeOwnershipPrivilege` grants `WRITE_OWNER`.
5. No DACL, or a NULL DACL: everything is granted. An empty DACL grants nothing (except point 4).
6. ACEs are read in order. An allow ACE grants the wanted rights it lists; a deny ACE naming a right still wanted denies the request. The user and enabled groups match both; deny-only groups match only deny ACEs; the integrity group never matches. Inherit-only ACEs are skipped.
7. `MAXIMUM_ALLOWED` reads every ACE and grants what was allowed before being denied.
8. A `PRINCIPAL SELF` (`S-1-5-10`) ACE stands for the SID the caller passes to `NtAccessCheckByType`, and matches nothing otherwise.
9. A restricted token is checked a second time with its restricting SIDs (see above).

**Object type trees** (`SeAccessCheckByType`, `NtAccessCheckByType`, `NtAccessCheckByTypeResultList`): the caller describes the object as a tree of GUIDs (`OBJECT_TYPE_LIST`, level 0 the object, then property sets and properties, up to level 4, in pre-order; malformed trees and duplicate GUIDs are refused, at most 256 nodes). An object ACE whose type is in the tree applies to that node: an **allow** to the node and everything below it, a **deny** to the node, everything below it **and every node above it**; a node whose children all hold a right holds it too. Plain ACEs and object ACEs without a type apply to the whole tree; object ACEs with a type that is not in the tree (or when no tree is given, as in `SeAccessCheck`) are skipped. The result-list form returns one result per node.

**Kernel-mode callers are trusted**: no check unless they pass `OBJ_FORCE_ACCESS_CHECK`. User-mode requests are always checked.

## Object manager

- **Opening** (by name, by pointer, `OBJ_OPENIF` on an existing name): access check with the caller's token; the handle stores the granted rights. **Using** a handle checks the rights it was opened with (as before).
- **Creating**: inserting a name needs `DIRECTORY_CREATE_OBJECT` (or `DIRECTORY_CREATE_SUBDIRECTORY`) on the parent directory; the object then gets its descriptor before it becomes visible. The creator's handle gets the rights it asked for, whatever the new descriptor says (as documented for NT).
- **Duplicating** a handle with more rights than the source handle is an access check against the object.
- **Namespace**: `\` and everything created at boot (`\ObjectTypes`, `\Device`, `\GLOBAL??`, symbolic links, …) are read and traverse only for Everyone, full control for SYSTEM and Administrators. `\BaseNamedObjects` also lets everyone create objects and subdirectories (medium integrity, so low-integrity processes cannot). Directory traversal is not checked (every token holds `SeChangeNotifyPrivilege`, "bypass traverse checking").

## System services

`NtOpenProcessToken(Ex)`, `NtOpenThreadToken(Ex)` (with `OpenAsSelf`), `NtQueryInformationToken` (user, groups, privileges, owner, primary group, default DACL, source, type, impersonation level, statistics, restricted SIDs, session, groups and privileges, sandbox-inert, origin, elevation and elevation type, linked token, has-restrictions, integrity level, mandatory policy, and the always-zero app-container/virtualisation/UI-access classes), `NtSetInformationToken` (owner, primary group, default DACL, integrity level: lowering always, raising with `SeTcbPrivilege`; mandatory policy, session and origin with `SeTcbPrivilege`; linked token with `SeCreateTokenPrivilege`), `NtAdjustGroupsToken` (enable, disable, reset to default, previous state; mandatory groups stay enabled, deny-only groups stay off; all or nothing), `NtCreateToken`, `NtFilterToken`, `NtCompareTokens`, `NtAllocateLocallyUniqueId`, `NtSetInformationThread(ThreadImpersonationToken)`, `NtImpersonateThread`, `NtImpersonateAnonymousToken`, `NtAccessCheckByType`, `NtAccessCheckByTypeResultList`, `NtAdjustTokenPrivileges` (enable, disable, remove, disable all, previous state, `STATUS_NOT_ALL_ASSIGNED`), `NtDuplicateToken` (primary or impersonation, level from the quality of service, effective-only), `NtAccessCheck`, `NtPrivilegeCheck`, `NtQuerySecurityObject`, `NtSetSecurityObject` (owner, group, DACL, SACL, label; protected/unprotected flags).

ntdll also exports the `Rtl*` routines of `rtlsec.h` (including `RtlAddAccessAllowedObjectAce` / `RtlAddAccessDeniedObjectAce`), `RtlAdjustPrivilege` and `RtlImpersonateSelf`. `OBJECT_ATTRIBUTES.SecurityDescriptor` and `SecurityQualityOfService` are now accepted by every service that takes object attributes.

## Code integrity

Kernel-mode images (the kernel and every driver) must be signed; see
[CODE-INTEGRITY.md](CODE-INTEGRITY.md).

## Not done yet

A user-mode logon service (LSA) and a way for it to create logon sessions (today only the kernel creates them), dynamic context tracking for impersonation (copies are always static), AppContainer and capability SIDs, callback ACEs and conditional expressions, auto-inheritance when a parent's DACL changes, auditing (deliberately absent).
