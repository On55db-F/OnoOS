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
| LSA | `programs/onoinit/lsa.c` | The minimal user-mode logon service: accounts, logon sessions, token issuance |
| Self-tests | `kernel/se/setest.c`, `programs/onoinit`, `tests/fuzz` | About 90 boot checks in the kernel, end-to-end tests from user mode (impersonation, `NtCreateToken`, restricted, linked and AppContainer tokens, `NtAccessCheckByType`, LSA logons), host fuzzing with a versioned seed corpus |

## Tokens

A token holds the user SID, groups with their attributes (enabled, deny-only, owner, integrity), privileges with their attributes (enabled, enabled by default, removed), the default owner and primary group, the default DACL for new objects, the integrity level (an `S-1-16-X` group), the mandatory policy, the type (primary or impersonation) and impersonation level, the logon session and the source.

- **System token** (`SeSystemToken`): user `S-1-5-18` (local system), groups Administrators (owner), Everyone, Authenticated Users, integrity *System*; default owner Administrators; default DACL *SYSTEM: full control, Administrators: read and execute*; logon session `SYSTEM_LUID`; source `*SYSTEM*`. System threads and the kernel use it.
- **Every privilege, but not all enabled.** The system token holds privileges 2 to 36. Those that change the machine, read anything or bypass checks (`SeDebug`, `SeTakeOwnership`, `SeSecurity`, `SeBackup`, `SeRestore`, `SeLoadDriver`, `SeShutdown`, `SeSystemtime`, `SeRelabel`, …) start **disabled**: a component enables the one it needs (`NtAdjustTokenPrivileges`, `RtlAdjustPrivilege`) for the time it needs it. This is OnoOS's choice, for least privilege.
- **Processes** get a copy of their creator's primary token (`PsCreateUserProcess`). `onoinit` therefore runs as local system. The process and thread objects are protected by that token's default DACL.
- **Anonymous token**: user ANONYMOUS LOGON (`S-1-5-7`), Everyone as a **deny-only** group (OnoOS's choice: anonymous clients never get in through an Everyone ACE), untrusted integrity, no privileges, logon session `ANONYMOUS_LOGON_LUID`. `NtImpersonateAnonymousToken` puts it on a thread.
- **The effective token** of a thread is the token it impersonates, else its process's primary token, else (system threads) the system token. `SeReferenceEffectiveToken` returns it with a reference, so a token replaced by another thread stays valid for whoever is using it. Access checks, privilege checks and the owner of new objects use the effective token; a new process always gets a copy of its creator's **primary** token.

### Logon sessions

Every token belongs to a logon session (its `AuthenticationId`). The well-known sessions (system `0x3E7`, anonymous `0x3E6`, local service `0x3E5`, network service `0x3E4`) always exist. The kernel creates a session for a logon (`SeCreateLogonSession`) and ends it (`SeDeleteLogonSession`), and so can a user-mode logon service holding `SeTcbPrivilege` (`NtCreateLogonSession`, `NtDeleteLogonSession`, services `0x3A`/`0x3B`); an ended session takes no new token and goes away with its last token. At most 4096 created sessions exist at once (`STATUS_QUOTA_EXCEEDED`), so a caller cannot exhaust pool with sessions it never ends; the well-known sessions cannot be ended. `NtCreateToken` only accepts an existing session (`STATUS_NO_SUCH_LOGON_SESSION`). Nothing is recorded about who logged on or when.

### Impersonation

A thread impersonates by holding an impersonation token (`NtSetInformationThread(ThreadImpersonationToken)`, `NtImpersonateThread`, `RtlImpersonateSelf`; a NULL token reverts). The rules (`kernel/se/impersonate.c`):

- Anonymous and identification-level tokens can always be set. They only tell a server who its client is: **opening an object with one fails** with `STATUS_BAD_IMPERSONATION_LEVEL`, and `NtOpenThreadToken` refuses an anonymous-level token (`STATUS_CANT_OPEN_ANONYMOUS`).
- An impersonation- or delegation-level token is used at its level only if the caller holds `SeImpersonatePrivilege` **or** the token's user is the caller's own user. Otherwise the thread gets an identification-level copy (as documented for `ImpersonateLoggedOnUser`).
- OnoOS also reduces to identification, **even with `SeImpersonatePrivilege`**: a token above the caller's integrity level, and an unrestricted token for a restricted caller. A sandboxed or low-integrity process can therefore never act with more rights than it has by impersonating.
- **Client contexts and tracking modes** (`SeCreateClientSecurity`, `SeImpersonateClientEx`, `SeBeginClientImpersonation`, used by `NtImpersonateThread` and by servers such as ports). They follow the client's `SECURITY_QUALITY_OF_SERVICE`:
  - *static tracking*: a copy of the client's effective token at the requested level is taken when the context is created; later changes on the client side are not seen;
  - *dynamic tracking*: the context follows the client thread, and each impersonation uses the token the client acts with at that moment — its own live token object, so privileges or groups it enables or disables later are seen, and a client that starts impersonating someone else is followed. The level is never above the requested one nor above the level the client itself impersonates at, and the rules above still apply at each impersonation;
  - `EffectiveOnly` needs a copy without what is disabled, so it always tracks statically; an anonymous-level context holds the anonymous token and passes on no identity at all.
- The level a thread acts at is kept **on the thread**, next to the token (a dynamically tracked live token may be a primary token, or allowed at a lower level than its own). Access checks use the thread's level. `NtOpenThreadToken` never hands out a client's live token: for a dynamically tracked thread it returns a new impersonation token at the thread's level, under the live token's descriptor.
- `NtOpenThreadToken(OpenAsSelf)` checks access with the process token instead of the impersonated one.
- **Impersonation always ends.** Kernel code that acts for a client uses a scope guard: `SE_SCOPED_IMPERSONATION(Scope)` then `SeBeginImpersonation(&Scope, Client, Mode)`; when the block is left, by any `return`, `break` or `goto`, the thread gets back exactly the token (and effective-only flag) it had before, so nested scopes restore their outer one. `SeEndImpersonation` may also be called early and is idempotent. A thread that exits drops its impersonation token before its process's handles are closed (`PspExitThread`), so a dead thread never keeps a client's identity.

### Restricted, filtered and linked tokens

- `NtFilterToken` (`CreateRestrictedToken`) copies a token and: makes the listed SIDs **deny-only**; deletes the listed privileges (`DISABLE_MAX_PRIVILEGE`: all but `SeChangeNotifyPrivilege`); adds **restricting SIDs** (intersected with the existing ones when the token is already restricted); `WRITE_RESTRICTED`, `SANDBOX_INERT`; `LUA_TOKEN` makes the limited token of an administrator (Administrators deny-only, at most medium integrity, only the privileges of a standard user, elevation type *Limited*).
- A restricted token passes **two access checks**: one with its user and groups, one with its restricting SIDs, and gets only what both grant. A write-restricted token makes the second check for the write rights only (the same set as no-write-up).
- **Linked tokens** (UAC-style elevation pairs): the full token and its limited token point at each other (`SeLinkTokens`, or `NtSetInformationToken(TokenLinkedToken)` with `SeCreateTokenPrivilege`; the token whose handle is given becomes the *Full* one). `TokenLinkedToken` returns the other token: the token itself to a caller with `SeTcbPrivilege`, an identification-level copy to others. The limited token holds a reference on the full one; the full one points back without a reference (no cycle): closing the last handle of the limited token frees both.
- **A restricted token never climbs to its parent.** `SeLinkTokens` (and so `TokenLinkedToken`) refuses a pair unless the limited token is a subset of the full one (`SeTokenIsSubset`): same user; every usable (enabled, not deny-only) group of the limited token is in the full one; every privilege of the limited token is in the full one; integrity no higher; and if the full token is restricted, the limited one is restricted to a subset of its restricting SIDs. Linking a token to itself or in reverse is refused. `TokenLinkedToken` hands out the real full token only to a trusted caller (not restricted, not filtered, `SeTcbPrivilege` enabled); everyone else gets an identification-level copy, which cannot be used to act. Duplicating or filtering a token never copies its link.
- `NtCreateToken` (with `SeCreateTokenPrivilege`) builds any token for a logon process: user, groups (attributes validated), privileges (well-known values only), owner, primary group, default DACL, source, existing logon session. A token made without an integrity group is *untrusted* (OnoOS's choice: fail closed). Its originating logon session is the creator's.

### AppContainers and capabilities

An **AppContainer** (lowbox) token confines a program to a package: `NtCreateLowBoxToken` (kernel: `SeCreateLowBoxToken`) copies a token and adds a **package SID** (`S-1-15-2-*`) and **capability SIDs** (`S-1-15-3-*`). From Microsoft Learn ("AppContainer isolation", `CreateAppContainerToken`, "Well-known SIDs", the `TokenIsAppContainer`/`TokenCapabilities`/`TokenAppContainerSid`/`TokenAppContainerNumber` classes):

- The access check makes **one more pass** with only the package SID, ALL APPLICATION PACKAGES (`S-1-15-2-1`, and `S-1-15-2-2`) and the enabled capabilities. A right is granted only if both the user pass (and the restricting SID pass, for a restricted token) and the container pass grant it; a deny ACE naming the package applies.
- The token runs at **low integrity** at most and keeps only `SeChangeNotify`, `SeIncreaseWorkingSet`, `SeShutdown`, `SeUndock` and `SeTimeZone`.
- OnoOS choices: a **NULL DACL grants nothing** in the container pass; an AppContainer token can only make lowbox tokens for **its own package with a subset of its capabilities**; an AppContainer caller impersonating a token outside its package gets identification level; the new token's default DACL also grants the package SID full control, so what the program creates stays reachable to it; every package gets a per-boot number. Saved handles (`HandleCount`) are not supported yet.
- ntdll derives SIDs from names: `RtlDeriveAppContainerSidFromName` (`S-1-15-2` + the first 28 bytes of SHA-256 over the name with ASCII letters lowered, as UTF-16LE, read as seven little-endian values) and `RtlDeriveCapabilitySidFromName` (`S-1-15-3-1024` + SHA-256 over the name with ASCII letters raised). The exact hash input is OnoOS's definition; the kernel sandbox launcher uses the same one.
- Kernel accessors for the per-application sandbox: `SeTokenIsAppContainer`, `SeQueryAppContainerSid`, `SeQueryAppContainerNumber`. The per-application namespace, data folders and permission policy are described in `docs/APP-SANDBOX.md`.

## Security descriptors

Objects keep a **self-relative descriptor with a reference count**, in `OBJECT_HEADER.SecurityDescriptor`. A descriptor is never changed once built; `NtSetSecurityObject` builds a new one and swaps it in. Callers' descriptors (absolute or self-relative, from user or kernel memory) are captured with `SeCaptureSecurityDescriptor`: every part is copied, then checked again in kernel memory.

**Which objects have one.** As on NT: named objects, objects created with an explicit descriptor, and objects of types that require security (`Process`, `Thread`, `Token`, `Directory`, `SymbolicLink`). Unnamed events, mutants and so on without an explicit descriptor have none and can be opened with any valid right (only through handle duplication, since they have no name).

**Security of a new object** (`SeAssignSecurity`):

1. Owner: the explicit one if given (it must be the caller or a group with `SE_GROUP_OWNER`, unless `SeRestorePrivilege` is enabled), otherwise the token's default owner. Group: explicit, otherwise the token's primary group.
2. DACL: an explicit DACL that is not "defaulted"; otherwise the ACEs inherited from the parent directory (documented inheritance rules: `OBJECT_INHERIT_ACE`, `CONTAINER_INHERIT_ACE`, `NO_PROPAGATE_INHERIT_ACE`, `INHERIT_ONLY_ACE`, CREATOR OWNER/GROUP replaced, generic rights mapped in effective ACEs); otherwise an explicit defaulted DACL; otherwise the token's default DACL.
3. SACL: explicit ACEs (audit ACEs need `SeSecurityPrivilege`; a label above the caller's integrity needs `SeRelabelPrivilege`) plus inherited ones. A creator below medium integrity labels its objects with its own level.

**Object ACEs** (`ACCESS_ALLOWED_OBJECT_ACE`, `ACCESS_DENIED_OBJECT_ACE`, `SYSTEM_AUDIT_OBJECT_ACE`, in `ACL_REVISION_DS` ACLs) are kept, copied and inherited with their object type GUID. The kernel assigns security without an object type, so an inheritable object ACE that names an *inherited object type* never applies to the new object itself; a container passes it on, inherit-only.

### Auto-inheritance

Documented model (Microsoft Learn "Automatic Propagation of Inheritable ACEs", [MS-DTYP] 2.5.3.4). ACEs a child got from its parent carry `INHERITED_ACE`; a child whose DACL (SACL) takes part in auto-inheritance is marked `SE_DACL_AUTO_INHERITED` (`SE_SACL_AUTO_INHERITED`).

- **At creation**: an inherited DACL is marked auto-inherited. An explicit DACL whose descriptor has `SE_DACL_AUTO_INHERIT_REQ` (and not `SE_DACL_PROTECTED`) keeps the creator's own ACEs first, then gets what the parent passes on, and is marked auto-inherited. Any other explicit DACL stays as given and does not take part. An unprotected SACL always takes part.
- **Setting a descriptor** (`NtSetSecurityObject` → `ObSetSecurityObjectEx`): after `SeSetSecurityDescriptorInfo`, a named object's inherited ACEs are recomputed from its directory (`SeComputeInheritedSecurity`). For the DACL this happens when the old DACL was auto-inherited or the caller passes `SE_DACL_AUTO_INHERIT_REQ` / `SE_DACL_AUTO_INHERITED`: ACEs the caller passes back marked `INHERITED_ACE` are dropped and replaced by what the parent passes on now, so they cannot outlive the parent's DACL. `PROTECTED_DACL_SECURITY_INFORMATION` stops inheritance (the object keeps only its own ACEs).
- **Propagation**: when a directory's descriptor changes, the change goes down the tree breadth first. Each child that takes part gets its own ACEs (no `INHERITED_ACE`) followed by what its parent passes on now; protected DACLs and SACLs are never touched; a child whose descriptor does not change is not descended into. Children are snapshotted (referenced) under the namespace lock, the descriptor work is done outside it.
- **Serialisation**: one kernel mutex (`ObpSecurityChangeMutex`) covers every descriptor change through `ObSetSecurityObjectEx` and the insertion of a new named object, so an object created during a propagation cannot keep what the parent used to pass on. If memory runs out during a propagation, what was already updated stays updated and the call fails.
- Fuzzing: `fuzz_security` checks that the recomputed descriptor is well formed and that recomputing it again changes nothing.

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

**Object type trees** (`SeAccessCheckByType`, `NtAccessCheckByType`, `NtAccessCheckByTypeResultList`): the caller describes the object as a tree of GUIDs (`OBJECT_TYPE_LIST`, level 0 the object, then property sets and properties, up to level 4, in pre-order; malformed trees and duplicate GUIDs are refused, at most 256 nodes). The tree is evaluated without recursion: one pass with a fixed-size stack (one slot per level) records each node's parent and the end of its subtree, in arrays allocated once and bounded by the node count, so every later lookup is constant time and the work is linear in the size of the tree. An object ACE whose type is in the tree applies to that node: an **allow** to the node and everything below it, a **deny** to the node, everything below it **and every node above it**; a node whose children all hold a right holds it too. Plain ACEs and object ACEs without a type apply to the whole tree; object ACEs with a type that is not in the tree (or when no tree is given, as in `SeAccessCheck`) are skipped. The result-list form returns one result per node.

**Kernel-mode callers are trusted**: no check unless they pass `OBJ_FORCE_ACCESS_CHECK`. User-mode requests are always checked.

## Callback ACEs, conditional expressions and security attributes

**Callback ACEs** (`ACCESS_ALLOWED_CALLBACK_ACE`, `ACCESS_DENIED_CALLBACK_ACE` and their object forms) carry application data after the SID. When that data starts with `artx`, it is a **conditional expression** in the binary format of [MS-DTYP] 2.4.4.17, evaluated by the access check (`kernel/se/condexpr.c`), so rules can depend on who the user is *and* on facts about the user and the object:

- Operands: integer, string, octet string, SID and composite literals; **local** and **user** attributes (the token's security attributes); **resource** attributes (the `SYSTEM_RESOURCE_ATTRIBUTE_ACE`s of the object's SACL); device attributes (none on OnoOS, always unknown).
- Operators: `==`, `!=`, `<`, `<=`, `>`, `>=`, `Contains`, `Any_of` and their negations, `Exists`/`Not_Exists`, `Member_of`, `Member_of_Any` and their negations (device forms: unknown), `&&`, `||`, `!`.
- **Three-valued logic**: an expression is TRUE, FALSE or UNKNOWN (missing attribute, impossible comparison, malformed expression). An allow ACE applies only when TRUE; a deny ACE applies unless FALSE. A callback ACE whose data is not a conditional expression is opaque to the kernel: as an allow ACE it never applies, as a deny ACE it always does. Nothing unknown ever opens anything.
- Bounds: no allocation, no recursion, a 16-entry operand stack, composites of at most 64 literals (not nested), every read checked against the ACE's end. Fuzzed by `tests/fuzz/fuzz_condexpr`, which also checks that the access check agrees with the evaluator.
- OnoOS choices: strings compare without ASCII case unless the attribute is case sensitive; SIDs and octet strings only compare for equality; ordering a set is UNKNOWN; a disabled attribute is absent and a deny-only one is seen by deny ACEs only.

**Security attributes** (claims) of a token are set with `NtSetInformationToken(TokenSecurityAttributes)` (`SeTcbPrivilege`; the whole set is replaced) and read with `NtQueryInformationToken(TokenSecurityAttributes)`, both as `CLAIM_SECURITY_ATTRIBUTES_INFORMATION` version 1 (integers, booleans, strings, SIDs and octet strings; FQBN values are refused). At most 64 attributes of 64 values, unique names of up to 256 characters. The kernel keeps them in one immutable block shared by the copies of a token. **Resource attributes** are read and changed with `ATTRIBUTE_SECURITY_INFORMATION` (`READ_CONTROL` / `WRITE_DAC`, no `SeSecurityPrivilege`). Callback and resource attribute ACEs are kept, copied and inherited with their data.

## Object manager

- **Opening** (by name, by pointer, `OBJ_OPENIF` on an existing name): access check with the caller's token; the handle stores the granted rights. **Using** a handle checks the rights it was opened with (as before).
- **Creating**: inserting a name needs `DIRECTORY_CREATE_OBJECT` (or `DIRECTORY_CREATE_SUBDIRECTORY`) on the parent directory; the object then gets its descriptor before it becomes visible. The creator's handle gets the rights it asked for, whatever the new descriptor says (as documented for NT).
- **Duplicating** a handle with more rights than the source handle is an access check against the object.
- **Namespace**: `\` and everything created at boot (`\ObjectTypes`, `\Device`, `\GLOBAL??`, symbolic links, …) are read and traverse only for Everyone, full control for SYSTEM and Administrators. `\BaseNamedObjects` also lets everyone create objects and subdirectories (medium integrity, so low-integrity processes cannot). Directory traversal is not checked (every token holds `SeChangeNotifyPrivilege`, "bypass traverse checking").

## System services

`NtOpenProcessToken(Ex)`, `NtOpenThreadToken(Ex)` (with `OpenAsSelf`), `NtQueryInformationToken` (user, groups, privileges, owner, primary group, default DACL, source, type, impersonation level, statistics, restricted SIDs, session, groups and privileges, sandbox-inert, origin, elevation and elevation type, linked token, has-restrictions, integrity level, mandatory policy, and the always-zero app-container/virtualisation/UI-access classes), `NtSetInformationToken` (owner, primary group, default DACL, integrity level: lowering always, raising with `SeTcbPrivilege`; mandatory policy, session and origin with `SeTcbPrivilege`; linked token with `SeCreateTokenPrivilege`), `NtAdjustGroupsToken` (enable, disable, reset to default, previous state; mandatory groups stay enabled, deny-only groups stay off; all or nothing), `NtCreateToken`, `NtFilterToken`, `NtCompareTokens`, `NtAllocateLocallyUniqueId`, `NtSetInformationThread(ThreadImpersonationToken)`, `NtImpersonateThread`, `NtImpersonateAnonymousToken`, `NtAccessCheckByType`, `NtAccessCheckByTypeResultList`, `NtAdjustTokenPrivileges` (enable, disable, remove, disable all, previous state, `STATUS_NOT_ALL_ASSIGNED`), `NtDuplicateToken` (primary or impersonation, level from the quality of service, effective-only), `NtAccessCheck`, `NtPrivilegeCheck`, `NtQuerySecurityObject`, `NtSetSecurityObject` (owner, group, DACL, SACL, label; protected/unprotected flags).

ntdll also exports the `Rtl*` routines of `rtlsec.h` (including `RtlAddAccessAllowedObjectAce` / `RtlAddAccessDeniedObjectAce`), `RtlAdjustPrivilege` and `RtlImpersonateSelf`. `OBJECT_ATTRIBUTES.SecurityDescriptor` and `SecurityQualityOfService` are now accepted by every service that takes object attributes.

## Ports (ALPC)

Local procedure calls between processes (`kernel/lpc/alpc.c`, `include/onoos/ntlpcapi.h`), written from the public descriptions of NT's (advanced) local procedure call facility (Windows Internals, "Advanced Local Procedure Call"). Services `NtAlpcCreatePort`, `NtAlpcConnectPort`, `NtAlpcAcceptConnectPort`, `NtAlpcSendWaitReceivePort`, `NtAlpcImpersonateClientOfPort`, `NtAlpcDisconnectPort` (0x51-0x56). The structures are OnoOS's own; only what is listed here is implemented (no views, no completion lists, no server-to-client datagrams).

- **Objects** (type `ALPC Port`, security required): a server creates a named **connection port**, usually in `\RPC Control` (everyone may create objects there, not subdirectories). Connecting needs `PORT_CONNECT` on it. An accepted connection has two **communication ports**, the client's and the server's; closing or disconnecting either ends the connection, and the server is told with an `LPC_PORT_CLOSED` message that carries the context it gave at acceptance. Closing the connection port's last handle ends every connection through it.
- **Messages**: a 40-byte `PORT_MESSAGE` header and at most 4 KiB in all (a port may ask for less; the smaller of client and server limit applies). The kernel sets the type, the sender (`ClientId`) and the message id; lengths are checked and user data is copied once. A client sends requests (`ALPC_MSGFLG_SYNC_REQUEST`: it waits for the reply) and datagrams; the server receives everything on its connection port and replies by message id. A reply goes only to the thread that waits for it; a request whose sender gave up (timeout, alert) or died is dropped when replied to, and a thread that dies while waiting leaves nothing behind (`AlpcRundownThread`). A request that does not fit the receive buffer stays queued. Queues are bounded (256 messages).
- **Identity**: `RequiredServerSid` makes a connection fail (`STATUS_SERVER_SID_MISMATCH`) unless the server's process runs as that user, so a client cannot be fooled by a port someone else created first. The server sees the client only as the client's `SECURITY_QUALITY_OF_SERVICE` allows (`NtAlpcImpersonateClientOfPort`, through the client contexts above): static tracking captures the client's token at connection, dynamic tracking uses the sending thread's token at each request. Without one, the default is **identification, static**: the server can tell who the client is, not act as it.
- **Handles**: the only message attribute is a handle. The kernel duplicates it into the receiver with at most the access the sender's handle had.

## Logon service (LSA)

The LSA is its own process, `ONOLSA.EXE` (`programs/onolsa`), started by the kernel as SYSTEM before onoinit and stopped after the boot programs. It serves `\RPC Control\OnoLsa` (`lsaproto.h`: one fixed-size request per call); clients connect with `RequiredServerSid` = SYSTEM. It identifies each caller by impersonating it (identification level is enough): adding accounts, logons, logoffs and the self-test hook need `SeTcbPrivilege` (held); changing a password needs the current password, and a reset without it needs `SeTcbPrivilege`. A logon's token comes back as a handle attribute of the reply. From the Microsoft Learn documentation of `LsaLogonUser`, `LogonUser`, "Logon Sessions", "How User Account Control works" and "Well-known SIDs":

- **Accounts**: a bounded table (16) with the built-in service accounts LocalService (`S-1-5-19`) and NetworkService (`S-1-5-20`), and local accounts `S-1-5-21-0-0-0-RID` (RID 1000 or more; the machine domain is a fixed placeholder for now) added as standard users or administrators with a password. Names are 1 to 32 printable ASCII characters, compared without case.
- **Credential store** (`credstore.c`): per account, `K = Argon2id(password, salt, AD = context ‖ RID ‖ name)` (RFC 9106; 19 MiB, 2 passes, 1 lane, 16-byte random salt), and the account's 32-byte random **master key** sealed with AES-256-GCM under `K` (random 96-bit nonce; the record header with every algorithm id and parameter is authenticated data, so weaker parameters cannot be swapped in). A password is right exactly when the tag verifies. Changing the password re-seals the same master key; a reset makes a new one (secrets protected by the old key are lost, as with a Windows password reset). Every secret is wiped after use; secrets never travel back in replies. Records are kept in the LSA's memory for now (no writable system volume yet); the layout is fixed for storage. The store tests itself when the LSA starts.
- Every failure to prove an identity, unknown account and account without a password included, is `STATUS_LOGON_FAILURE`, so accounts cannot be enumerated; a logon type the account does not have is `STATUS_LOGON_TYPE_NOT_GRANTED`.
- **Interactive logon**: a new logon session (`NtCreateLogonSession`) and a primary token for it with the user, Everyone, LOCAL, INTERACTIVE, Authenticated Users, Users, a fresh **logon SID** `S-1-5-5-X-Y` (`SE_GROUP_LOGON_ID`), the integrity level, the privileges of the account's role (never `SeAuditPrivilege`), and a default DACL giving the user and SYSTEM full control and the logon SID read and execute. An **administrator** also gets Administrators, and the session runs with the limited (`LUA_TOKEN`) copy of that token, linked to the full high-integrity one: only the system can get the full token back.
- **Service logon** (LocalService, NetworkService): the account's well-known session, system integrity, no secret accepted.
- **Least privilege inside the LSA**: `SeTcbPrivilege` and `SeCreateTokenPrivilege` are turned on only around the calls that need them, by scope guards. A logon in progress is a scope guard too: unless it completes, its token handles are closed and the session it created is ended, whatever step failed. Logoff ends only sessions the LSA's own logons made.
- onoinit tests all of this through the port: required server SID, refused logons (wrong or shortened password, account without one, unknown account, wrong type), user, administrator and service logons, a standard user refused account creation and password reset but allowed to change its own password, logoff, logons that fail half way, and the port rules (lengths, unknown message ids, connection time-out, disconnection). The kernel checks that the LSA is still running when the boot programs end.

## Consent prompts (User Account Control)

From the Microsoft Learn description of User Account Control ("How User Account Control works": consent prompt, credential prompt, secure desktop); the implementation is OnoOS's own.

- **Secure prompt** (`kernel/se/prompt.c`, service `NtSecurePrompt`, 0x58, `ONO_SECURE_PROMPT` in `ntseapi.h`): the kernel itself asks the person at the console. It is OnoOS's secure desktop: no program can open the keyboard, so none can answer a prompt or read what is typed into it; while a prompt shows, the kernel owns the keyboard (`IoAcquireSecureConsole`) and `NtDisplayString` waits, so nothing is drawn over it; keys typed before it appeared are thrown away. The program named on the prompt is the one that sent the request, found by the kernel from the port (`AlpcReferenceRequestSender`), never a name the asker supplies. Only a caller with `SeTcbPrivilege` enabled, not restricted, not filtered and not sandboxed (in practice the LSA) may ask, and only about a request still waiting on one of its ports. Every prompt has a time-out (30 s by default, at most 120 s): no answer is a refusal. Without a keyboard the answer is `STATUS_DEVICE_NOT_READY`, a refusal too. A password is shown as stars and wiped from kernel memory after use.
- **Consent prompt**: an administrator working with the limited token asks the LSA to elevate (`LsaCallElevate`); after **Y**, the LSA hands back a copy of that session's full token (it keeps each administrator session's full token for this until logoff). **N**, Esc or the time-out refuse it (`STATUS_CANCELLED`).
- **Credential prompt**: anyone else (a standard user) gets a prompt for an administrator's name and password; the LSA checks them against the credential store, logs that administrator on in a session of its own and hands back its full token. A wrong password and a non-administrator account are the same `STATUS_LOGON_FAILURE`.
- **Who may ask**: a caller that already is an administrator (full token, or Administrators enabled) gets `STATUS_INVALID_PARAMETER`, without a prompt; a restricted, AppContainer or below-medium caller gets `STATUS_ACCESS_DENIED`, without a prompt: a sandbox never obtains an administrator's token, even with the person's consent.
- **What the token is for**: the reply carries a primary token handle with `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY`, the input of a future "start a program with this token" step. The requester's own threads cannot act as it: impersonating a token of higher integrity than the process gives identification only (see *Impersonation*). Programs are still started by the kernel only, so nothing runs elevated yet.
- **Tests**: onoinit asks for three elevations at every boot; with nobody at the keyboard they time out and are denied. `tools/uac-test.sh ISO` answers them through the QEMU monitor (an early "n" that must be ignored, then Y, N, and an administrator's name and password typed on the AZERTY layout) and checks the tokens issued: full, high integrity, the right user and session.

## Fuzzing the security code

`tools/fuzz-host.sh` builds `tests/fuzz/fuzz_security` (descriptor capture, `SeAccessCheck`, `SeAccessCheckByType` over arbitrary object type trees, inheritance, query and set, on arbitrary tokens, restricted ones included) and `fuzz_rtlsec` with libFuzzer, ASan and UBSan. Seed inputs are versioned in `tests/fuzz/corpus/<target>/` (raw libFuzzer inputs, named by their SHA-1) and replayed before each run; the security seeds cover deep and invalid object type trees, object ACEs with restricted tokens, a LUA token's deny-only Administrators group with inheritance, and restricting SIDs that name a deny-only group.

## App Sandbox

Each installed application runs with its own SID, a restricted token, its own named-object directory and data folder, and explicit permissions; see [APP-SANDBOX.md](APP-SANDBOX.md).

## Code integrity

Kernel-mode images (the kernel and every driver) must be signed; see
[CODE-INTEGRITY.md](CODE-INTEGRITY.md).

## Not done yet

Starting a program with an elevated token (programs are started by the kernel only); a graphical secure desktop (the prompt uses the boot console); storing the credential records on disk (needs a writable system volume); several threads in the LSA (one call at a time today); views and completion lists for ports; auditing (deliberately absent).
