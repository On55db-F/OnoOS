# Security model

This note describes the OnoOS security reference monitor: access tokens, privileges, security descriptors, the access check, and how the object manager uses them. It is for contributors and for the parts of the system that create or open objects. The headers are the reference: `include/onoos/ntseapi.h` (shared types), `include/onoos/rtlsec.h` (Rtl routines), `kernel/include/onoos/se.h` (kernel interface).

## Provenance (clean room)

Written for OnoOS from public documentation only:

- Microsoft Learn: "Access Control Model", "Access Tokens", "Security Identifiers" and "Well-known SIDs", "Security Descriptors", "Access Control Lists", "ACE Inheritance Rules", "How DACLs Control Access to an Object", "Mandatory Integrity Control", "Privilege Constants", the `TOKEN_INFORMATION_CLASS` and `SECURITY_INFORMATION` references, and the documentation of the `Nt*`/`Zw*`, `Se*` and `Rtl*` routines used here (and of the Win32 functions built on them: `OpenProcessToken`, `GetTokenInformation`, `AdjustTokenPrivileges`, `AccessCheck`, `PrivilegeCheck`, `Get/SetKernelObjectSecurity`);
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
| Access check | `kernel/se/access.c` | `SeAccessCheck`, privilege checks, integrity |
| Tokens | `kernel/se/token.c` | Token objects, well-known SIDs, system token, `SeInitSystem` |
| Services | `kernel/se/tokensvc.c` | The system services below |
| Object glue | `kernel/ob/obsec.c` | Descriptor of each object, checks on handle creation, namespace security |
| Self-tests | `kernel/se/setest.c`, `programs/onoinit` | About 50 boot checks in the kernel, and an end-to-end test from user mode |

## Tokens

A token holds the user SID, groups with their attributes (enabled, deny-only, owner, integrity), privileges with their attributes (enabled, enabled by default, removed), the default owner and primary group, the default DACL for new objects, the integrity level (an `S-1-16-X` group), the mandatory policy, the type (primary or impersonation) and impersonation level, the logon session and the source.

- **System token** (`SeSystemToken`): user `S-1-5-18` (local system), groups Administrators (owner), Everyone, Authenticated Users, integrity *System*; default owner Administrators; default DACL *SYSTEM: full control, Administrators: read and execute*; logon session `SYSTEM_LUID`; source `*SYSTEM*`. System threads and the kernel use it.
- **Every privilege, but not all enabled.** The system token holds privileges 2 to 36. Those that change the machine, read anything or bypass checks (`SeDebug`, `SeTakeOwnership`, `SeSecurity`, `SeBackup`, `SeRestore`, `SeLoadDriver`, `SeShutdown`, `SeSystemtime`, `SeRelabel`, …) start **disabled**: a component enables the one it needs (`NtAdjustTokenPrivileges`, `RtlAdjustPrivilege`) for the time it needs it. This is OnoOS's choice, for least privilege.
- **Processes** get a copy of their creator's primary token (`PsCreateUserProcess`). `onoinit` therefore runs as local system. The process and thread objects are protected by that token's default DACL.
- **Impersonation** by threads is not implemented yet: `NtOpenThreadToken` returns `STATUS_NO_TOKEN`, and checks use the process token. Impersonation tokens exist (`NtDuplicateToken`) and are what `NtAccessCheck` and `NtPrivilegeCheck` take, as documented.

## Security descriptors

Objects keep a **self-relative descriptor with a reference count**, in `OBJECT_HEADER.SecurityDescriptor`. A descriptor is never changed once built; `NtSetSecurityObject` builds a new one and swaps it in. Callers' descriptors (absolute or self-relative, from user or kernel memory) are captured with `SeCaptureSecurityDescriptor`: every part is copied, then checked again in kernel memory.

**Which objects have one.** As on NT: named objects, objects created with an explicit descriptor, and objects of types that require security (`Process`, `Thread`, `Token`, `Directory`, `SymbolicLink`). Unnamed events, mutants and so on without an explicit descriptor have none and can be opened with any valid right (only through handle duplication, since they have no name).

**Security of a new object** (`SeAssignSecurity`):

1. Owner: the explicit one if given (it must be the caller or a group with `SE_GROUP_OWNER`, unless `SeRestorePrivilege` is enabled), otherwise the token's default owner. Group: explicit, otherwise the token's primary group.
2. DACL: an explicit DACL that is not "defaulted"; otherwise the ACEs inherited from the parent directory (documented inheritance rules: `OBJECT_INHERIT_ACE`, `CONTAINER_INHERIT_ACE`, `NO_PROPAGATE_INHERIT_ACE`, `INHERIT_ONLY_ACE`, CREATOR OWNER/GROUP replaced, generic rights mapped in effective ACEs); otherwise an explicit defaulted DACL; otherwise the token's default DACL.
3. SACL: explicit ACEs (audit ACEs need `SeSecurityPrivilege`; a label above the caller's integrity needs `SeRelabelPrivilege`) plus inherited ones. A creator below medium integrity labels its objects with its own level.

Not implemented yet: merging inherited ACEs into an explicit DACL (auto-inheritance), object ACEs (`*_OBJECT_ACE_TYPE`) and callback ACEs, which never match in the access check.

## The access check

`SeAccessCheck` (`kernel/se/access.c`):

1. Generic rights are mapped with the object type's generic mapping.
2. `ACCESS_SYSTEM_SECURITY` needs `SeSecurityPrivilege` (`STATUS_PRIVILEGE_NOT_HELD` otherwise); the DACL never grants it.
3. **Mandatory integrity.** The object's level comes from its first label ACE (`SYSTEM_MANDATORY_LABEL_ACE`); without one it is medium with no-write-up. If the token's level is lower, the label's policy removes rights that the DACL cannot give back. OnoOS's definition: no-write-up removes the type's generic-write rights plus `DELETE`, `WRITE_DAC` and `WRITE_OWNER`; no-read-up and no-execute-up remove the generic read and execute rights; `READ_CONTROL` and `SYNCHRONIZE` are never removed. No-write-up applies only if the token's mandatory policy has `TOKEN_MANDATORY_POLICY_NO_WRITE_UP` (the default).
4. The owner always gets `READ_CONTROL` and `WRITE_DAC`, unless the DACL has an OWNER RIGHTS (`S-1-3-4`) ACE, which then decides. `SeTakeOwnershipPrivilege` grants `WRITE_OWNER`.
5. No DACL, or a NULL DACL: everything is granted. An empty DACL grants nothing (except point 4).
6. ACEs are read in order. An allow ACE grants the wanted rights it lists; a deny ACE naming a right still wanted denies the request. The user and enabled groups match both; deny-only groups match only deny ACEs; the integrity group never matches. Inherit-only ACEs are skipped.
7. `MAXIMUM_ALLOWED` reads every ACE and grants what was allowed before being denied.

**Kernel-mode callers are trusted**: no check unless they pass `OBJ_FORCE_ACCESS_CHECK`. User-mode requests are always checked.

## Object manager

- **Opening** (by name, by pointer, `OBJ_OPENIF` on an existing name): access check with the caller's token; the handle stores the granted rights. **Using** a handle checks the rights it was opened with (as before).
- **Creating**: inserting a name needs `DIRECTORY_CREATE_OBJECT` (or `DIRECTORY_CREATE_SUBDIRECTORY`) on the parent directory; the object then gets its descriptor before it becomes visible. The creator's handle gets the rights it asked for, whatever the new descriptor says (as documented for NT).
- **Duplicating** a handle with more rights than the source handle is an access check against the object.
- **Namespace**: `\` and everything created at boot (`\ObjectTypes`, `\Device`, `\GLOBAL??`, symbolic links, …) are read and traverse only for Everyone, full control for SYSTEM and Administrators. `\BaseNamedObjects` also lets everyone create objects and subdirectories (medium integrity, so low-integrity processes cannot). Directory traversal is not checked (every token holds `SeChangeNotifyPrivilege`, "bypass traverse checking").

## System services

`NtOpenProcessToken(Ex)`, `NtOpenThreadToken(Ex)`, `NtQueryInformationToken` (user, groups, privileges, owner, primary group, default DACL, source, type, impersonation level, statistics, session, elevation and elevation type, integrity level, mandatory policy, and the always-zero restriction/app-container/virtualisation/UI-access classes), `NtSetInformationToken` (owner, primary group, default DACL, integrity level: lowering always, raising with `SeTcbPrivilege`; mandatory policy and session with `SeTcbPrivilege`), `NtAdjustTokenPrivileges` (enable, disable, remove, disable all, previous state, `STATUS_NOT_ALL_ASSIGNED`), `NtDuplicateToken` (primary or impersonation, level from the quality of service, effective-only), `NtAccessCheck`, `NtPrivilegeCheck`, `NtQuerySecurityObject`, `NtSetSecurityObject` (owner, group, DACL, SACL, label; protected/unprotected flags).

ntdll also exports the `Rtl*` routines of `rtlsec.h` and `RtlAdjustPrivilege`. `OBJECT_ATTRIBUTES.SecurityDescriptor` and `SecurityQualityOfService` are now accepted by every service that takes object attributes.

## Code integrity

Kernel-mode images (the kernel and every driver) must be signed; see
[CODE-INTEGRITY.md](CODE-INTEGRITY.md).

## Not done yet

Thread impersonation (`NtSetInformationThread(ThreadImpersonationToken)`, `NtImpersonateThread`), `NtCreateToken` and logon sessions (no users other than SYSTEM exist yet), restricted tokens and `NtFilterToken`, linked (elevated/limited) tokens, AppContainer, object and callback ACEs, auto-inheritance when a parent's DACL changes, auditing (deliberately absent).
