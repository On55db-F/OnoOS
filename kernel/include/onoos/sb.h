// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// App Sandbox (sb/): per-application identity, token, object namespace,
// file and system-call policy. Design: docs/APP-SANDBOX.md.
//
// Cost model (performance is a hard requirement): every check happens when
// a handle is created (object open, file open) or is one bit test per
// system call. Reading, writing, mapping, waiting and GPU work on handles
// an app already holds cost exactly what they cost outside a sandbox.

#ifndef ONOOS_SB_H
#define ONOOS_SB_H

#include <onoos/se.h>
#include <onoos/appsandbox.h>
#include <onoos/syscall.h>

#define SB_SYSCALL_FILTER_BYTES ((ONOOS_SYSTEM_SERVICE_COUNT + 7) / 8)

typedef struct SB_SANDBOX {
    volatile int32_t References;
    ONO_SANDBOX_PROFILE Profile;
    uint32_t Permissions;               // ONO_SBP_*
    uint32_t AppNumber;
    char Name[ONO_SANDBOX_NAME_MAX];
    char Key[12];                       // 8 hex digits + NUL
    uint8_t AppSid[8 + 4 * 8];          // S-1-15-2-x1..x7
    WCHAR NamedObjectsPath[160];
    void *NamedObjects;                 // its private directory (referenced)
    // Bit N set: system service N may be called. Read on every system call
    // of a sandboxed process (KiSystemServiceDispatch).
    uint8_t SyscallFilter[SB_SYSCALL_FILTER_BYTES];
} SB_SANDBOX;

void SbInitSystem(void);
void SbRunSelfTests(void);

// Name: 1-63 of [A-Za-z0-9._-], compared without case (the app's identity).
NTSTATUS SbCreateSandbox(const char *Name, ONO_SANDBOX_PROFILE Profile, uint32_t Permissions, SB_SANDBOX **Sandbox);
void SbReferenceSandbox(SB_SANDBOX *Sandbox);
void SbDereferenceSandbox(SB_SANDBOX *Sandbox);

// S-1-15-2-a..g: a..g = first 28 bytes of SHA-256(lowercase name as UTF-16LE),
// read as little-endian uint32. Shared with ntdll's derivation.
NTSTATUS SbDeriveAppSid(const char *Name, uint8_t Sid[8 + 4 * 8]);

// The primary token of a process in Sandbox, built from its creator's
// token: same user and logon session, Administrators deny-only, no
// privilege but SeChangeNotifyPrivilege, the app SID as an enabled group,
// restricting SIDs and integrity from the profile, default DACL "app SID
// and SYSTEM: full control".
NTSTATUS SbCreateAppToken(SB_SANDBOX *Sandbox, TOKEN *Creator, TOKEN **Token);

// The sandbox of the current process, or NULL (not referenced: valid while
// the process lives).
SB_SANDBOX *SbCurrentSandbox(void);

// Kernel subsystems: may the current process use this permission?
// Unsandboxed processes may use all.
bool SbCheckPermission(uint32_t Permission);

// Object manager: the directory that replaces \BaseNamedObjects for the
// current process when it resolves a name from user mode, or NULL.
void *SbNamedObjectsRedirect(void);

// I/O manager: may the current (sandboxed) process open this file? Key is
// the canonical upper-case file key (IoGetFileKey). Path is the name the
// caller gave, checked for "." and ".." components before the open.
NTSTATUS SbCheckFilePath(const char *Path);
NTSTATUS SbCheckFileOpen(const char *Key, bool Write);
// The same for a given sandbox (self-tests).
NTSTATUS SbpCheckFilePath(SB_SANDBOX *Sandbox, const char *Path);
NTSTATUS SbpCheckFileOpen(SB_SANDBOX *Sandbox, const char *Key, bool Write);

// Boot: the kernel checks, then ONOSBTST.EXE in a strict sandbox (it must
// exit with STATUS_SUCCESS, else the boot stops).
void SbRunSandboxedProgramTest(void);

#endif
