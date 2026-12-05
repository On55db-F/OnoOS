// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoOS App Sandbox: types shared by the kernel and user mode.
// Design and rules: docs/APP-SANDBOX.md.
//
// Every installed application runs with its own identity (an app SID,
// S-1-15-2-...), a token restricted to that identity, its own named-object
// directory and its own data folder. What it may reach beyond that is a set
// of explicit permissions, all off by default except where its profile says
// otherwise. The profile picks how strict the sandbox is: strict for modern
// applications, compat for legacy ones, performance for games and heavy
// professional suites (full GPU, separate from the user's daily data).

#ifndef ONOOS_APPSANDBOX_H
#define ONOOS_APPSANDBOX_H

#include <onoos/ntdef.h>

// Profiles, strictest first. A child process can only stay in its parent's
// sandbox (same app, same or fewer permissions): a sandbox is never left.
typedef enum {
    OnoSandboxNone = 0,             // not sandboxed (system components)
    OnoSandboxStrict = 1,           // modern apps: Low integrity, only its own SID opens objects
    OnoSandboxCompat = 2,           // legacy apps: Medium integrity, shared system objects readable
    OnoSandboxPerformance = 3,      // games/pro suites: like compat + full GPU, own compartment
    OnoSandboxProfileCount
} ONO_SANDBOX_PROFILE;

// Permissions (explicit grants). Kernel subsystems test them with
// SbCheckPermission; user-mode brokers read them from the sandbox
// information below.
#define ONO_SBP_NETWORK_CLIENT      0x00000001u // outgoing connections to the internet
#define ONO_SBP_NETWORK_SERVER      0x00000002u // listening sockets
#define ONO_SBP_LOCAL_NETWORK       0x00000004u // LAN and loopback to other programs
#define ONO_SBP_CAMERA              0x00000008u
#define ONO_SBP_MICROPHONE          0x00000010u
#define ONO_SBP_LOCATION            0x00000020u
#define ONO_SBP_DEVICES             0x00000040u // USB, Bluetooth, serial, HID beyond keyboard/mouse
#define ONO_SBP_CLIPBOARD_READ      0x00000080u // read the clipboard without a user paste
#define ONO_SBP_SHARED_FOLDERS      0x00000100u // the user's Documents/Pictures/... (not other apps' data)
#define ONO_SBP_REMOVABLE_STORAGE   0x00000200u
#define ONO_SBP_GPU_FULL            0x00000400u // full GPU (compute, all engines); basic rendering is always allowed
#define ONO_SBP_BACKGROUND          0x00000800u // keep running when no window is shown
#define ONO_SBP_NOTIFICATIONS       0x00001000u
#define ONO_SBP_SCREEN_CAPTURE      0x00002000u // read other windows' pixels
#define ONO_SBP_INPUT_INJECTION     0x00004000u // send input to other apps' windows (accessibility tools)
#define ONO_SBP_RAW_DEVICES         0x00008000u // open \Device\... volumes directly (never for apps)
#define ONO_SBP_ALL                 0x0000FFFFu

// NtQueryInformationProcess class, private to OnoOS (Windows classes are
// below 0x10000). Needs PROCESS_QUERY_LIMITED_INFORMATION.
#define ProcessOnoAppSandboxInformation 0x10001

#define ONO_SANDBOX_NAME_MAX 64     // app names: 1-63 characters [A-Za-z0-9._-]

typedef struct {
    ULONG Profile;                  // ONO_SANDBOX_PROFILE; OnoSandboxNone: the rest is zero
    ULONG Permissions;              // ONO_SBP_*
    ULONG AppNumber;                // unique for this boot, never reused
    ULONG Reserved;
    char AppName[ONO_SANDBOX_NAME_MAX];     // e.g. "org.example.editor"
    char AppKey[12];                // 8 hex digits: name of the data folder (\SystemRoot\APPS\<key>)
    UCHAR AppSid[8 + 4 * 8];        // S-1-15-2-a-b-c-d-e-f-g
    WCHAR NamedObjects[160];        // the app's object directory, NUL-terminated
} ONO_APP_SANDBOX_INFORMATION;

#endif
