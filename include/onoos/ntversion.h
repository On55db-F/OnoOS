// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// The NT version OnoOS implements and reports to applications.
//
// OnoOS targets the NT 10.0 interface (the Windows 10 and Windows 11 API
// level), not NT 6.x: recent applications, games and toolkits check for
// 10.0 and for a minimum build number before using modern features, and
// refuse to run, or fall back to slower code paths, on anything older.
//
// The build number is the API level OnoOS aims at, the one of the 10.0.26100
// Windows SDK. Applications compare it with documented thresholds (10240 =
// first NT 10.0 release, 22000 = first Windows 11 build). It says which
// interfaces programs may expect, not that OnoOS contains Windows code.
//
// Where it shows up (all kept in step by these constants):
//   - PEB OSMajorVersion/OSMinorVersion/OSBuildNumber/OSPlatformId
//     (RtlGetVersion, GetVersionEx);
//   - KUSER_SHARED_DATA NtMajorVersion/NtMinorVersion/NtBuildNumber/
//     NtProductType (include/onoos/kuser.h);
//   - RtlGetNtVersionNumbers, RtlVerifyVersionInfo (ntdll);
//   - the image loader: an executable whose subsystem version is newer
//     than 10.0 is refused, as on NT 10.0.

#ifndef ONOOS_NTVERSION_H
#define ONOOS_NTVERSION_H

#define ONOOS_NT_MAJOR_VERSION      10u
#define ONOOS_NT_MINOR_VERSION      0u
#define ONOOS_NT_BUILD_NUMBER       26100u
#define ONOOS_NT_CSD_VERSION        0u          // no service packs on NT 10.0

// RtlGetNtVersionNumbers marks a release ("free") build in the top nibble.
#define ONOOS_NT_BUILD_FREE_MARK    0xF0000000u

// Documented constants (OSVERSIONINFOEXW on Microsoft Learn).
#define VER_PLATFORM_WIN32_NT       2u
#define VER_NT_WORKSTATION          1u
#define VER_NT_DOMAIN_CONTROLLER    2u
#define VER_NT_SERVER               3u
#define VER_SUITE_SINGLEUSERTS      0x0100u

#define ONOOS_NT_PRODUCT_TYPE       VER_NT_WORKSTATION
#define ONOOS_NT_SUITE_MASK         VER_SUITE_SINGLEUSERTS

// The newest subsystem version (PE optional header) the loader accepts.
#define ONOOS_NT_MAX_SUBSYSTEM_MAJOR ONOOS_NT_MAJOR_VERSION
#define ONOOS_NT_MAX_SUBSYSTEM_MINOR ONOOS_NT_MINOR_VERSION

// PROCESSOR_ARCHITECTURE_AMD64 (SYSTEM_INFO on Microsoft Learn).
#define PROCESSOR_ARCHITECTURE_AMD64 9u

// RtlGetVersion / RtlVerifyVersionInfo (OSVERSIONINFOW, OSVERSIONINFOEXW and
// VerifyVersionInfo on Microsoft Learn).
#ifndef ONOOS_NTVERSION_CONSTANTS_ONLY
#include <onoos/ntdef.h>

typedef struct {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW;

typedef struct {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
    USHORT wServicePackMajor;
    USHORT wServicePackMinor;
    USHORT wSuiteMask;
    uint8_t wProductType;
    uint8_t wReserved;
} RTL_OSVERSIONINFOEXW;

_Static_assert(sizeof(RTL_OSVERSIONINFOW) == 276, "RTL_OSVERSIONINFOW layout");
_Static_assert(sizeof(RTL_OSVERSIONINFOEXW) == 284, "RTL_OSVERSIONINFOEXW layout");
#endif

// VerifyVersionInfo type bits and conditions.
#define VER_MINORVERSION        0x01u
#define VER_MAJORVERSION        0x02u
#define VER_BUILDNUMBER         0x04u
#define VER_PLATFORMID          0x08u
#define VER_SERVICEPACKMINOR    0x10u
#define VER_SERVICEPACKMAJOR    0x20u
#define VER_SUITENAME           0x40u
#define VER_PRODUCT_TYPE        0x80u
#define VER_EQUAL               1u
#define VER_GREATER             2u
#define VER_GREATER_EQUAL       3u
#define VER_LESS                4u
#define VER_LESS_EQUAL          5u
#define VER_AND                 6u
#define VER_OR                  7u

#endif
