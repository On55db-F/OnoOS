// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// User-mode process and thread environment blocks (PEB, TEB), as built by the
// kernel for every new process and read by ntdll.
//
// Only the fields OnoOS uses so far are named. Their offsets are the ones
// documented for x64 Windows (NT_TIB on Microsoft Learn, and the PEB/TEB
// declarations of winternl.h), because existing software reads some of them
// directly (for example GS:[0x30] for the TEB and GS:[0x60] for the PEB).
// Unnamed space is reserved and zero.

#ifndef ONOOS_PEB_H
#define ONOOS_PEB_H

#include <stdint.h>

typedef struct _ONOOS_PEB {
    uint8_t  InheritedAddressSpace;          // 0x00
    uint8_t  ReadImageFileExecOptions;       // 0x01
    uint8_t  BeingDebugged;                  // 0x02
    uint8_t  BitField;                       // 0x03
    uint32_t Padding0;                       // 0x04
    void    *Mutant;                         // 0x08
    void    *ImageBaseAddress;               // 0x10
    void    *Ldr;                            // 0x18 PEB_LDR_DATA (filled by ntdll)
    void    *ProcessParameters;              // 0x20
    void    *SubSystemData;                  // 0x28
    void    *ProcessHeap;                    // 0x30
    uint8_t  Reserved0[0xB8 - 0x38];
    uint32_t NumberOfProcessors;             // 0xB8
    uint32_t NtGlobalFlag;                   // 0xBC
    uint8_t  Reserved1[0x118 - 0xC0];
    // NT version the process sees (include/onoos/ntversion.h). RtlGetVersion
    // and GetVersionEx read these, so a compatibility layer can change what
    // one process is told without touching the rest of the system.
    uint32_t OSMajorVersion;                 // 0x118
    uint32_t OSMinorVersion;                 // 0x11C
    uint16_t OSBuildNumber;                  // 0x120
    uint16_t OSCSDVersion;                   // 0x122
    uint32_t OSPlatformId;                   // 0x124
    uint32_t ImageSubsystem;                 // 0x128 PE optional header of the executable
    uint32_t ImageSubsystemMajorVersion;     // 0x12C
    uint32_t ImageSubsystemMinorVersion;     // 0x130
    uint32_t Padding1;
    uint8_t  Reserved2[0x1000 - 0x138];
} ONOOS_PEB;

typedef struct _ONOOS_TEB {
    // NT_TIB
    void    *ExceptionList;                  // 0x00
    void    *StackBase;                      // 0x08 (highest address + 1)
    void    *StackLimit;                     // 0x10 (lowest committed address)
    void    *SubSystemTib;                   // 0x18
    void    *FiberData;                      // 0x20
    void    *ArbitraryUserPointer;           // 0x28
    struct _ONOOS_TEB *Self;                 // 0x30
    // TEB
    void    *EnvironmentPointer;             // 0x38
    uint64_t UniqueProcess;                  // 0x40 CLIENT_ID
    uint64_t UniqueThread;                   // 0x48
    void    *ActiveRpcHandle;                // 0x50
    void    *ThreadLocalStoragePointer;      // 0x58
    ONOOS_PEB *ProcessEnvironmentBlock;      // 0x60
    uint32_t LastErrorValue;                 // 0x68
    uint32_t Padding0;
    uint8_t  Reserved[0x2000 - 0x70];
} ONOOS_TEB;

_Static_assert(__builtin_offsetof(ONOOS_PEB, ImageBaseAddress) == 0x10, "PEB layout");
_Static_assert(__builtin_offsetof(ONOOS_PEB, ProcessParameters) == 0x20, "PEB layout");
_Static_assert(__builtin_offsetof(ONOOS_PEB, NumberOfProcessors) == 0xB8, "PEB layout");
_Static_assert(__builtin_offsetof(ONOOS_PEB, OSMajorVersion) == 0x118, "PEB layout");
_Static_assert(__builtin_offsetof(ONOOS_PEB, OSBuildNumber) == 0x120, "PEB layout");
_Static_assert(__builtin_offsetof(ONOOS_PEB, OSPlatformId) == 0x124, "PEB layout");
_Static_assert(__builtin_offsetof(ONOOS_PEB, ImageSubsystemMinorVersion) == 0x130, "PEB layout");
_Static_assert(sizeof(ONOOS_PEB) == 0x1000, "PEB size");
_Static_assert(__builtin_offsetof(ONOOS_TEB, Self) == 0x30, "TEB layout");
_Static_assert(__builtin_offsetof(ONOOS_TEB, UniqueProcess) == 0x40, "TEB layout");
_Static_assert(__builtin_offsetof(ONOOS_TEB, ProcessEnvironmentBlock) == 0x60, "TEB layout");
_Static_assert(__builtin_offsetof(ONOOS_TEB, LastErrorValue) == 0x68, "TEB layout");

// Startup information the kernel hands to ntdll!LdrInitializeThunk (in RCX)
// for the first thread of a process. Until ntdll can map DLLs itself through
// NtCreateSection/NtMapViewOfSection, the kernel maps the executable and all
// the DLLs it imports (recursively) and lists them here, dependencies before
// the modules that import them. ntdll then resolves the imports and runs the
// DLL entry points in this order. It lives in a read-only user page.
#define ONOOS_START_INFO_VERSION 1
#define ONOOS_START_MAX_MODULES  32

typedef struct {
    uint64_t Base;          // where the image is mapped
    uint64_t Size;          // SizeOfImage, page aligned
    char     Name[48];      // file name, e.g. "NTDLL.DLL" (ASCII, NUL terminated)
} ONOOS_START_MODULE;

typedef struct {
    uint32_t Version;       // ONOOS_START_INFO_VERSION
    uint32_t ModuleCount;
    uint32_t ExecutableIndex;   // index of the .EXE in Modules
    uint32_t NtdllIndex;        // index of NTDLL.DLL in Modules
    ONOOS_PEB *Peb;
    ONOOS_START_MODULE Modules[ONOOS_START_MAX_MODULES];
} ONOOS_START_INFO;

#endif
