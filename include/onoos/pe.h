// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Minimal PE32+ (PE/COFF) definitions, written from the public Microsoft
// "PE Format" specification. Only what the boot loader, the kernel image
// mapper and the ntdll loader need. Shared by the kernel and user mode, hence
// in include/ (LGPL-2.1-or-later).

#ifndef ONOOS_PE_H
#define ONOOS_PE_H

#include <stdint.h>

#define PE_DOS_SIGNATURE      0x5A4D      // "MZ"
#define PE_NT_SIGNATURE       0x00004550  // "PE\0\0"
#define PE_MACHINE_AMD64      0x8664
#define PE_OPT_MAGIC_PE32PLUS 0x020B

#define PE_MACHINE_I386      0x014C
#define PE_OPT_MAGIC_PE32     0x010B

// FileHeader.Characteristics
#define PE_FILE_EXECUTABLE_IMAGE      0x0002u
#define PE_FILE_RELOCS_STRIPPED       0x0001u
#define PE_FILE_DLL                   0x2000u

// OptionalHeader.DllCharacteristics
#define PE_DLLCHAR_HIGH_ENTROPY_VA    0x0020u
#define PE_DLLCHAR_DYNAMIC_BASE       0x0040u
#define PE_DLLCHAR_FORCE_INTEGRITY    0x0080u
#define PE_DLLCHAR_NX_COMPAT          0x0100u

// Debug directory entries (28 bytes each). Type EX_DLLCHARACTERISTICS holds
// a 32-bit flag word, the "extended DLL characteristics" (PE/COFF spec).
#define PE_DEBUG_DIRECTORY_SIZE                28
#define PE_DEBUG_TYPE_EX_DLLCHARACTERISTICS    20
#define PE_DLLCHAR_EX_CET_COMPAT               0x0001u   // /CETCOMPAT: works with shadow stacks

// OptionalHeader.Subsystem
#define PE_SUBSYSTEM_NATIVE           1
#define PE_SUBSYSTEM_WINDOWS_GUI      2
#define PE_SUBSYSTEM_WINDOWS_CUI      3

#define PE_SCN_CNT_UNINITIALIZED_DATA 0x00000080u
#define PE_SCN_MEM_EXECUTE            0x20000000u
#define PE_SCN_MEM_READ               0x40000000u
#define PE_SCN_MEM_WRITE              0x80000000u

#define PE_DIR_EXPORT    0
#define PE_DIR_IMPORT    1
#define PE_DIR_BASERELOC 5
#define PE_DIR_DEBUG     6
#define PE_DIR_LOAD_CONFIG 10
#define PE_DIR_IAT       12

// Load configuration directory (PE/COFF specification), up to the stack
// cookie: the fields after it are optional and not used yet.
typedef struct {
    uint32_t Size;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t GlobalFlagsClear;
    uint32_t GlobalFlagsSet;
    uint32_t CriticalSectionDefaultTimeout;
    uint64_t DeCommitFreeBlockThreshold;
    uint64_t DeCommitTotalFreeThreshold;
    uint64_t LockPrefixTable;
    uint64_t MaximumAllocationSize;
    uint64_t VirtualMemoryThreshold;
    uint64_t ProcessAffinityMask;
    uint32_t ProcessHeapFlags;
    uint16_t CSDVersion;
    uint16_t DependentLoadFlags;
    uint64_t EditList;
    uint64_t SecurityCookie;            // VA of the image's /GS cookie
} PE_LOAD_CONFIG_DIRECTORY64;

_Static_assert(__builtin_offsetof(PE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) == 0x58,
               "SecurityCookie is at offset 0x58 in the 64-bit load configuration");

// Control-flow guard fields of the 64-bit load configuration (offsets: the
// structure above stops at SecurityCookie).
#define PE_LOAD_CONFIG_GUARD_CHECK_FUNCTION    0x70   // VA of the check function pointer
#define PE_LOAD_CONFIG_GUARD_DISPATCH_FUNCTION 0x78   // VA of the dispatch function pointer
#define PE_LOAD_CONFIG_GUARD_FUNCTION_TABLE    0x80   // VA of the valid call targets (RVAs)
#define PE_LOAD_CONFIG_GUARD_FUNCTION_COUNT    0x88
#define PE_LOAD_CONFIG_GUARD_FLAGS             0x90
#define PE_LOAD_CONFIG_GUARD_END               0x94
#define PE_GUARD_CF_INSTRUMENTED               0x00000100u
#define PE_GUARD_CF_FUNCTION_TABLE_PRESENT     0x00000400u
#define PE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT  28   // extra bytes per table entry, in the top 4 bits

// The value a /GS cookie has in the file, before the loader replaces it.
#define PE_DEFAULT_SECURITY_COOKIE 0x00002B992DDFA232ULL

#define PE_REL_BASED_ABSOLUTE 0
#define PE_REL_BASED_DIR64    10

typedef struct {
    uint16_t Magic;            // PE_DOS_SIGNATURE
    uint16_t Unused[29];
    uint32_t PeHeaderOffset;   // e_lfanew
} PE_DOS_HEADER;

typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} PE_FILE_HEADER;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t Size;
} PE_DATA_DIRECTORY;

typedef struct {
    uint16_t Magic;
    uint8_t  MajorLinkerVersion;
    uint8_t  MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    PE_DATA_DIRECTORY DataDirectory[16];
} PE_OPTIONAL_HEADER64;

typedef struct {
    uint32_t Signature;
    PE_FILE_HEADER FileHeader;
    PE_OPTIONAL_HEADER64 OptionalHeader;
} PE_NT_HEADERS64;

typedef struct {
    char     Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} PE_SECTION_HEADER;

typedef struct {
    uint32_t PageRva;
    uint32_t BlockSize;
    // Followed by uint16_t entries: type in the top 4 bits, offset in the low 12.
} PE_BASE_RELOCATION_BLOCK;

typedef struct {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;                  // RVA of the DLL name
    uint32_t Base;                  // first ordinal
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;    // RVA of uint32_t[NumberOfFunctions]
    uint32_t AddressOfNames;        // RVA of uint32_t[NumberOfNames], sorted
    uint32_t AddressOfNameOrdinals; // RVA of uint16_t[NumberOfNames]
} PE_EXPORT_DIRECTORY;

typedef struct {
    uint32_t OriginalFirstThunk;    // RVA of the import lookup table
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;                  // RVA of the DLL name
    uint32_t FirstThunk;            // RVA of the import address table
} PE_IMPORT_DESCRIPTOR;

#define PE_IMPORT_BY_ORDINAL64 0x8000000000000000ULL

typedef struct {
    uint16_t Hint;
    char     Name[1];               // NUL terminated
} PE_IMPORT_BY_NAME;

static inline PE_SECTION_HEADER *PeFirstSection(PE_NT_HEADERS64 *Nt)
{
    return (PE_SECTION_HEADER *)((uint8_t *)&Nt->OptionalHeader +
                                 Nt->FileHeader.SizeOfOptionalHeader);
}

#endif
