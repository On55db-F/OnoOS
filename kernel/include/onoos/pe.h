// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Minimal PE32+ (PE/COFF) definitions, written from the public Microsoft
// "PE Format" specification. Only what the loader and kernel need.

#ifndef ONOOS_PE_H
#define ONOOS_PE_H

#include <stdint.h>

#define PE_DOS_SIGNATURE      0x5A4D      // "MZ"
#define PE_NT_SIGNATURE       0x00004550  // "PE\0\0"
#define PE_MACHINE_AMD64      0x8664
#define PE_OPT_MAGIC_PE32PLUS 0x020B

#define PE_SCN_CNT_UNINITIALIZED_DATA 0x00000080u
#define PE_SCN_MEM_EXECUTE            0x20000000u
#define PE_SCN_MEM_READ               0x40000000u
#define PE_SCN_MEM_WRITE              0x80000000u

#define PE_DIR_BASERELOC 5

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

static inline PE_SECTION_HEADER *PeFirstSection(PE_NT_HEADERS64 *Nt)
{
    return (PE_SECTION_HEADER *)((uint8_t *)&Nt->OptionalHeader +
                                 Nt->FileHeader.SizeOfOptionalHeader);
}

#endif
