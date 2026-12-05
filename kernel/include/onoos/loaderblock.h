// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot information block handed from the OnoOS UEFI loader to the kernel.
// All addresses in this block are PHYSICAL addresses. The kernel reaches them
// through the direct map (ONOOS_DIRECT_MAP_BASE + physical address).

#ifndef ONOOS_LOADERBLOCK_H
#define ONOOS_LOADERBLOCK_H

#include <stdint.h>

#define ONOOS_LOADER_BLOCK_SIGNATURE 0x4B4C424F4E4F4E4FULL  // "ONONOBLK"
#define ONOOS_LOADER_BLOCK_VERSION   4

// Virtual memory layout set up by the loader and kept by the kernel.
#define ONOOS_DIRECT_MAP_BASE  0xFFFF800000000000ULL  // all RAM, PML4 slot 256
#define ONOOS_KERNEL_BASE      0xFFFFF80000000000ULL  // kernel image, PML4 slot 496

// Memory types, numerically identical to the UEFI EFI_MEMORY_TYPE values.
enum {
    LbMemReserved = 0,
    LbMemLoaderCode = 1,
    LbMemLoaderData = 2,
    LbMemBootServicesCode = 3,
    LbMemBootServicesData = 4,
    LbMemRuntimeServicesCode = 5,
    LbMemRuntimeServicesData = 6,
    LbMemConventional = 7,
    LbMemUnusable = 8,
    LbMemAcpiReclaim = 9,
    LbMemAcpiNvs = 10,
    LbMemMmio = 11,
    LbMemMmioPortSpace = 12,
    LbMemPalCode = 13,
    LbMemPersistent = 14,
};

// Same layout as EFI_MEMORY_DESCRIPTOR. Walk the map with DescriptorSize,
// never with sizeof(), as firmware may use larger descriptors.
typedef struct {
    uint32_t Type;
    uint32_t Pad;
    uint64_t PhysicalStart;
    uint64_t VirtualStart;
    uint64_t NumberOfPages;
    uint64_t Attribute;
} LB_MEMORY_DESCRIPTOR;

#define LbPixelRgbx 0u            // byte order R, G, B, reserved
#define LbPixelBgrx 1u            // byte order B, G, R, reserved
#define LbPixelNone 0xFFFFFFFFu   // no usable linear framebuffer

typedef struct {
    uint64_t Base;              // physical address, 0 if no framebuffer
    uint64_t Size;              // bytes
    uint32_t Width;
    uint32_t Height;
    uint32_t PixelsPerScanLine;
    uint32_t PixelFormat;       // LbPixel*
} LB_FRAMEBUFFER;

// A file preloaded by the loader from \ONOOS\SYSTEM\ (fallback until the
// kernel has its own storage and file system drivers).
#define LB_BOOT_FILE_NAME_LENGTH 32
#define LB_MAX_BOOT_FILES        16

// Encrypted volumes unlocked by the loader (docs/DISK-ENCRYPTION.md).
#define LB_MAX_VOLUME_KEYS 8
typedef struct {
    uint8_t VolumeId[16];
    uint8_t MasterKey[64];      // XTS-AES-256 K1 || K2
} LB_VOLUME_KEY;

#define LB_BOOT_SECURE_BOOT  0x00000001u   // firmware Secure Boot enforced
#define LB_BOOT_ENTROPY      0x00000002u   // BootEntropy is filled
#define LB_BOOT_SYSTEM_VOLUME 0x00000004u  // kernel and boot files came from an encrypted volume
#define LB_BOOT_MEASURED     0x00000008u   // MeasurementLog is filled

typedef struct {
    char     Name[LB_BOOT_FILE_NAME_LENGTH];  // upper case, e.g. "NTDLL.DLL"
    uint64_t PhysicalBase;                    // page aligned
    uint64_t Size;                            // bytes
} LB_BOOT_FILE;

typedef struct {
    uint64_t Signature;         // ONOOS_LOADER_BLOCK_SIGNATURE
    uint32_t Version;           // ONOOS_LOADER_BLOCK_VERSION
    uint32_t Size;              // sizeof(LOADER_BLOCK)

    uint64_t KernelPhysicalBase;
    uint64_t KernelVirtualBase;
    uint64_t KernelImageSize;   // bytes, page aligned

    uint64_t MemoryMap;         // physical address of the descriptor array
    uint64_t MemoryMapSize;     // bytes
    uint64_t DescriptorSize;
    uint32_t DescriptorVersion;
    uint32_t Reserved0;

    LB_FRAMEBUFFER Framebuffer;

    uint64_t AcpiRsdp;          // physical address of the RSDP, 0 if not found
    uint32_t AcpiRevision;      // 2 if found through the ACPI 2.0+ table GUID
    uint32_t Reserved1;

    char CommandLine[256];      // ASCII, NUL terminated

    // Version 2.
    uint64_t BootFiles;         // physical address of LB_BOOT_FILE[BootFileCount]
    uint32_t BootFileCount;
    uint32_t Reserved2;

    // Version 3.
    uint64_t VolumeKeys;        // physical address of LB_VOLUME_KEY[VolumeKeyCount], 0 if none;
                                // the kernel copies and then wipes them
    uint32_t VolumeKeyCount;
    uint32_t BootFlags;         // LB_BOOT_*
    uint8_t  BootEntropy[64];   // from the firmware RNG / RDRAND, wiped by the kernel after use

    // Version 4 (docs/MEASURED-BOOT.md).
    uint64_t MeasurementLog;    // physical address of an ONO_MEASUREMENT_LOG, 0 if none
    uint32_t MinDriverSvn;      // anti-rollback: oldest driver SVN the kernel may load
    uint32_t KernelSvn;         // SVN of the running kernel's signature
    uint8_t  SystemVolumeId[16];// LB_BOOT_SYSTEM_VOLUME: the ONOVOL volume holding \SystemRoot
} LOADER_BLOCK;

#endif
