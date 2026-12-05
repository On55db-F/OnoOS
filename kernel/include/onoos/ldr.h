// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel-mode image loader (driver .sys files). Images are verified by code
// integrity, copied into nonpaged system memory, relocated, linked against
// the kernel's export table and mapped W^X: code read+execute, read-only
// data read-only, data read+write+no-execute. Nothing of the image is
// executable before every check has passed.

#ifndef ONOOS_LDR_H
#define ONOOS_LDR_H

#include <onoos/kernel.h>
#include <onoos/list.h>

typedef struct {
    LIST_ENTRY Links;            // MmLoadedModuleList
    void *Base;
    uint64_t Size;               // bytes mapped (SizeOfImage, page aligned)
    void *EntryPoint;
    char Name[32];               // file name, e.g. "ONOTEST.SYS"
    uint8_t Digest[32];          // code integrity image digest
    const char *Signer;
} LDR_MODULE;

// Loads a driver image (path as for IoLoadFile). Fails with the code
// integrity status if the image is not correctly signed.
NTSTATUS MmLoadSystemImage(const char *Path, LDR_MODULE **Module);
void MmUnloadSystemImage(LDR_MODULE *Module);

// Finds a loaded module by file name (case-insensitive), or NULL.
LDR_MODULE *MmFindLoadedModule(const char *Name);
// Module containing Address (the kernel image is not in the list), or NULL.
LDR_MODULE *MmFindModuleByAddress(const void *Address);

#endif
