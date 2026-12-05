// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// PE32+ image helpers for user-mode process creation (mm/image.c).

#ifndef ONOOS_IMAGE_H
#define ONOOS_IMAGE_H

#include <onoos/kernel.h>
#include <onoos/pe.h>

#define MI_MAX_IMAGE_SIZE (256ULL << 20)

NTSTATUS MiValidateImage(const void *File, uint64_t FileSize, const PE_NT_HEADERS64 **Nt);
NTSTATUS MiValidateImageHeaders(const void *Headers, uint64_t HeaderBytes, uint64_t FileSize,
                                const PE_NT_HEADERS64 **Nt);
NTSTATUS MiRelocateImageView(const uint8_t *SystemView, uint64_t SizeOfImage, uint64_t UserBase);
void MiLayOutImage(const void *File, const PE_NT_HEADERS64 *Nt, uint8_t *Image);
NTSTATUS MiRelocateImage(uint8_t *Image, uint64_t SizeOfImage, uint64_t NewBase);
NTSTATUS MiEnumerateImports(uint8_t *Image, uint64_t SizeOfImage,
                            NTSTATUS (*Callback)(void *Context, const char *DllName), void *Context);
uint32_t MiFindExportRva(uint8_t *Image, uint64_t SizeOfImage, const char *Name);
bool MiImageIsCetCompatible(uint8_t *Image, uint64_t SizeOfImage);
uint32_t MiSectionProtection(uint32_t Characteristics, const char *ImageName);

#endif
