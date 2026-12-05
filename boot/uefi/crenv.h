// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// UEFI side of the crypto provider environment (crenv.c).

#ifndef ONOOS_UEFI_CRENV_H
#define ONOOS_UEFI_CRENV_H

#include <stdbool.h>
#include <stddef.h>
#include "efi.h"

void CrUefiInitialize(EFI_SYSTEM_TABLE *SystemTable);
// Raw bytes from EFI_RNG_PROTOCOL; false if the firmware has none.
bool CrUefiFirmwareRandom(void *Buffer, size_t Length);

#endif
