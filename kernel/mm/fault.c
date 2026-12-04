// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later

#include <onoos/mm.h>

NTSTATUS MmAccessFault(uint64_t ErrorCode, uint64_t Address, KPROCESSOR_MODE Mode, KTRAP_FRAME *Frame)
{
    return STATUS_ACCESS_VIOLATION;
}

bool MiFixupUserAccess(KTRAP_FRAME *Frame)
{
    return false;
}
