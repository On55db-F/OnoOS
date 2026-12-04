// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// ntdll internal declarations.

#ifndef ONOOS_NTDLLP_H
#define ONOOS_NTDLLP_H

#define ONOOS_BUILDING_NTDLL 1
#include <onoos/ntapi.h>
#include <onoos/pe.h>

#define NORETURN __attribute__((noreturn))

// Prints an ASCII message on the boot console through NtDisplayString.
void LdrpDisplay(const char *Format, ...);

#endif
