// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Shared by the onoinit sources: output and the end-to-end security tests
// kept outside onoinit.c (sectests.c).

#ifndef ONOINIT_H
#define ONOINIT_H

#include <onoos/ntapi.h>

void Print(const char *Format, ...);

#define TEST_FAIL(What) do { Print("onoinit: security check failed: %s\n", What); return false; } while (0)

// sectests.c
bool CheckAppContainers(void);
bool CheckConditionalAces(void);
// nt10tests.c
bool CheckNt10(void);

#endif
