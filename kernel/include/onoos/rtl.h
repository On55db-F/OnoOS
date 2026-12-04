// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel runtime library: counted UTF-16 strings.

#ifndef ONOOS_RTL_H
#define ONOOS_RTL_H

#include <onoos/kernel.h>
#include <onoos/ntdef.h>

size_t RtlWideLength(const WCHAR *Str);                       // in characters
void RtlInitUnicodeString(UNICODE_STRING *Dest, const WCHAR *Source);
WCHAR RtlUpcaseUnicodeChar(WCHAR Ch);                         // ASCII and Latin-1
bool RtlEqualUnicodeString(const UNICODE_STRING *A, const UNICODE_STRING *B, bool CaseInsensitive);
bool RtlPrefixUnicodeString(const UNICODE_STRING *Prefix, const UNICODE_STRING *Str, bool CaseInsensitive);
// Allocates Dest->Buffer from pool (NUL terminated) and copies Source.
NTSTATUS RtlDuplicateUnicodeString(const UNICODE_STRING *Source, UNICODE_STRING *Dest, uint32_t Tag);
void RtlFreeUnicodeString(UNICODE_STRING *Str, uint32_t Tag);
// Converts to ASCII for debug output ('?' for other characters).
void RtlUnicodeToAscii(const UNICODE_STRING *Source, char *Dest, size_t DestSize);

#endif
