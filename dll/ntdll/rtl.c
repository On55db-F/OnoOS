// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Run-time library routines and the C run-time routines that ntdll exports.

#include "ntdllp.h"

// The compiler may turn the loops below back into calls to the very routine
// being defined; -fno-builtin and these simple byte loops prevent that.

void *memset(void *Destination, int Value, size_t Count)
{
    uint8_t *D = Destination;
    while (Count--)
        *D++ = (uint8_t)Value;
    return Destination;
}

void *memcpy(void *Destination, const void *Source, size_t Count)
{
    uint8_t *D = Destination;
    const uint8_t *S = Source;
    while (Count--)
        *D++ = *S++;
    return Destination;
}

void *memmove(void *Destination, const void *Source, size_t Count)
{
    uint8_t *D = Destination;
    const uint8_t *S = Source;
    if (D < S || D >= S + Count) {
        while (Count--)
            *D++ = *S++;
    } else {
        D += Count;
        S += Count;
        while (Count--)
            *--D = *--S;
    }
    return Destination;
}

int memcmp(const void *A, const void *B, size_t Count)
{
    const uint8_t *X = A, *Y = B;
    for (; Count; Count--, X++, Y++)
        if (*X != *Y)
            return *X < *Y ? -1 : 1;
    return 0;
}

size_t strlen(const char *String)
{
    const char *P = String;
    while (*P)
        P++;
    return (size_t)(P - String);
}

size_t wcslen(const WCHAR *String)
{
    const WCHAR *P = String;
    while (*P)
        P++;
    return (size_t)(P - String);
}

// Returns the number of leading bytes that are equal (documented behaviour).
SIZE_T RtlCompareMemory(const void *Source1, const void *Source2, SIZE_T Length)
{
    const uint8_t *X = Source1, *Y = Source2;
    SIZE_T i = 0;
    while (i < Length && X[i] == Y[i])
        i++;
    return i;
}

void RtlInitUnicodeString(UNICODE_STRING *Destination, const WCHAR *Source)
{
    Destination->Pad = 0;
    Destination->Buffer = (WCHAR *)Source;
    if (!Source) {
        Destination->Length = Destination->MaximumLength = 0;
        return;
    }
    SIZE_T Bytes = wcslen(Source) * sizeof(WCHAR);
    if (Bytes > 0xFFFC)
        Bytes = 0xFFFC;   // UNICODE_STRING lengths are 16-bit
    Destination->Length = (USHORT)Bytes;
    Destination->MaximumLength = (USHORT)(Bytes + sizeof(WCHAR));
}

ONOOS_PEB *RtlGetCurrentPeb(void)
{
    return NtCurrentTeb()->ProcessEnvironmentBlock;
}

void RtlInitAnsiString(ANSI_STRING *Destination, const char *Source)
{
    Destination->Pad = 0;
    Destination->Buffer = (char *)Source;
    if (!Source) {
        Destination->Length = Destination->MaximumLength = 0;
        return;
    }
    SIZE_T Bytes = strlen(Source);
    if (Bytes > 0xFFFE)
        Bytes = 0xFFFE;
    Destination->Length = (USHORT)Bytes;
    Destination->MaximumLength = (USHORT)(Bytes + 1);
}
