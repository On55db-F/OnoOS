// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Counted UTF-16 strings (UNICODE_STRING). Case folding covers ASCII and
// Latin-1 for now, which is enough for object and file names in the base
// system; full Unicode case tables come with NLS support.

#include <onoos/rtl.h>

size_t RtlWideLength(const WCHAR *Str)
{
    size_t n = 0;
    while (Str[n])
        n++;
    return n;
}

void RtlInitUnicodeString(UNICODE_STRING *Dest, const WCHAR *Source)
{
    size_t Bytes = Source ? RtlWideLength(Source) * sizeof(WCHAR) : 0;
    if (Bytes > 0xFFFC)
        Bytes = 0xFFFC;
    Dest->Length = (uint16_t)Bytes;
    Dest->MaximumLength = Source ? (uint16_t)(Bytes + sizeof(WCHAR)) : 0;
    Dest->Pad = 0;
    Dest->Buffer = (WCHAR *)Source;
}

WCHAR RtlUpcaseUnicodeChar(WCHAR Ch)
{
    if (Ch >= 'a' && Ch <= 'z')
        return Ch - 32;
    if (Ch >= 0xE0 && Ch <= 0xFE && Ch != 0xF7)
        return Ch - 32;
    if (Ch == 0xFF)
        return 0x178;
    return Ch;
}

bool RtlEqualUnicodeString(const UNICODE_STRING *A, const UNICODE_STRING *B, bool CaseInsensitive)
{
    if (A->Length != B->Length)
        return false;
    for (size_t i = 0; i < A->Length / sizeof(WCHAR); i++) {
        WCHAR X = A->Buffer[i], Y = B->Buffer[i];
        if (CaseInsensitive) {
            X = RtlUpcaseUnicodeChar(X);
            Y = RtlUpcaseUnicodeChar(Y);
        }
        if (X != Y)
            return false;
    }
    return true;
}

bool RtlPrefixUnicodeString(const UNICODE_STRING *Prefix, const UNICODE_STRING *Str, bool CaseInsensitive)
{
    if (Prefix->Length > Str->Length)
        return false;
    UNICODE_STRING Head = *Str;
    Head.Length = Prefix->Length;
    return RtlEqualUnicodeString(Prefix, &Head, CaseInsensitive);
}

NTSTATUS RtlDuplicateUnicodeString(const UNICODE_STRING *Source, UNICODE_STRING *Dest, uint32_t Tag)
{
    WCHAR *Buffer = ExAllocatePoolWithTag(Source->Length + sizeof(WCHAR), Tag);
    if (!Buffer)
        return STATUS_INSUFFICIENT_RESOURCES;
    memcpy(Buffer, Source->Buffer, Source->Length);
    Buffer[Source->Length / sizeof(WCHAR)] = 0;
    Dest->Buffer = Buffer;
    Dest->Length = Source->Length;
    Dest->MaximumLength = (uint16_t)(Source->Length + sizeof(WCHAR));
    Dest->Pad = 0;
    return STATUS_SUCCESS;
}

void RtlFreeUnicodeString(UNICODE_STRING *Str, uint32_t Tag)
{
    if (Str->Buffer)
        ExFreePoolWithTag(Str->Buffer, Tag);
    Str->Buffer = NULL;
    Str->Length = Str->MaximumLength = 0;
}

void RtlUnicodeToAscii(const UNICODE_STRING *Source, char *Dest, size_t DestSize)
{
    size_t n = 0;
    for (size_t i = 0; Source && i < Source->Length / sizeof(WCHAR) && n + 1 < DestSize; i++) {
        WCHAR C = Source->Buffer[i];
        Dest[n++] = (C >= 0x20 && C < 0x7F) ? (char)C : '?';
    }
    if (DestSize)
        Dest[n] = 0;
}
