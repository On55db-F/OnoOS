// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Freestanding memory and string routines. The compiler may emit calls to
// memset/memcpy/memmove/memcmp, so these symbols must exist in every image.

#include <stddef.h>
#include <stdint.h>

void *memset(void *Dest, int Value, size_t Count)
{
    uint8_t *D = Dest;
    while (Count--)
        *D++ = (uint8_t)Value;
    return Dest;
}

void *memcpy(void *Dest, const void *Src, size_t Count)
{
    uint8_t *D = Dest;
    const uint8_t *S = Src;
    while (Count--)
        *D++ = *S++;
    return Dest;
}

void *memmove(void *Dest, const void *Src, size_t Count)
{
    uint8_t *D = Dest;
    const uint8_t *S = Src;
    if (D == S || Count == 0)
        return Dest;
    if (D < S) {
        while (Count--)
            *D++ = *S++;
    } else {
        D += Count;
        S += Count;
        while (Count--)
            *--D = *--S;
    }
    return Dest;
}

int memcmp(const void *A, const void *B, size_t Count)
{
    const uint8_t *X = A, *Y = B;
    for (; Count; Count--, X++, Y++)
        if (*X != *Y)
            return *X < *Y ? -1 : 1;
    return 0;
}

size_t strlen(const char *Str)
{
    size_t Length = 0;
    while (Str[Length])
        Length++;
    return Length;
}
