// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// _vsnprintf / _snprintf, with the Microsoft C run-time semantics: the result
// is the number of characters written (without the terminating NUL); if the
// output does not fit, Count characters are written, no NUL is added and the
// result is -1.
//
// Supported: flags '-', '0', '+', ' ', '#'; width and precision (also '*');
// sizes h, hh, l, ll, z, I64, I32, I; conversions d i u x X o c s S(wide) p %.

#include "ntdllp.h"

typedef struct {
    char *Buffer;
    size_t Count;
    size_t Length;   // characters produced so far (may exceed Count)
} OUT;

static void Put(OUT *O, char Ch)
{
    if (O->Length < O->Count)
        O->Buffer[O->Length] = Ch;
    O->Length++;
}

static void Pad(OUT *O, char Ch, int N)
{
    while (N-- > 0)
        Put(O, Ch);
}

enum { F_LEFT = 1, F_ZERO = 2, F_PLUS = 4, F_SPACE = 8, F_ALT = 16 };

static void PutNumber(OUT *O, uint64_t Value, bool Negative, unsigned Base, bool Upper,
                      unsigned Flags, int Width, int Precision, const char *Prefix)
{
    char Digits[24];
    int N = 0;
    const char *Set = Upper ? "0123456789ABCDEF" : "0123456789abcdef";
    do {
        Digits[N++] = Set[Value % Base];
        Value /= Base;
    } while (Value);
    if (Precision == 0 && N == 1 && Digits[0] == '0')
        N = 0;

    char Sign = Negative ? '-' : (Flags & F_PLUS) ? '+' : (Flags & F_SPACE) ? ' ' : 0;
    int PrefixLength = Prefix ? (int)strlen(Prefix) : 0;
    int Zeros = Precision > N ? Precision - N : 0;
    int Total = N + Zeros + PrefixLength + (Sign ? 1 : 0);

    if (!(Flags & F_LEFT) && !((Flags & F_ZERO) && Precision < 0))
        Pad(O, ' ', Width - Total);
    if (Sign)
        Put(O, Sign);
    for (int i = 0; i < PrefixLength; i++)
        Put(O, Prefix[i]);
    if (!(Flags & F_LEFT) && (Flags & F_ZERO) && Precision < 0)
        Pad(O, '0', Width - Total);
    Pad(O, '0', Zeros);
    while (N)
        Put(O, Digits[--N]);
    if (Flags & F_LEFT)
        Pad(O, ' ', Width - Total);
}

int _vsnprintf(char *Buffer, size_t Count, const char *Format, va_list Args)
{
    OUT O = { Buffer, Count, 0 };

    for (const char *F = Format; *F; F++) {
        if (*F != '%') {
            Put(&O, *F);
            continue;
        }
        F++;

        unsigned Flags = 0;
        for (;; F++) {
            if (*F == '-') Flags |= F_LEFT;
            else if (*F == '0') Flags |= F_ZERO;
            else if (*F == '+') Flags |= F_PLUS;
            else if (*F == ' ') Flags |= F_SPACE;
            else if (*F == '#') Flags |= F_ALT;
            else break;
        }

        int Width = 0;
        if (*F == '*') {
            Width = va_arg(Args, int);
            if (Width < 0) {
                Flags |= F_LEFT;
                Width = -Width;
            }
            F++;
        } else {
            while (*F >= '0' && *F <= '9')
                Width = Width * 10 + (*F++ - '0');
        }

        int Precision = -1;
        if (*F == '.') {
            F++;
            Precision = 0;
            if (*F == '*') {
                Precision = va_arg(Args, int);
                F++;
            } else {
                while (*F >= '0' && *F <= '9')
                    Precision = Precision * 10 + (*F++ - '0');
            }
        }

        int Size = 0;   // 0 = int, 1 = long (32-bit on Windows), 2 = 64-bit, -1 = short, -2 = char
        bool Wide = false;
        for (;;) {
            if (*F == 'h') { Size = Size == -1 ? -2 : -1; F++; }
            else if (*F == 'l') { Size = Size == 1 ? 2 : 1; Wide = true; F++; }
            else if (*F == 'z' || *F == 'j' || *F == 't') { Size = 2; F++; }
            else if (F[0] == 'I' && F[1] == '6' && F[2] == '4') { Size = 2; F += 3; }
            else if (F[0] == 'I' && F[1] == '3' && F[2] == '2') { Size = 0; F += 3; }
            else if (*F == 'I') { Size = 2; F++; }
            else break;
        }

        switch (*F) {
        case 'd': case 'i': {
            int64_t V = Size == 2 ? va_arg(Args, int64_t) : (int64_t)va_arg(Args, int);
            if (Size == -1) V = (int16_t)V;
            if (Size == -2) V = (int8_t)V;
            PutNumber(&O, V < 0 ? (uint64_t)0 - (uint64_t)V : (uint64_t)V, V < 0, 10, false, Flags,
                      Width, Precision, NULL);
            break;
        }
        case 'u': case 'x': case 'X': case 'o': {
            uint64_t V = Size == 2 ? va_arg(Args, uint64_t) : (uint64_t)va_arg(Args, unsigned);
            if (Size == -1) V = (uint16_t)V;
            if (Size == -2) V = (uint8_t)V;
            unsigned Base = *F == 'u' ? 10 : *F == 'o' ? 8 : 16;
            const char *Prefix = NULL;
            if ((Flags & F_ALT) && V)
                Prefix = *F == 'x' ? "0x" : *F == 'X' ? "0X" : *F == 'o' ? "0" : NULL;
            PutNumber(&O, V, false, Base, *F == 'X', Flags & ~(unsigned)(F_PLUS | F_SPACE), Width,
                      Precision, Prefix);
            break;
        }
        case 'p':
            PutNumber(&O, (uint64_t)(uintptr_t)va_arg(Args, void *), false, 16, true, F_ZERO, 16, -1, NULL);
            break;
        case 'c': {
            char Ch = (char)va_arg(Args, int);
            if (!(Flags & F_LEFT)) Pad(&O, ' ', Width - 1);
            Put(&O, Ch);
            if (Flags & F_LEFT) Pad(&O, ' ', Width - 1);
            break;
        }
        case 's': case 'S': {
            // %s is narrow and %S wide, unless overridden by h or l (MSVC rules).
            bool IsWide = (*F == 'S') ? Size != -1 : Wide;
            const void *S = va_arg(Args, const void *);
            if (!S) {
                S = "(null)";
                IsWide = false;
            }
            int Len = 0;
            if (IsWide) {
                const WCHAR *W = S;
                while (W[Len] && (Precision < 0 || Len < Precision)) Len++;
            } else {
                const char *A = S;
                while (A[Len] && (Precision < 0 || Len < Precision)) Len++;
            }
            if (!(Flags & F_LEFT)) Pad(&O, ' ', Width - Len);
            for (int i = 0; i < Len; i++) {
                if (IsWide) {
                    WCHAR Wc = ((const WCHAR *)S)[i];
                    Put(&O, Wc < 0x80 ? (char)Wc : '?');
                } else {
                    Put(&O, ((const char *)S)[i]);
                }
            }
            if (Flags & F_LEFT) Pad(&O, ' ', Width - Len);
            break;
        }
        case '%':
            Put(&O, '%');
            break;
        case 0:
            F--;   // format ends with '%'
            break;
        default:
            Put(&O, '%');
            Put(&O, *F);
            break;
        }
    }

    if (O.Length < O.Count) {
        O.Buffer[O.Length] = 0;
        return (int)O.Length;
    }
    return O.Length == O.Count ? (int)O.Length : -1;
}

int _snprintf(char *Buffer, size_t Count, const char *Format, ...)
{
    va_list Args;
    va_start(Args, Format);
    int Result = _vsnprintf(Buffer, Count, Format, Args);
    va_end(Args);
    return Result;
}
