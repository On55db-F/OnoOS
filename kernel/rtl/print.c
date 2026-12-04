// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Minimal formatted output. Supported: %c %s %d %i %u %x %X %p %%, with
// optional '0' / '-' flags, a field width, and the l / ll / z / I64 length
// modifiers. Remember that 'long' is 32-bit under the Microsoft x64 ABI.

#include <onoos/kernel.h>

static void PutString(RTL_PUTC_ROUTINE Putc, void *Ctx, const char *S, int Width, bool Left, char Pad)
{
    int Len = (int)strlen(S);
    if (!Left)
        for (int i = Len; i < Width; i++) Putc(Ctx, Pad);
    while (*S) Putc(Ctx, *S++);
    if (Left)
        for (int i = Len; i < Width; i++) Putc(Ctx, ' ');
}

void RtlFormatV(RTL_PUTC_ROUTINE Putc, void *Ctx, const char *Fmt, va_list Args)
{
    for (; *Fmt; Fmt++) {
        if (*Fmt != '%') {
            Putc(Ctx, *Fmt);
            continue;
        }
        Fmt++;
        bool Left = false;
        char Pad = ' ';
        for (;; Fmt++) {
            if (*Fmt == '-') Left = true;
            else if (*Fmt == '0') Pad = '0';
            else break;
        }
        int Width = 0;
        while (*Fmt >= '0' && *Fmt <= '9')
            Width = Width * 10 + (*Fmt++ - '0');

        int Size = 4;   // bytes of the integer argument
        if (*Fmt == 'l') {
            Fmt++;
            if (*Fmt == 'l') { Fmt++; Size = 8; }
        } else if (*Fmt == 'z') {
            Fmt++; Size = 8;
        } else if (Fmt[0] == 'I' && Fmt[1] == '6' && Fmt[2] == '4') {
            Fmt += 3; Size = 8;
        }

        char Buf[24];
        char *P = Buf + sizeof(Buf);
        *--P = 0;
        uint64_t V;
        bool Negative = false;
        unsigned Base = 10;
        bool Upper = false;

        switch (*Fmt) {
        case 'c':
            Buf[0] = (char)va_arg(Args, int);
            Buf[1] = 0;
            PutString(Putc, Ctx, Buf, Width, Left, ' ');
            continue;
        case 's': {
            const char *S = va_arg(Args, const char *);
            PutString(Putc, Ctx, S ? S : "(null)", Width, Left, ' ');
            continue;
        }
        case '%':
            Putc(Ctx, '%');
            continue;
        case 'd': case 'i': {
            int64_t S = Size == 8 ? va_arg(Args, int64_t) : va_arg(Args, int32_t);
            Negative = S < 0;
            V = Negative ? (uint64_t)0 - (uint64_t)S : (uint64_t)S;
            break;
        }
        case 'u':
            V = Size == 8 ? va_arg(Args, uint64_t) : va_arg(Args, uint32_t);
            break;
        case 'X':
            Upper = true;
            /* fall through */
        case 'x':
            V = Size == 8 ? va_arg(Args, uint64_t) : va_arg(Args, uint32_t);
            Base = 16;
            break;
        case 'p':
            V = (uint64_t)va_arg(Args, void *);
            Base = 16;
            Upper = true;
            Pad = '0';
            Width = 16;
            break;
        default:
            Putc(Ctx, '%');
            if (*Fmt) Putc(Ctx, *Fmt);
            else return;
            continue;
        }

        const char *Digits = Upper ? "0123456789ABCDEF" : "0123456789abcdef";
        do {
            *--P = Digits[V % Base];
            V /= Base;
        } while (V);
        if (Negative) {
            if (Pad == '0' && Width > 0 && !Left) {
                Putc(Ctx, '-');
                Width--;
            } else {
                *--P = '-';
            }
        }
        PutString(Putc, Ctx, P, Width, Left, Left ? ' ' : Pad);
    }
}

typedef struct {
    char *Buffer;
    size_t Size;
    size_t Used;
} BUFFER_SINK;

static void BufferPutc(void *Context, char Ch)
{
    BUFFER_SINK *Sink = Context;
    if (Sink->Used + 1 < Sink->Size)
        Sink->Buffer[Sink->Used] = Ch;
    Sink->Used++;
}

size_t RtlFormatString(char *Buffer, size_t Size, const char *Format, ...)
{
    BUFFER_SINK Sink = { Buffer, Size, 0 };
    va_list Args;
    va_start(Args, Format);
    RtlFormatV(BufferPutc, &Sink, Format, Args);
    va_end(Args);
    if (Size)
        Buffer[Sink.Used < Size ? Sink.Used : Size - 1] = 0;
    return Sink.Used;
}
