// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// COM1 (16550-compatible UART at I/O port 0x3F8), 115200 baud, 8N1.
// Used for early kernel output and for the automated boot test.

#include <onoos/kernel.h>
#include <onoos/amd64.h>

#define COM1 0x3F8

#define UART_DATA  0   // receive / transmit buffer (DLAB = 0)
#define UART_IER   1   // interrupt enable (DLAB = 0)
#define UART_DLL   0   // divisor latch low (DLAB = 1)
#define UART_DLM   1   // divisor latch high (DLAB = 1)
#define UART_FCR   2
#define UART_LCR   3
#define UART_MCR   4
#define UART_LSR   5
#define LSR_THRE   0x20

static bool SerialPresent;

void HalSerialInitialize(void)
{
    KeOutByte(COM1 + UART_IER, 0x00);   // no interrupts
    KeOutByte(COM1 + UART_LCR, 0x80);   // DLAB on
    KeOutByte(COM1 + UART_DLL, 0x01);   // divisor 1 = 115200 baud
    KeOutByte(COM1 + UART_DLM, 0x00);
    KeOutByte(COM1 + UART_LCR, 0x03);   // 8 bits, no parity, 1 stop, DLAB off
    KeOutByte(COM1 + UART_FCR, 0xC7);   // FIFO on, cleared, 14-byte threshold
    KeOutByte(COM1 + UART_MCR, 0x03);   // DTR + RTS

    // A missing UART usually reads back as 0xFF.
    SerialPresent = KeInByte(COM1 + UART_LSR) != 0xFF;
}

void HalSerialPutChar(char Ch)
{
    if (!SerialPresent)
        return;
    if (Ch == '\n')
        HalSerialPutChar('\r');
    for (unsigned Spin = 0; Spin < 100000; Spin++)
        if (KeInByte(COM1 + UART_LSR) & LSR_THRE)
            break;
    KeOutByte(COM1 + UART_DATA, (uint8_t)Ch);
}
