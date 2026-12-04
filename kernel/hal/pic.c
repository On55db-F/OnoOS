// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Legacy 8259A PIC. OnoOS uses the local APIC and IOAPIC; the 8259 pair is
// remapped away from the exception vectors and fully masked so that a
// spurious legacy IRQ can never be mistaken for a CPU exception.

#include <onoos/kernel.h>
#include <onoos/amd64.h>

#define PIC1_CMD  0x20
#define PIC1_DATA 0x21
#define PIC2_CMD  0xA0
#define PIC2_DATA 0xA1

static void IoDelay(void)
{
    KeOutByte(0x80, 0);
}

void HalMaskLegacyPic(void)
{
    KeOutByte(PIC1_CMD, 0x11); IoDelay();   // ICW1: init, ICW4 needed
    KeOutByte(PIC2_CMD, 0x11); IoDelay();
    KeOutByte(PIC1_DATA, 0x20); IoDelay();  // ICW2: vectors 0x20-0x27
    KeOutByte(PIC2_DATA, 0x28); IoDelay();  //       vectors 0x28-0x2F
    KeOutByte(PIC1_DATA, 0x04); IoDelay();  // ICW3: slave on IRQ2
    KeOutByte(PIC2_DATA, 0x02); IoDelay();
    KeOutByte(PIC1_DATA, 0x01); IoDelay();  // ICW4: 8086 mode
    KeOutByte(PIC2_DATA, 0x01); IoDelay();
    KeOutByte(PIC1_DATA, 0xFF);             // mask everything
    KeOutByte(PIC2_DATA, 0xFF);
}
