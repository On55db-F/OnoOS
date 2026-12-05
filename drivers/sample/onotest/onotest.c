// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// ONOTEST.SYS: the smallest loadable driver. It exists to exercise the
// driver loader and code integrity at every boot of a test build: the
// signed copy must load and start, the unsigned copy ONOTESTU.SYS must be
// refused. It creates \Device\OnoTest and answers no requests.

#include <onoos/io.h>

void DbgPrint(const char *Format, ...);   // exported by ONOKRNL.EXE

static int Counter;   // .data: must be writable, not executable

// Reached through a function pointer: a checked indirect call from a driver.
static int Increment(int Value)
{
    return Value + 1;
}
static int (*volatile Step)(int) = Increment;

NTSTATUS DriverEntry(DRIVER_OBJECT *Driver)
{
    DEVICE_OBJECT *Device;
    NTSTATUS Status = IoCreateDevice(Driver, 0, "\\Device\\OnoTest", FILE_DEVICE_CONTROLLER, 0, &Device);
    Counter = Step(Counter);   // control-flow guard: the kernel checks this call
    DbgPrint("onotest: DriverEntry of a signed driver ran (%s, status 0x%08x)\n", Driver->DriverName,
             (unsigned)Status);
    return Status;
}
