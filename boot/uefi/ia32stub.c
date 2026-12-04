// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// \EFI\BOOT\BOOTIA32.EFI: a tiny notice for 32-bit UEFI firmware.
//
// OnoOS is x86-64 only. A VM created with a 32-bit guest type (for example
// VirtualBox "Other/Unknown" instead of "Other/Unknown (64-bit)") gets 32-bit
// UEFI firmware, which only looks for BOOTIA32.EFI and otherwise reports
// "Not Found". This stub explains how to fix the VM instead. It does not
// start anything.

#include "efi.h"

EFI_STATUS EFIAPI OnoIa32Notice(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *Out = SystemTable->ConOut;

    SystemTable->BootServices->SetWatchdogTimer(0, 0, 0, NULL);
    Out->ClearScreen(Out);
    Out->SetAttribute(Out, EFI_TEXT_ATTR(EFI_YELLOW, EFI_BLACK));
    Out->OutputString(Out,
        L"OnoOS cannot start: this virtual machine uses 32-bit UEFI firmware.\r\n\r\n");
    Out->SetAttribute(Out, EFI_TEXT_ATTR(EFI_LIGHTGRAY, EFI_BLACK));
    Out->OutputString(Out,
        L"OnoOS needs a 64-bit (x86-64) virtual machine with UEFI.\r\n\r\n"
        L"VirtualBox: power off the VM, open Settings > General > Basic and set\r\n"
        L"  Type: Other, Version: Other/Unknown (64-bit). Keep System > Enable EFI.\r\n"
        L"Hyper-V: use a Generation 2 VM. QEMU: use qemu-system-x86_64 with OVMF.\r\n\r\n"
        L"Returning to the firmware in 60 seconds.\r\n");
    SystemTable->BootServices->Stall(60u * 1000 * 1000);
    return EFI_UNSUPPORTED;
}
