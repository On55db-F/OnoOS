// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// NtDisplayString: prints a string on the boot console (framebuffer and
// COM1). Native programs that run before any window system (onoinit, disk
// checkers) use it to report progress, as on Windows.

#include <onoos/kernel.h>
#include <onoos/mm.h>
#include <onoos/io.h>

#define DISPLAY_CHUNK 128   // characters copied per step (kernel stack use)

NTSTATUS NtDisplayString(const UNICODE_STRING *UserString)
{
    UNICODE_STRING String;
    NTSTATUS Status = MmCopyFromUser(&String, UserString, sizeof(String));
    if (!NT_SUCCESS(Status))
        return Status;
    if (String.Length & 1)
        return STATUS_INVALID_PARAMETER;
    IoWaitForConsole();     // nothing is drawn over a secure prompt

    uint32_t Chars = String.Length / sizeof(WCHAR);
    for (uint32_t Done = 0; Done < Chars;) {
        WCHAR Wide[DISPLAY_CHUNK];
        char Text[DISPLAY_CHUNK + 1];
        uint32_t n = Chars - Done < DISPLAY_CHUNK ? Chars - Done : DISPLAY_CHUNK;
        Status = MmCopyFromUser(Wide, String.Buffer + Done, n * sizeof(WCHAR));
        if (!NT_SUCCESS(Status))
            return Status;
        // The boot font is ASCII; other characters are shown as '?'.
        for (uint32_t i = 0; i < n; i++)
            Text[i] = (Wide[i] == '\n' || Wide[i] == '\t' || (Wide[i] >= 0x20 && Wide[i] < 0x7F))
                          ? (char)Wide[i] : '?';
        Text[n] = 0;
        KdPrint("%s", Text);
        Done += n;
    }
    return STATUS_SUCCESS;
}
