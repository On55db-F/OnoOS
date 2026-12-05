// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// NtGetRandomBytes: random bytes for user mode from the kernel's generator
// (lib/crypto CrRandomBytes: ChaCha20 DRBG seeded from RDRAND/RDSEED, the
// boot entropy and timer jitter). User-mode crypto (the LSA's credential
// store, ntdll) seeds its own generator from it.

#include <onoos/kernel.h>
#include <onoos/mm.h>
#include <onoos/cr.h>

#define CR_MAX_USER_RANDOM 4096u

NTSTATUS NtGetRandomBytes(void *UserBuffer, ULONG Length)
{
    if (!Length)
        return STATUS_SUCCESS;
    if (Length > CR_MAX_USER_RANDOM)
        return STATUS_INVALID_PARAMETER;
    uint8_t Buffer[256];
    uint8_t *Out = UserBuffer;
    NTSTATUS Status = STATUS_SUCCESS;
    while (Length && NT_SUCCESS(Status)) {
        ULONG N = Length < sizeof(Buffer) ? Length : (ULONG)sizeof(Buffer);
        if (CrRandomBytes(Buffer, N) != CR_OK) {
            Status = STATUS_UNSUCCESSFUL;
            break;
        }
        Status = MmCopyToUser(Out, Buffer, N);
        Out += N;
        Length -= N;
    }
    CrZeroize(Buffer, sizeof(Buffer));
    return Status;
}
