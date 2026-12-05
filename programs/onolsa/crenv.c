// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Crypto provider environment for the LSA (user mode, single-threaded):
// memory from NtAllocateVirtualMemory, entropy from the kernel's generator
// (NtGetRandomBytes), vector registers saved by the kernel on every switch.

#include <onoos/cr.h>
#include <onoos/ntapi.h>

void *CrAllocate(size_t Size)
{
    void *Base = NULL;
    SIZE_T Length = Size ? Size : 1;
    if (!NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &Base, 0, &Length, MEM_RESERVE | MEM_COMMIT,
                                            PAGE_READWRITE)))
        return NULL;
    return Base;                        // demand-zero pages
}

void CrFree(void *Block, size_t Size)
{
    if (!Block)
        return;
    CrZeroize(Block, Size);
    SIZE_T Length = 0;
    NtFreeVirtualMemory(NtCurrentProcess(), &Block, &Length, MEM_RELEASE);
}

bool CrGetEntropy(void *Buffer, size_t Length)
{
    uint8_t *P = Buffer;
    while (Length) {
        ULONG N = Length > 4096 ? 4096 : (ULONG)Length;
        if (!NT_SUCCESS(NtGetRandomBytes(P, N)))
            return false;
        P += N;
        Length -= N;
    }
    return true;
}

void CrBeginVectorUse(CR_VECTOR_STATE *State) { (void)State; }
void CrEndVectorUse(CR_VECTOR_STATE *State) { (void)State; }
void CrAcquireRandomLock(void) {}
void CrReleaseRandomLock(void) {}
