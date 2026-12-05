// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Crypto provider environment for host tools (onosign, onovol) and host
// tests: libc memory, getrandom(2), no vector-state saving needed.

#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <sys/random.h>

#include <onoos/cr.h>

void *CrAllocate(size_t Size)
{
    return calloc(1, Size ? Size : 1);
}

void CrFree(void *Block, size_t Size)
{
    if (!Block)
        return;
    CrZeroize(Block, Size);
    free(Block);
}

bool CrGetEntropy(void *Buffer, size_t Length)
{
    unsigned char *P = Buffer;
    while (Length) {
        ssize_t N = getrandom(P, Length, 0);
        if (N < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        P += N;
        Length -= (size_t)N;
    }
    return true;
}

void CrBeginVectorUse(CR_VECTOR_STATE *State) { (void)State; }
void CrEndVectorUse(CR_VECTOR_STATE *State) { (void)State; }
void CrAcquireRandomLock(void) {}
void CrReleaseRandomLock(void) {}
