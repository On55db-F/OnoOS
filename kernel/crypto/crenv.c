// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Crypto provider environment of the kernel: non-paged pool, entropy from
// the loader (UEFI RNG), RDSEED/RDRAND and TSC jitter, FXSAVE around vector
// register use, a spin lock for the random generator.

#include <onoos/cr.h>
#include <onoos/kernel.h>
#include <onoos/ke.h>
#include <onoos/amd64.h>

#define CR_POOL_TAG POOL_TAG('C', 'r', 'y', 'p')

void *CrAllocate(size_t Size)
{
    return ExAllocatePoolZero(Size ? Size : 1, CR_POOL_TAG);
}

void CrFree(void *Block, size_t Size)
{
    if (!Block)
        return;
    CrZeroize(Block, Size);
    ExFreePoolWithTag(Block, CR_POOL_TAG);
}

// ---------------------------------------------------------------------------
// Entropy. The random generator hashes whatever this returns with its state
// (BLAKE2b), so sources are concatenated, not trusted individually.
// ---------------------------------------------------------------------------

static uint8_t CrBootEntropy[64];   // from the loader (EFI_RNG_PROTOCOL), used once
static bool CrBootEntropyValid;
static int CrHaveRdseed = -1, CrHaveRdrand = -1;

void CrSetBootEntropy(const uint8_t *Seed, size_t Length)
{
    for (size_t i = 0; i < sizeof(CrBootEntropy) && i < Length; i++)
        CrBootEntropy[i] ^= Seed[i];
    CrBootEntropyValid = Length != 0;
}

static uint64_t Rdtsc(void)
{
    uint32_t Lo, Hi;
    __asm__ volatile("rdtsc" : "=a"(Lo), "=d"(Hi));
    return ((uint64_t)Hi << 32) | Lo;
}

static bool HwRandom(uint64_t *Value)
{
    if (CrHaveRdseed < 0) {
        uint32_t R[4];
        KeCpuid(7, 0, R);
        CrHaveRdseed = (R[1] >> 18) & 1;
        KeCpuid(1, 0, R);
        CrHaveRdrand = (R[2] >> 30) & 1;
    }
    for (int i = 0; i < 32; i++) {
        uint8_t Ok = 0;
        if (CrHaveRdseed)
            __asm__ volatile("rdseed %0; setc %1" : "=r"(*Value), "=qm"(Ok) : : "cc");
        else if (CrHaveRdrand)
            __asm__ volatile("rdrand %0; setc %1" : "=r"(*Value), "=qm"(Ok) : : "cc");
        else
            return false;
        if (Ok)
            return true;
        KePause();
    }
    return false;
}

// Timing jitter of a small memory walk: weak on its own, but never absent.
static uint64_t Jitter(void)
{
    static volatile uint8_t Walk[4096];
    uint64_t Acc = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t T0 = Rdtsc();
        for (int j = 0; j < 64; j++)
            Walk[(j * 67 + i * 131) & 4095] += (uint8_t)T0;
        Acc = (Acc << 7 | Acc >> 57) ^ (Rdtsc() - T0);
    }
    return Acc;
}

bool CrGetEntropy(void *Buffer, size_t Length)
{
    uint8_t *Out = Buffer;
    for (size_t i = 0; i < Length; i += 8) {
        uint64_t V = Jitter() ^ KeGetRandom64();
        uint64_t Hw;
        if (HwRandom(&Hw))
            V ^= Hw;
        for (size_t b = 0; b < 8 && i + b < Length; b++)
            Out[i + b] = (uint8_t)(V >> (8 * b));
    }
    if (CrBootEntropyValid) {
        for (size_t i = 0; i < Length && i < sizeof(CrBootEntropy); i++)
            Out[i] ^= CrBootEntropy[i];
        CrZeroize(CrBootEntropy, sizeof(CrBootEntropy));   // used for the first seed only
        CrBootEntropyValid = false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Vector registers: the kernel is built without SSE, and the XMM registers
// still hold the interrupted user thread's values. Save them, let the
// provider use them, restore them (which also erases any key material).
// A thread switch in between saves and restores the registers with FXSAVE,
// so preemption is harmless.
// ---------------------------------------------------------------------------

void CrBeginVectorUse(CR_VECTOR_STATE *State)
{
    void *Area = (void *)(((uintptr_t)State->Area + 15) & ~(uintptr_t)15);
    __asm__ volatile("fxsave64 (%0)" : : "r"(Area) : "memory");
}

void CrEndVectorUse(CR_VECTOR_STATE *State)
{
    void *Area = (void *)(((uintptr_t)State->Area + 15) & ~(uintptr_t)15);
    __asm__ volatile("fxrstor64 (%0)" : : "r"(Area) : "memory");
    CrZeroize(State, sizeof(*State));
}

static KSPIN_LOCK CrRandomLock;
static KIRQL CrRandomIrql;

void CrAcquireRandomLock(void)
{
    KIRQL Old;
    KeAcquireSpinLock(&CrRandomLock, &Old);
    CrRandomIrql = Old;
}

void CrReleaseRandomLock(void)
{
    KeReleaseSpinLock(&CrRandomLock, CrRandomIrql);
}
