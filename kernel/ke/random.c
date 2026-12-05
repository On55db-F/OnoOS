// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel random numbers for exploit mitigations: address randomisation,
// pool cookies, stack canaries. Not a cryptographic generator for user data.
//
// Source: RDRAND when the processor has it (Intel SDM vol. 1, "Random Number
// Generator Instructions": the instruction can fail transiently, so it is
// retried), always mixed with the time stamp counter and a counter through
// the SplitMix64 finaliser, so that a missing or weak RDRAND still gives
// values that differ between boots and calls.

#include <onoos/ke.h>
#include <onoos/amd64.h>

static bool KiHaveRdrand;
static volatile uint64_t KiRandomState;

static uint64_t Mix(uint64_t Z)
{
    Z = (Z ^ (Z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    Z = (Z ^ (Z >> 27)) * 0x94D049BB133111EBULL;
    return Z ^ (Z >> 31);
}

static uint64_t Rdtsc(void)
{
    uint32_t Lo, Hi;
    __asm__ volatile("rdtsc" : "=a"(Lo), "=d"(Hi));
    return ((uint64_t)Hi << 32) | Lo;
}

static bool Rdrand(uint64_t *Value)
{
    for (int i = 0; i < 10; i++) {
        uint8_t Ok;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(*Value), "=qm"(Ok) : : "cc");
        if (Ok)
            return true;
    }
    return false;
}

// Called once on the boot processor before anything needs randomness.
void KeInitializeRandom(uint64_t BootEntropy)
{
    uint32_t R[4];
    KeCpuid(1, 0, R);
    KiHaveRdrand = (R[2] >> 30) & 1;
    uint64_t Seed = BootEntropy ^ Rdtsc();
    uint64_t Hw;
    if (KiHaveRdrand && Rdrand(&Hw))
        Seed ^= Hw;
    KiRandomState = Mix(Seed);
}

uint64_t KeGetRandom64(void)
{
    uint64_t Hw = 0;
    if (KiHaveRdrand)
        Rdrand(&Hw);
    uint64_t S = __atomic_add_fetch(&KiRandomState, 0x9E3779B97F4A7C15ULL ^ Rdtsc(), __ATOMIC_RELAXED);
    return Mix(S) ^ Hw;
}

bool KeHasHardwareRandom(void)
{
    return KiHaveRdrand;
}
