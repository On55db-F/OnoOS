// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Crypto provider environment for the UEFI images (boot shim and loader):
// boot-services pool memory, entropy from EFI_RNG_PROTOCOL and RDRAND, no
// locking (boot services run single-threaded at TPL_APPLICATION). The
// firmware leaves SSE enabled and does not expect callers to preserve XMM
// registers across calls, so vector use needs no saving here.

#include "efi.h"
#include "crenv.h"
#include <onoos/cr.h>

void *memset(void *Dest, int Value, size_t Count);

static EFI_BOOT_SERVICES *CrBs;

void CrUefiInitialize(EFI_SYSTEM_TABLE *SystemTable)
{
    CrBs = SystemTable->BootServices;
}

void *CrAllocate(size_t Size)
{
    void *P = NULL;
    if (!CrBs || EFI_ERROR(CrBs->AllocatePool(EfiLoaderData, Size ? Size : 1, &P)))
        return NULL;
    memset(P, 0, Size);
    return P;
}

void CrFree(void *Block, size_t Size)
{
    if (!Block)
        return;
    CrZeroize(Block, Size);
    CrBs->FreePool(Block);
}

static bool Rdrand64(uint64_t *Value)
{
    uint32_t R[4];
    __asm__ volatile("cpuid" : "=a"(R[0]), "=b"(R[1]), "=c"(R[2]), "=d"(R[3]) : "a"(1), "c"(0));
    if (!((R[2] >> 30) & 1))
        return false;
    for (int i = 0; i < 32; i++) {
        uint8_t Ok;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(*Value), "=qm"(Ok) : : "cc");
        if (Ok)
            return true;
    }
    return false;
}

bool CrUefiFirmwareRandom(void *Buffer, size_t Length)
{
    static const EFI_GUID RngGuid = EFI_RNG_PROTOCOL_GUID;
    EFI_RNG_PROTOCOL *Rng = NULL;
    if (!CrBs || EFI_ERROR(CrBs->LocateProtocol(&RngGuid, NULL, (void **)&Rng)) || !Rng)
        return false;
    return !EFI_ERROR(Rng->GetRNG(Rng, NULL, Length, Buffer));
}

bool CrGetEntropy(void *Buffer, size_t Length)
{
    uint8_t *Out = Buffer;
    bool Firmware = CrUefiFirmwareRandom(Out, Length);
    if (!Firmware)
        memset(Out, 0, Length);
    bool Hardware = false;
    for (size_t i = 0; i < Length; i += 8) {
        uint64_t V = 0, T;
        if (Rdrand64(&V))
            Hardware = true;
        uint32_t Lo, Hi;
        __asm__ volatile("rdtsc" : "=a"(Lo), "=d"(Hi));
        T = ((uint64_t)Hi << 32) | Lo;
        V ^= T * 0x9E3779B97F4A7C15ULL;
        for (size_t b = 0; b < 8 && i + b < Length; b++)
            Out[i + b] ^= (uint8_t)(V >> (8 * b));
    }
    return Firmware || Hardware;
}

void CrBeginVectorUse(CR_VECTOR_STATE *State) { (void)State; }
void CrEndVectorUse(CR_VECTOR_STATE *State) { (void)State; }
void CrAcquireRandomLock(void) {}
void CrReleaseRandomLock(void) {}
