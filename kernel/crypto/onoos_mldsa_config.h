// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// mldsa-native configuration for OnoOS (selected with -DMLD_CONFIG_FILE).
// Portable C backend only: the kernel is built without SSE/AVX, and the
// same code must give the same results in the shim, the loader, the kernel
// and the host tools. Memory, randomness and zeroisation come from the OnoOS
// crypto provider (kernel/include/onoos/cr.h).

#ifndef ONOOS_MLD_CONFIG_H
#define ONOOS_MLD_CONFIG_H

#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NAMESPACE_PREFIX OnoMldsa
#define MLD_CONFIG_NO_ASM                 // no inline/out-of-line assembly at all

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>

void CrZeroize(void *Buffer, size_t Length);
int CrPqRandomBytes(uint8_t *Buffer, size_t Length);          // 0 on success
void *CrPqAllocate(size_t Size);                              // 64-byte aligned, zeroed
void CrPqFree(void *Block, size_t Size);
void *memcpy(void *Dest, const void *Src, size_t Count);
void *memset(void *Dest, int Value, size_t Count);

#define MLD_CONFIG_CUSTOM_ZEROIZE
static inline void mld_zeroize(void *Ptr, size_t Len) { CrZeroize(Ptr, Len); }

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
static inline int mld_randombytes(uint8_t *Ptr, size_t Len) { return CrPqRandomBytes(Ptr, Len); }

#define MLD_CONFIG_CUSTOM_MEMCPY
static inline void *mld_memcpy(void *D, const void *S, size_t N) { return memcpy(D, S, N); }
#define MLD_CONFIG_CUSTOM_MEMSET
static inline void *mld_memset(void *D, int C, size_t N) { return memset(D, C, N); }

// Large intermediate values go to the heap: kernel stacks are 32 KiB.
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *(v) = (T *)CrPqAllocate(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) CrPqFree((v), sizeof(T) * (N))
#endif

// Everything else: upstream defaults.
#include "mldsa_native_config.h"

#endif
