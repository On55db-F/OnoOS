// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Memory manager (Mm): physical pages, kernel virtual space, I/O space
// mappings, kernel stacks, process address spaces (VADs), page faults and
// fault-safe access to user memory.
//
// Virtual layout (x86-64, 4-level paging, 48-bit addresses):
//   0x0000000000010000 - 0x00007FFFFFFEFFFF  user space (per process)
//   0xFFFF800000000000 - ...                 direct map of physical memory (RW, NX)
//   0xFFFFF00000000000 - +64 GiB             system VA: I/O mappings, kernel stacks
//   0xFFFFF80000000000 - ...                 kernel image (W^X per section)
// Every PML4 slot of the upper half has a page directory pointer table from
// boot on, so all address spaces share the kernel half without updates.

#ifndef ONOOS_MM_H
#define ONOOS_MM_H

#include <onoos/ke.h>

// Page table entry bits (Intel SDM vol. 3, chapter 4.5).
#define PTE_PRESENT   (1ULL << 0)
#define PTE_WRITE     (1ULL << 1)
#define PTE_USER      (1ULL << 2)
#define PTE_PWT       (1ULL << 3)
#define PTE_PCD       (1ULL << 4)
#define PTE_ACCESSED  (1ULL << 5)
#define PTE_DIRTY     (1ULL << 6)
#define PTE_LARGE     (1ULL << 7)
#define PTE_PAT4K     (1ULL << 7)
#define PTE_GLOBAL    (1ULL << 8)
#define PTE_NX        (1ULL << 63)
#define PTE_ADDR_MASK 0x000FFFFFFFFFF000ULL

// Cache attributes with the OnoOS PAT layout (programmed at boot):
// index 0 WB, 1 WC, 2 UC-, 3 UC.
#define PTE_CACHE_WB  0ULL
#define PTE_CACHE_WC  PTE_PWT
#define PTE_CACHE_UC  (PTE_PCD | PTE_PWT)

#define MM_USER_PROBE_ADDRESS   0x00007FFFFFFF0000ULL   // first invalid user address
#define MM_LOWEST_USER_ADDRESS  0x0000000000010000ULL
#define MM_HIGHEST_USER_ADDRESS 0x00007FFFFFFEFFFFULL
#define MM_ALLOCATION_GRANULARITY 0x10000ULL           // 64 KiB, as on Windows

#define MI_SYSTEM_VA_BASE   0xFFFFF00000000000ULL
#define MI_SYSTEM_VA_SIZE   (64ULL << 30)

typedef enum {
    MmNonCached = 0,
    MmCached = 1,
    MmWriteCombined = 2,
} MEMORY_CACHING_TYPE;

// Physical pages (bitmap allocator, safe at IRQL <= DISPATCH_LEVEL).
// See kernel.h: MmAllocatePhysicalPages, MmFreePhysicalPages.

// Kernel virtual space.
void *MmAllocateSystemVa(uint64_t Pages);
void MmFreeSystemVa(void *Va, uint64_t Pages);
// Maps device memory. Size need not be page aligned; returns NULL on failure.
void *MmMapIoSpace(uint64_t PhysicalAddress, size_t Size, MEMORY_CACHING_TYPE CacheType);
void MmUnmapIoSpace(void *BaseAddress, size_t Size);
// Allocates nonpaged, virtually contiguous memory backed by any pages.
void *MmAllocateNonPagedMemory(size_t Size);
void MmFreeNonPagedMemory(void *Va, size_t Size);
// Kernel stacks with an unmapped guard page below. Returns the stack top.
uint64_t MmCreateKernelStack(size_t Size, uint64_t *StackLimit);
void MmDeleteKernelStack(uint64_t StackTop, size_t Size);
// Physical address behind a kernel or current-process virtual address, 0 if unmapped.
uint64_t MmGetPhysicalAddress(const void *Va);

// Process address spaces.
NTSTATUS MmCreateProcessAddressSpace(KPROCESS *Process);
void MmDeleteProcessAddressSpace(KPROCESS *Process);   // the process must not be active
uint64_t MmGetKernelDirectoryTableBase(void);

// NT virtual memory services on Process (NULL = current process). Same
// semantics as the documented NtAllocateVirtualMemory & co: *BaseAddress and
// *RegionSize are in/out, reservations are 64 KiB aligned, commits page
// aligned, committed pages are zero-filled on first touch.
NTSTATUS MmAllocateVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                                 uint32_t AllocationType, uint32_t Protect);
NTSTATUS MmFreeVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                             uint32_t FreeType);
NTSTATUS MmProtectVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                                uint32_t NewProtect, uint32_t *OldProtect);
NTSTATUS MmQueryVirtualMemory(KPROCESS *Process, const void *Address, MEMORY_BASIC_INFORMATION *Info);

// Page fault entry (from the trap handler). Returns STATUS_SUCCESS when the
// fault is resolved, otherwise the exception code to raise.
NTSTATUS MmAccessFault(uint64_t ErrorCode, uint64_t Address, KPROCESSOR_MODE Mode, KTRAP_FRAME *Frame);
bool MiFixupUserAccess(KTRAP_FRAME *Frame);

// Fault-safe user memory access. Return STATUS_ACCESS_VIOLATION if any byte
// is outside user space or cannot be accessed. Use these (never plain
// pointers) to touch user memory: SMAP blocks other accesses.
NTSTATUS MmCopyFromUser(void *KernelDest, const void *UserSource, size_t Length);
NTSTATUS MmCopyToUser(void *UserDest, const void *KernelSource, size_t Length);
NTSTATUS MmZeroUser(void *UserDest, size_t Length);
NTSTATUS MmProbeForRead(const void *Address, size_t Length, uint32_t Alignment);
NTSTATUS MmProbeForWrite(void *Address, size_t Length, uint32_t Alignment);

// Low-level page tables (Mi). Pml4Pa = 0 means the current CR3.
uint64_t *MiGetPte(uint64_t Pml4Pa, uint64_t Va, bool Create);
bool MiMapPage(uint64_t Pml4Pa, uint64_t Va, uint64_t Pa, uint64_t Flags);
uint64_t MiUnmapPage(uint64_t Pml4Pa, uint64_t Va);   // returns the old PTE
void MiFlushTlbPage(uint64_t Va);

void MiInitializePfnDatabase(LOADER_BLOCK *Lb);
void MiInitializePageTables(LOADER_BLOCK *Lb);
void MiInitializeSystemVa(void);
uint64_t MiPhysicalTop(LOADER_BLOCK *Lb, bool RamOnly);
bool MiIsUsableType(uint32_t Type);

#define MI_FOR_EACH_DESCRIPTOR(Lb, D)                                                    \
    for (LB_MEMORY_DESCRIPTOR *D = MmPhysToVirt((Lb)->MemoryMap);                          \
         (uint64_t)D < (uint64_t)MmPhysToVirt((Lb)->MemoryMap) + (Lb)->MemoryMapSize;     \
         D = (LB_MEMORY_DESCRIPTOR *)((uint8_t *)D + (Lb)->DescriptorSize))

#endif
