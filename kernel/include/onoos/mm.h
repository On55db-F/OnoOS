// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Memory manager (Mm): physical pages, kernel virtual space, I/O space
// mappings, kernel stacks, process address spaces (VADs), page faults,
// fault-safe access to user memory, section objects (shared memory, mapped
// files, images) with copy-on-write, working-set trimming and statistics.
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
void MmSetKernelPagesWritable(void *Va, size_t Size, bool Writable);
// Kernel stacks with an unmapped guard page below. Returns the stack top.
uint64_t MmCreateKernelStack(size_t Size, uint64_t *StackLimit);
void MmDeleteKernelStack(uint64_t StackTop, size_t Size);
// Physical address behind a kernel or current-process virtual address, 0 if unmapped.
uint64_t MmGetPhysicalAddress(const void *Va);

// Process address spaces.
NTSTATUS MmCreateProcessAddressSpace(KPROCESS *Process);
// KUSER_SHARED_DATA (mm/userdata.c): creates the page and returns its
// writable kernel alias; every address space created afterwards maps it
// read-only at MM_SHARED_USER_DATA_VA.
void *MmInitializeSharedUserData(void);
void MmDeleteProcessAddressSpace(KPROCESS *Process);   // the process must not be active
uint64_t MmGetKernelDirectoryTableBase(void);

// NT virtual memory services on Process (NULL = current process). Same
// semantics as the documented NtAllocateVirtualMemory & co: *BaseAddress and
// *RegionSize are in/out, reservations are 64 KiB aligned, commits page
// aligned, committed pages are zero-filled on first touch.
NTSTATUS MmAllocateVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                                 uint32_t AllocationType, uint32_t Protect);
// CET shadow stack of a user thread (see MMVAD.ShadowStack in mm/mi.h).
NTSTATUS MmCreateUserShadowStack(KPROCESS *Process, uint64_t Size, uint64_t *Top);
NTSTATUS MmFreeVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                             uint32_t FreeType);
NTSTATUS MmProtectVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                                uint32_t NewProtect, uint32_t *OldProtect);
NTSTATUS MmQueryVirtualMemory(KPROCESS *Process, const void *Address, MEMORY_BASIC_INFORMATION *Info);

// ---------------------------------------------------------------------------
// Section objects (see docs/KERNEL.md, "Sections and mapped files").
//
// A section is an object of type MmSectionObjectType whose body points to a
// segment: the pages of the section, shared by every view. Three kinds:
//   - backed by memory only (FileHandle NULL: shared memory, zero-filled);
//   - backed by a file (data file mapping, read from the file on first touch);
//   - an image (SEC_IMAGE): a PE32+ file laid out as in memory, one segment
//     per file, cached by path, so that all processes share its pages.
// Views of a file or an image are copy-on-write for writable pages: a write
// gives the process a private copy of the page.
// ---------------------------------------------------------------------------

typedef struct OBJECT_TYPE OBJECT_TYPE;
typedef struct _FILE_OBJECT FILE_OBJECT;
typedef struct SECTION SECTION;
extern OBJECT_TYPE *MmSectionObjectType;

typedef struct {
    uint64_t ImageBase;             // preferred base
    uint64_t SizeOfImage;           // page aligned
    uint64_t StackReserve, StackCommit;
    uint32_t EntryPointRva;
    uint16_t Characteristics;       // PE_FILE_*
    uint16_t Subsystem;
    uint16_t SubsystemMajorVersion;  // PE optional header (PEB ImageSubsystem*Version)
    uint16_t SubsystemMinorVersion;
} MM_IMAGE_INFORMATION;

// Creates a section object (not inserted in a handle table: pass it to
// ObInsertObject, or ObDereferenceObject it). File may be NULL (memory-backed
// section of MaximumSize bytes). With a file, the section takes ownership of
// it on success (it is closed with the section). SEC_IMAGE is not accepted
// here, see MmCreateImageSection.
NTSTATUS MmCreateSection(KPROCESSOR_MODE Mode, const OBJECT_ATTRIBUTES *Attributes, uint64_t MaximumSize,
                         uint32_t PageProtection, uint32_t AllocationAttributes, FILE_OBJECT *File,
                         SECTION **Section);
// Image sections. Path is the cache key (e.g. "\\SystemRoot\\SYSTEM\\NTDLL.DLL").
// MmLookupImageSection returns a new section on a cached image, or
// STATUS_OBJECT_NAME_NOT_FOUND. MmCreateImageSection reads the image from
// File (ownership taken on success) or, if File is NULL, from a copy in
// memory that stays valid for the life of the system (boot files).
NTSTATUS MmLookupImageSection(const char *Path, SECTION **Section);
// Like MmCreateSection on a file; FileWritable says the caller checked that
// the file was opened for writing, which allows PAGE_READWRITE sections
// whose views write to the file.
NTSTATUS MmCreateFileSection(KPROCESSOR_MODE Mode, const OBJECT_ATTRIBUTES *Attributes, uint64_t MaximumSize,
                             uint32_t PageProtection, uint32_t AllocationAttributes, FILE_OBJECT *File,
                             bool FileWritable, SECTION **Section);
// Writes the modified pages of the mapped view at *BaseAddress back to its
// file (NtFlushVirtualMemory). *RegionSize 0 = the rest of the view.
NTSTATUS MmFlushVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize);
// File I/O coherence with mapped views of the file whose key is Key
// (IoGetFileKey): see section.c.
void MmSyncFileSegment(const char *Key, uint64_t Offset, void *Buffer, uint32_t Length, bool Write);
NTSTATUS MmWriteFileCoherent(FILE_OBJECT *File, const char *Key, uint64_t Offset, const void *Buffer,
                             uint32_t Length, uint32_t *Written);
// false when the file's image section is in use (cannot open it for writing).
bool MmFlushImageSection(const char *Key);
NTSTATUS MmCreateImageSection(const char *Path, FILE_OBJECT *File, const void *Memory, uint64_t MemorySize,
                              SECTION **Section);
NTSTATUS MmGetImageInformation(SECTION *Section, MM_IMAGE_INFORMATION *Info);

// Maps a view in Process (NULL = current). *BaseAddress NULL = anywhere
// (an image goes to its preferred base when free; elsewhere the result is
// STATUS_IMAGE_NOT_AT_BASE and the caller applies the relocations).
// *SectionOffset is rounded down to 64 KiB; *ViewSize 0 = to the end.
// Protect is ignored for images (each page has its section's protection).
NTSTATUS MmMapViewOfSection(SECTION *Section, KPROCESS *Process, void **BaseAddress, uint64_t *SectionOffset,
                            size_t *ViewSize, uint32_t AllocationType, uint32_t Protect);
NTSTATUS MmUnmapViewOfSection(KPROCESS *Process, void *BaseAddress);
// Read-only, non-executable view of the whole section in kernel space
// (every page is read in). For the kernel's own use, e.g. reading the
// headers and directories of an image.
NTSTATUS MmMapViewInSystemSpace(SECTION *Section, void **MappedBase, size_t *ViewSize);
NTSTATUS MmUnmapViewInSystemSpace(void *MappedBase);

// ---------------------------------------------------------------------------
// Working sets, the page file and statistics. When memory runs low, pages
// are taken away from processes: clean pages of files and images (read
// again), all-zero private pages (rebuilt), and, when \PAGEFILE.SYS exists
// on a writable boot volume, other private pages (written to the page file).
// ---------------------------------------------------------------------------

#define MM_TRIM_AGE         0x1u    // clear the accessed bits (start a new period)
#define MM_TRIM_UNUSED      0x2u    // trim pages not accessed since the last period
#define MM_TRIM_ALL         0x4u    // trim every page that can be trimmed
#define MM_TRIM_ZERO_PAGES  0x8u    // also reclaim all-zero private pages

// Trims Process (NULL = every process). Returns the number of pages taken
// from working sets.
uint64_t MmTrimWorkingSets(KPROCESS *Process, uint32_t Flags);
// Frees the cached pages of files and images that no process maps.
uint64_t MmTrimSectionCache(void);
// Writes every private page of Process that can go to the page file there
// (Flags: MM_TRIM_ALL, or MM_TRIM_UNUSED for pages not accessed since the
// last aging). Returns the number of pages written; 0 without a page file.
uint64_t MmPageOutProcess(KPROCESS *Process, uint32_t Flags);
// Opens \PAGEFILE.SYS on the boot volume, if present and writable.
void MmInitializePagingFile(void);
// Whether Key (IoGetFileKey) names the page file in use.
bool MmIsPagingFile(const char *Key);

typedef struct {
    uint64_t TotalPages, FreePages;
    uint64_t CommittedPages;        // private committed memory of all processes
    uint64_t CommitLimit;           // pages: RAM plus the page file
    uint64_t SharedPages;           // pages with more than one user
    uint64_t SectionPages;          // pages held by sections (shared memory, file and image cache)
    uint64_t Sections, ImageSections;
    uint64_t PageFaults, DemandZeroFaults, CopyOnWriteFaults, PageReads;
    uint64_t TrimmedPages, ZeroPagesReclaimed, CachePagesFreed;
    uint64_t PageFilePages, PageFileInUse, PageFilePeak;   // slots
    uint64_t PagesWrittenToPageFile, PagesReadFromPageFile;
    uint64_t MappedPagesWritten;    // dirty pages of writable file views written back
} MM_SYSTEM_STATISTICS;

void MmQuerySystemStatistics(MM_SYSTEM_STATISTICS *Stats);
// Process memory counters (NtQueryInformationProcess ProcessVmCounters).
NTSTATUS MmQueryProcessVmCounters(KPROCESS *Process, VM_COUNTERS_EX *Counters);

// Starts the working-set manager thread and creates the Section type.
void MmInitSystemPhase1(void);
void MmRunSectionSelfTests(void);
void MmRunLargePageSelfTests(void (*Check)(bool Ok, const char *What));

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
// Invalidates Va on every processor that may cache it (kernel address: all;
// user address: those running the current thread's active process). New
// code should call KeFlushTlbRange with the right process instead.
void MiFlushTlbPage(uint64_t Va);
// Invalidates [Va, Va + Pages pages) for Process (NULL = kernel space) on
// every processor that may cache it. Call after changing the PTEs and before
// freeing the pages.
void MiFlushProcessTlb(KPROCESS *Process, uint64_t Va, uint64_t Pages);

// Physical page reference counts (1 when allocated).
void MiReferencePage(uint64_t Pa);
void MiReleasePage(uint64_t Pa);       // frees the page at zero
uint32_t MiGetPageReferenceCount(uint64_t Pa);
uint64_t MiCountSharedPages(void);
// Physical page behind a user address of Process (0 if not resident).
uint64_t MmGetUserPagePhysical(KPROCESS *Process, uint64_t Va);
uint64_t MiAllocateLowPage(void);   // usable page below 1 MiB, 0 if none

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
