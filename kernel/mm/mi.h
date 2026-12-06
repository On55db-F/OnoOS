// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Memory manager internals shared by the files of kernel/mm: virtual address
// descriptors, address spaces, segments (the pages behind section objects)
// and the global counters.
//
// Lock order (outermost first): MiSegmentListLock / MiAddressSpaceListLock,
// MM_ADDRESS_SPACE.Lock, MI_SEGMENT.Lock, the page file slot lock, the PFN
// lock. Segment.FillLock and the I/O manager's file lock (mutexes, for
// reading and writing files) are never taken while holding a spin lock.

#ifndef ONOOS_MI_H
#define ONOOS_MI_H

#include <onoos/mm.h>
#include <onoos/ob.h>
#include <onoos/io.h>

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif

static inline bool MiStringsEqual(const char *A, const char *B)
{
    size_t n = strlen(A);
    return n == strlen(B) && !memcmp(A, B, n);
}

#define VAD_TAG     POOL_TAG('V', 'a', 'd', ' ')
#define SEGMENT_TAG POOL_TAG('M', 'm', 'S', 'g')

// MMVAD.PageState: one 16-bit entry per page.
#define MI_PROTECT_MASK    0x07FFu   // PAGE_* protection
#define MI_PAGE_PRIVATE    0x4000u   // view page: copy-on-write done, the process has its own copy
#define MI_PAGE_COMMITTED  0x8000u

// Software bits of non-present user PTEs (ignored by the processor when
// P = 0, Intel SDM vol. 3, 4.5 "4-Level Paging"):
//   - 0: no page;
//   - physical address, no flag: page kept by a NOACCESS or guard protection;
//   - physical address | MI_PTE_TRANSITION: page being written to the page
//     file; an access makes it present again and cancels the write;
//   - (slot + 1) << 12 | MI_PTE_PAGEFILE: the page's contents are in the page
//     file (never a zero address field, like the other non-empty entries).
#define MI_PTE_PAGEFILE    (1ULL << 10)
#define MI_PTE_TRANSITION  (1ULL << 11)

static inline bool MiIsPageFilePte(uint64_t Entry)
{
    return !(Entry & PTE_PRESENT) && (Entry & MI_PTE_PAGEFILE);
}
static inline uint64_t MiPageFilePteSlot(uint64_t Entry) { return ((Entry & PTE_ADDR_MASK) >> 12) - 1; }
static inline uint64_t MiMakePageFilePte(uint64_t Slot) { return ((Slot + 1) << 12) | MI_PTE_PAGEFILE; }

typedef struct MI_SEGMENT MI_SEGMENT;

typedef struct MMVAD {
    LIST_ENTRY Link;                // MM_ADDRESS_SPACE.VadList, sorted by Start
    // AVL tree keyed by Start (MM_ADDRESS_SPACE.VadRoot): O(log n) lookups
    // for page faults and system services; the list keeps ordered walks.
    struct MMVAD *Left, *Right;
    int32_t Height;
    uint64_t Start;                 // first byte (64 KiB aligned)
    uint64_t End;                   // one past the last byte (page aligned)
    uint32_t AllocationProtect;
    uint32_t Type;                  // MEM_PRIVATE, MEM_MAPPED or MEM_IMAGE
    uint16_t *PageState;            // per page: MI_PAGE_* | protection
    // Views only (Type != MEM_PRIVATE).
    SECTION *Section;               // referenced by the view
    MI_SEGMENT *Segment;
    uint64_t FirstPage;             // segment page mapped at Start
    bool SharedWrite;               // writes go to the section's pages (else copy-on-write)
    bool AllowExecute;              // the section may be mapped executable
    // CET shadow stack of a user thread (MmCreateUserShadowStack): private,
    // committed read-only; its pages are mapped with the shadow-stack
    // encoding (dirty, not writable) that only CALL, RET and the shadow
    // stack instructions may write. User mode can neither free nor
    // re-protect it.
    bool ShadowStack;
    // MEM_LARGE_PAGES (largepage.c): private, committed, mapped at once with
    // 2 MiB pages that stay resident (never trimmed or paged out). Freed as
    // a whole only; no protection change, no decommit.
    bool LargePages;
} MMVAD;

struct MM_ADDRESS_SPACE {
    KSPIN_LOCK Lock;
    LIST_ENTRY VadList;
    MMVAD *VadRoot;                 // same VADs, balanced tree
    LIST_ENTRY Link;                // MiAddressSpaceList
    KPROCESS *Process;
    uint64_t CommittedPages;        // private committed pages
    uint64_t CopiedPages;           // private copies made by copy-on-write
    uint64_t PeakPrivatePages;
    uint64_t ResidentPages;         // working set
    uint64_t PeakResidentPages;
    uint64_t VirtualSize;           // bytes reserved by all VADs
    uint64_t PeakVirtualSize;
    uint64_t PageFaults;
    uint64_t PagedOutPages;         // pages of this process in the page file
    bool Deleting;                  // set under MiAddressSpaceListLock
    volatile int64_t PageOutRefs;   // page-out passes using the address space
    // Address space layout randomisation: where MiFindFreeRange starts
    // looking, fixed for the life of the process.
    uint64_t BottomUpStart;         // MM_LOWEST_USER_ADDRESS + random granules
    uint64_t TopDownLimit;          // MM_HIGHEST_USER_ADDRESS + 1 - random granules
};

static inline uint64_t MiVadPages(const MMVAD *V) { return (V->End - V->Start) / PAGE_SIZE; }

// Address-space bookkeeping (virtual.c).
extern KSPIN_LOCK MiAddressSpaceListLock;
extern LIST_ENTRY MiAddressSpaceList;
MMVAD *MiFindVad(MM_ADDRESS_SPACE *As, uint64_t Address);
// First VAD that ends above Address (the one containing it, or the next one).
MMVAD *MiFindVadAtOrAbove(MM_ADDRESS_SPACE *As, uint64_t Address);
// Checks the tree against the sorted list (balance, order, count); self-tests.
bool MiCheckVadTree(MM_ADDRESS_SPACE *As);
bool MiRangeIsFree(MM_ADDRESS_SPACE *As, uint64_t Start, uint64_t End);
uint64_t MiFindFreeRange(MM_ADDRESS_SPACE *As, uint64_t Size, bool TopDown);
void MiInsertVad(MM_ADDRESS_SPACE *As, MMVAD *Vad);
void MiRemoveVad(MM_ADDRESS_SPACE *As, MMVAD *Vad);
// Unmaps [Start, End) of V and releases its pages. Caller holds As->Lock.
void MiReleaseRange(KPROCESS *P, MMVAD *V, uint64_t Start, uint64_t End);
// Large pages (largepage.c).
#define MI_LARGE_PAGE_SIZE (2ULL << 20)
NTSTATUS MiAllocateLargePages(KPROCESS *P, void **BaseAddress, size_t *RegionSize, uint32_t AllocationType,
                              uint32_t Protect);
void MiReleaseLargePages(KPROCESS *P, MMVAD *V);
uint64_t MiGetLargePagePhysical(uint64_t Pml4Pa, uint64_t Va);
void MiAddCommitted(MM_ADDRESS_SPACE *As, int64_t Pages);
static inline void MiNoteResident(MM_ADDRESS_SPACE *As)
{
    if (++As->ResidentPages > As->PeakResidentPages)
        As->PeakResidentPages = As->ResidentPages;
}
static inline void MiNotePrivate(MM_ADDRESS_SPACE *As)
{
    uint64_t Private = As->CommittedPages + As->CopiedPages;
    if (Private > As->PeakPrivatePages)
        As->PeakPrivatePages = Private;
}

// Hardware PTE flags for a page of V with the given PageState entry.
uint64_t MiPteFlags(const MMVAD *V, uint16_t State);
bool MiIsCopyOnWrite(const MMVAD *V, uint16_t State);

// ---------------------------------------------------------------------------
// Segments
// ---------------------------------------------------------------------------

typedef enum {
    MiSegmentMemory = 0,            // memory-backed (shared memory), zero-filled
    MiSegmentFile = 1,              // data view of a file
    MiSegmentImage = 2,             // PE image laid out as in memory
} MI_SEGMENT_KIND;

typedef struct {
    uint32_t FileOffset;            // where the page's bytes start in the file
    uint16_t RawBytes;              // bytes to read (0-4096); the rest is zero
    uint16_t Protect;               // PAGE_* for views
} MI_IMAGE_PAGE;

struct MI_SEGMENT {
    LIST_ENTRY Link;                // MiSegmentList (file and image segments)
    volatile int64_t RefCount;      // section objects + the image cache
    KSPIN_LOCK Lock;                // Pages[], ResidentPages
    KMUTANT FillLock;               // serialises reads from the file
    MI_SEGMENT_KIND Kind;
    bool Cached;                    // in the image cache (holds one reference)
    uint64_t PageCount;
    uint64_t *Pages;                // prototype pages: physical address, 0 = not resident
    uint64_t ResidentPages;
    uint8_t *Dirty;                 // file segments: page modified through a writable view
    uint64_t DirtyPages;
    bool WriteFailed;               // last write-back failed: retried only on flush or deletion
    MI_IMAGE_PAGE *ImagePages;      // images: PageCount entries
    FILE_OBJECT *File;              // file or image source, or NULL
    const uint8_t *Memory;          // ... or a copy in memory (boot files)
    uint64_t FileSize;
    MM_IMAGE_INFORMATION Image;
    // Images moved by ASLR: the segment's pages are relocated to
    // Image.ImageBase as they are read, so they stay shared by every process.
    int64_t RelocationDelta;        // Image.ImageBase - the file's preferred base
    uint32_t *FixupStart;           // PageCount + 1 entries: first fixup of each page
    uint16_t *Fixups;               // DIR64 fixups, as offsets in their page
    uint64_t FixupCount;
    uint32_t ImageBaseFieldRva;     // OptionalHeader.ImageBase in the headers
    char Name[96];                  // file key (IoGetFileKey): image cache and shared file segments
};

struct SECTION {                    // body of a Section object
    MI_SEGMENT *Segment;
    uint64_t Size;                  // bytes
    uint32_t PageProtection;
    uint32_t AllocationAttributes;  // SEC_*
};

// Returns the segment page Index with one reference for the caller.
// STATUS_PENDING when the page must first be read from the file and Wait is
// false (the caller drops its spin locks and calls again with Wait true).
NTSTATUS MiAcquireSegmentPage(MI_SEGMENT *Segment, uint64_t Index, bool Wait, uint64_t *Pa);
// A PTE of a writable view of V was removed or cleaned: if the processor
// marked it dirty, the segment page must be written back to its file.
void MiNoteViewPteDirty(const MMVAD *V, uint64_t Va, uint64_t Entry);
// Writes the dirty pages of every file segment back (PASSIVE_LEVEL).
uint64_t MiWriteBackDirtyPages(void);

// ---------------------------------------------------------------------------
// The page file (pagefile.c)
// ---------------------------------------------------------------------------

bool MiPageFileActive(void);
// Slot allocation (spin lock inside; callable with As->Lock held).
bool MiAllocatePageFileSlot(uint64_t *Slot);
void MiFreePageFileSlot(uint64_t Slot);
// Page I/O, PASSIVE_LEVEL, no spin lock held.
NTSTATUS MiReadPageFile(uint64_t Slot, uint64_t Pa);
NTSTATUS MiWritePageFile(uint64_t Slot, uint64_t Pa);
// Writes unused private pages of every process out to the page file.
uint64_t MiPageOutWorkingSets(uint32_t Flags, uint64_t Target);
void MiQueryPageFileStatistics(uint64_t *Total, uint64_t *Used, uint64_t *Peak);

// ---------------------------------------------------------------------------
// Counters (atomic, for MmQuerySystemStatistics)
// ---------------------------------------------------------------------------

typedef struct {
    volatile uint64_t PageFaults;
    volatile uint64_t DemandZeroFaults;
    volatile uint64_t CopyOnWriteFaults;
    volatile uint64_t PageReads;
    volatile uint64_t TrimmedPages;
    volatile uint64_t ZeroPagesReclaimed;
    volatile uint64_t CachePagesFreed;
    volatile uint64_t SectionPages;
    volatile uint64_t Sections;
    volatile uint64_t ImageSections;
    volatile uint64_t CommittedPages;
    volatile uint64_t PagesWrittenToPageFile;
    volatile uint64_t PagesReadFromPageFile;
    volatile uint64_t MappedPagesWritten;
} MI_COUNTERS;

extern MI_COUNTERS MiCounters;
#define MI_COUNT(Field, N) __atomic_add_fetch(&MiCounters.Field, (uint64_t)(N), __ATOMIC_RELAXED)

// Shared user data page (userdata.c).
NTSTATUS MiMapSharedUserData(KPROCESS *Process);
bool MiIsSharedUserDataVad(const MMVAD *V);

// Image helpers (image.c).
#include <onoos/image.h>

#endif
