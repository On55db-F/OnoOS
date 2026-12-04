// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Memory manager internals shared by the files of kernel/mm: virtual address
// descriptors, address spaces, segments (the pages behind section objects)
// and the global counters.
//
// Lock order (outermost first): MiSegmentListLock / MiAddressSpaceListLock,
// MM_ADDRESS_SPACE.Lock, MI_SEGMENT.Lock, the PFN lock. Segment.FillLock
// (a mutex, for reading pages from files) is never taken while holding a
// spin lock.

#ifndef ONOOS_MI_H
#define ONOOS_MI_H

#include <onoos/mm.h>
#include <onoos/ob.h>
#include <onoos/io.h>

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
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

typedef struct MI_SEGMENT MI_SEGMENT;

typedef struct MMVAD {
    LIST_ENTRY Link;                // MM_ADDRESS_SPACE.VadList, sorted by Start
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
} MMVAD;

struct MM_ADDRESS_SPACE {
    KSPIN_LOCK Lock;
    LIST_ENTRY VadList;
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
};

static inline uint64_t MiVadPages(const MMVAD *V) { return (V->End - V->Start) / PAGE_SIZE; }

// Address-space bookkeeping (virtual.c).
extern KSPIN_LOCK MiAddressSpaceListLock;
extern LIST_ENTRY MiAddressSpaceList;
MMVAD *MiFindVad(MM_ADDRESS_SPACE *As, uint64_t Address);
bool MiRangeIsFree(MM_ADDRESS_SPACE *As, uint64_t Start, uint64_t End);
uint64_t MiFindFreeRange(MM_ADDRESS_SPACE *As, uint64_t Size, bool TopDown);
void MiInsertVad(MM_ADDRESS_SPACE *As, MMVAD *Vad);
void MiRemoveVad(MM_ADDRESS_SPACE *As, MMVAD *Vad);
// Unmaps [Start, End) of V and releases its pages. Caller holds As->Lock.
void MiReleaseRange(KPROCESS *P, MMVAD *V, uint64_t Start, uint64_t End);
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
    MI_IMAGE_PAGE *ImagePages;      // images: PageCount entries
    FILE_OBJECT *File;              // file or image source, or NULL
    const uint8_t *Memory;          // ... or a copy in memory (boot files)
    uint64_t FileSize;
    MM_IMAGE_INFORMATION Image;
    char Name[96];                  // image cache key (upper case)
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
} MI_COUNTERS;

extern MI_COUNTERS MiCounters;
#define MI_COUNT(Field, N) __atomic_add_fetch(&MiCounters.Field, (uint64_t)(N), __ATOMIC_RELAXED)

// Image helpers (image.c).
#include <onoos/image.h>

#endif
