// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Process address spaces: virtual address descriptors (VADs), the NT
// virtual memory services and user-mode page faults.
//
// Each process has a PML4 whose upper half is copied from the kernel's (the
// kernel-half PDPTs are shared, see paging.c) and a list of VADs sorted by
// address. A VAD describes one reservation (64 KiB aligned) or one view of a
// section, and keeps, per page, whether it is committed and its protection.
// Committed private pages get a physical page on first touch (demand-zero);
// view pages get the section's page (section.c), shared with every other
// view, and copy-on-write pages get a private copy on the first write.
// Semantics follow the public documentation of NtAllocateVirtualMemory,
// NtFreeVirtualMemory, NtProtectVirtualMemory and NtQueryVirtualMemory.

#include "mi.h"
#include <onoos/amd64.h>

#define AS_TAG    POOL_TAG('M', 'm', 'A', 's')

KSPIN_LOCK MiAddressSpaceListLock;
LIST_ENTRY MiAddressSpaceList = { &MiAddressSpaceList, &MiAddressSpaceList };

static KPROCESS *ResolveProcess(KPROCESS *Process)
{
    return Process ? Process : KeGetCurrentThread()->ActiveProcess;
}

void MiAddCommitted(MM_ADDRESS_SPACE *As, int64_t Pages)
{
    As->CommittedPages += Pages;
    MI_COUNT(CommittedPages, Pages);
    MiNotePrivate(As);
}

#define AddCommitted MiAddCommitted

// ---------------------------------------------------------------------------
// Protections
// ---------------------------------------------------------------------------

static bool ValidProtection(uint32_t Protect)
{
    uint32_t Base = Protect & 0xFF;
    if (Base == 0 || (Base & (Base - 1)))
        return false;                       // exactly one base protection
    if (Protect & ~0x7FFu)
        return false;
    if ((Protect & PAGE_GUARD) && Base == PAGE_NOACCESS)
        return false;
    if ((Protect & PAGE_NOCACHE) && (Protect & PAGE_WRITECOMBINE))
        return false;
    return true;
}

static bool IsWriteCopy(uint32_t P) { return P & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY); }
static bool ProtCanRead(uint32_t P)  { return (P & 0xFF) != PAGE_NOACCESS; }
static bool ProtCanWrite(uint32_t P)
{
    return P & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
}
static bool ProtCanExecute(uint32_t P)
{
    return P & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
}

// Hardware PTE flags for a committed page. Read-only pages are present
// without the write bit; NOACCESS and guard pages are never present.
static uint64_t PteFlags(uint32_t Protect)
{
    uint64_t F = PTE_USER;
    if (ProtCanWrite(Protect))
        F |= PTE_WRITE;
    if (!ProtCanExecute(Protect))
        F |= PTE_NX;
    if (Protect & PAGE_NOCACHE)
        F |= PTE_CACHE_UC;
    else if (Protect & PAGE_WRITECOMBINE)
        F |= PTE_CACHE_WC;
    return F;
}

// A view page that is still the section's page and whose protection allows
// writing by copy: mapped read-only until the first write.
bool MiIsCopyOnWrite(const MMVAD *V, uint16_t State)
{
    return V->Type != MEM_PRIVATE && !(State & MI_PAGE_PRIVATE) && IsWriteCopy(State & MI_PROTECT_MASK);
}

uint64_t MiPteFlags(const MMVAD *V, uint16_t State)
{
    // Shadow stack page (Intel SDM vol. 3A, "Shadow Stack Pages"): R/W = 0
    // with D = 1. Ordinary writes fault as on any read-only page.
    if (V->ShadowStack)
        return PTE_USER | PTE_NX | PTE_DIRTY;
    uint64_t F = PteFlags(State & MI_PROTECT_MASK);
    if (MiIsCopyOnWrite(V, State))
        F &= ~PTE_WRITE;
    return F;
}

// Protection actually stored for a view page: without shared write access,
// "read/write" means "write by copy" (as for NtProtectVirtualMemory on views
// of images and files).
static NTSTATUS ViewProtection(const MMVAD *V, uint32_t Protect, uint32_t *Stored)
{
    uint32_t Base = Protect & 0xFF;
    if (ProtCanExecute(Base) && !V->AllowExecute)
        return STATUS_SECTION_PROTECTION;
    if (!V->SharedWrite) {
        if (Base == PAGE_READWRITE)
            Protect = (Protect & ~0xFFu) | PAGE_WRITECOPY;
        else if (Base == PAGE_EXECUTE_READWRITE)
            Protect = (Protect & ~0xFFu) | PAGE_EXECUTE_WRITECOPY;
    }
    if (Protect & (PAGE_NOCACHE | PAGE_WRITECOMBINE))
        return STATUS_INVALID_PAGE_PROTECTION;   // section pages are always cached
    *Stored = Protect;
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// VAD lookup
// ---------------------------------------------------------------------------

// The VADs of an address space never overlap, so ordering them by Start
// also orders them by End. They sit both in a sorted list (ordered walks)
// and in an AVL tree (lookups). Tree depth is at most about 1.44 log2(n),
// so the recursive helpers below use a few hundred bytes of stack at most.

static int32_t AvlHeight(const MMVAD *N) { return N ? N->Height : 0; }

static void AvlUpdate(MMVAD *N)
{
    int32_t L = AvlHeight(N->Left), R = AvlHeight(N->Right);
    N->Height = 1 + (L > R ? L : R);
}

static MMVAD *AvlRotateRight(MMVAD *N)
{
    MMVAD *L = N->Left;
    N->Left = L->Right;
    L->Right = N;
    AvlUpdate(N);
    AvlUpdate(L);
    return L;
}

static MMVAD *AvlRotateLeft(MMVAD *N)
{
    MMVAD *R = N->Right;
    N->Right = R->Left;
    R->Left = N;
    AvlUpdate(N);
    AvlUpdate(R);
    return R;
}

static MMVAD *AvlBalance(MMVAD *N)
{
    AvlUpdate(N);
    int32_t B = AvlHeight(N->Left) - AvlHeight(N->Right);
    if (B > 1) {
        if (AvlHeight(N->Left->Left) < AvlHeight(N->Left->Right))
            N->Left = AvlRotateLeft(N->Left);
        return AvlRotateRight(N);
    }
    if (B < -1) {
        if (AvlHeight(N->Right->Right) < AvlHeight(N->Right->Left))
            N->Right = AvlRotateRight(N->Right);
        return AvlRotateLeft(N);
    }
    return N;
}

static MMVAD *AvlInsert(MMVAD *Root, MMVAD *New)
{
    if (!Root) {
        New->Left = New->Right = NULL;
        New->Height = 1;
        return New;
    }
    if (New->Start < Root->Start)
        Root->Left = AvlInsert(Root->Left, New);
    else
        Root->Right = AvlInsert(Root->Right, New);
    return AvlBalance(Root);
}

// Unlinks the smallest node of Root into *Min.
static MMVAD *AvlRemoveMin(MMVAD *Root, MMVAD **Min)
{
    if (!Root->Left) {
        *Min = Root;
        return Root->Right;
    }
    Root->Left = AvlRemoveMin(Root->Left, Min);
    return AvlBalance(Root);
}

static MMVAD *AvlRemove(MMVAD *Root, MMVAD *V)
{
    if (!Root)
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x5AD, (uint64_t)V, V->Start, 0);
    if (V->Start < Root->Start) {
        Root->Left = AvlRemove(Root->Left, V);
    } else if (V->Start > Root->Start) {
        Root->Right = AvlRemove(Root->Right, V);
    } else {
        MMVAD *L = Root->Left, *R = Root->Right;
        Root->Left = Root->Right = NULL;
        if (!R)
            return L;
        MMVAD *Min;
        R = AvlRemoveMin(R, &Min);
        Min->Left = L;
        Min->Right = R;
        return AvlBalance(Min);
    }
    return AvlBalance(Root);
}

MMVAD *MiFindVad(MM_ADDRESS_SPACE *As, uint64_t Address)
{
    MMVAD *N = As->VadRoot;
    while (N) {
        if (Address < N->Start)
            N = N->Left;
        else if (Address < N->End)
            return N;
        else
            N = N->Right;
    }
    return NULL;
}

MMVAD *MiFindVadAtOrAbove(MM_ADDRESS_SPACE *As, uint64_t Address)
{
    MMVAD *N = As->VadRoot, *Best = NULL;
    while (N) {
        if (N->End > Address) {
            Best = N;
            N = N->Left;
        } else {
            N = N->Right;
        }
    }
    return Best;
}

static int32_t CheckSubtree(const MMVAD *N, uint64_t Low, uint64_t High, uint64_t *Count)
{
    if (!N)
        return 0;
    if (N->Start < Low || N->End > High || N->End <= N->Start)
        return -1;
    int32_t L = CheckSubtree(N->Left, Low, N->Start, Count);
    int32_t R = CheckSubtree(N->Right, N->End, High, Count);
    if (L < 0 || R < 0 || L - R > 1 || R - L > 1 || N->Height != 1 + (L > R ? L : R))
        return -1;
    (*Count)++;
    return N->Height;
}

bool MiCheckVadTree(MM_ADDRESS_SPACE *As)
{
    uint64_t InTree = 0, InList = 0;
    if (CheckSubtree(As->VadRoot, 0, ~0ULL, &InTree) < 0)
        return false;
    for (LIST_ENTRY *E = As->VadList.Flink; E != &As->VadList; E = E->Flink) {
        MMVAD *V = CONTAINING_RECORD(E, MMVAD, Link);
        if (MiFindVad(As, V->Start) != V || MiFindVad(As, V->End - 1) != V)
            return false;
        InList++;
    }
    return InTree == InList;
}

bool MiRangeIsFree(MM_ADDRESS_SPACE *As, uint64_t Start, uint64_t End)
{
    if (Start < MM_LOWEST_USER_ADDRESS || End > MM_HIGHEST_USER_ADDRESS + 1 || End <= Start)
        return false;
    MMVAD *V = MiFindVadAtOrAbove(As, Start);
    return !V || V->Start >= End;
}

// Finds a free, 64 KiB aligned range of Size bytes in [Lowest, Highest).
static uint64_t FindFreeRangeIn(MM_ADDRESS_SPACE *As, uint64_t Size, bool TopDown, uint64_t Lowest,
                                uint64_t Highest)
{
    if (TopDown) {
        uint64_t Limit = Highest;
        for (LIST_ENTRY *E = As->VadList.Blink; ; E = E->Blink) {
            MMVAD *V = E == &As->VadList ? NULL : CONTAINING_RECORD(E, MMVAD, Link);
            if (V && V->Start >= Limit)
                continue;                   // above the window
            uint64_t GapStart = V ? MAX(ALIGN_UP(V->End, MM_ALLOCATION_GRANULARITY), Lowest) : Lowest;
            if (Limit >= Size && ALIGN_DOWN(Limit - Size, MM_ALLOCATION_GRANULARITY) >= GapStart)
                return ALIGN_DOWN(Limit - Size, MM_ALLOCATION_GRANULARITY);
            if (!V)
                return 0;
            Limit = MIN(Limit, V->Start);
        }
    }
    uint64_t Candidate = Lowest;
    MMVAD *First = MiFindVadAtOrAbove(As, Lowest);
    for (LIST_ENTRY *E = First ? &First->Link : &As->VadList; E != &As->VadList; E = E->Flink) {
        MMVAD *V = CONTAINING_RECORD(E, MMVAD, Link);
        if (V->End <= Candidate)
            continue;                       // below the window
        if (Candidate + Size <= V->Start)
            return Candidate + Size <= Highest ? Candidate : 0;
        Candidate = ALIGN_UP(V->End, MM_ALLOCATION_GRANULARITY);
    }
    return Candidate + Size <= Highest ? Candidate : 0;
}

// Finds a free, 64 KiB aligned range of Size bytes. The search starts at a
// random place chosen when the process was created (ASLR), so stacks, heaps,
// the PEB/TEB and views land at different addresses in every process; the
// rest of the address space is used only when that window is full.
uint64_t MiFindFreeRange(MM_ADDRESS_SPACE *As, uint64_t Size, bool TopDown)
{
    uint64_t Lowest = MM_LOWEST_USER_ADDRESS, Highest = MM_HIGHEST_USER_ADDRESS + 1;
    uint64_t Base;
    if (TopDown) {
        uint64_t Limit = As->TopDownLimit ? As->TopDownLimit : Highest;
        Base = FindFreeRangeIn(As, Size, true, Lowest, Limit);
        if (!Base && Limit != Highest)
            Base = FindFreeRangeIn(As, Size, true, Lowest, Highest);
    } else {
        uint64_t Start = As->BottomUpStart ? As->BottomUpStart : Lowest;
        Base = FindFreeRangeIn(As, Size, false, Start, Highest);
        if (!Base && Start != Lowest)
            Base = FindFreeRangeIn(As, Size, false, Lowest, Highest);
    }
    return Base;
}

void MiInsertVad(MM_ADDRESS_SPACE *As, MMVAD *New)
{
    // The list position is the successor in the tree: the first VAD that
    // ends above New->Start (VADs never overlap).
    MMVAD *Next = MiFindVadAtOrAbove(As, New->Start);
    InsertBeforeList(Next ? &Next->Link : &As->VadList, &New->Link);
    As->VadRoot = AvlInsert(As->VadRoot, New);
    As->VirtualSize += New->End - New->Start;
    if (As->VirtualSize > As->PeakVirtualSize)
        As->PeakVirtualSize = As->VirtualSize;
}

void MiRemoveVad(MM_ADDRESS_SPACE *As, MMVAD *V)
{
    As->VadRoot = AvlRemove(As->VadRoot, V);
    RemoveEntryList(&V->Link);
    As->VirtualSize -= V->End - V->Start;
}

// Unmaps the pages of [Start, End) inside V and drops the references they
// held (a private page is freed, a shared page stays with its section).
void MiReleaseRange(KPROCESS *P, MMVAD *V, uint64_t Start, uint64_t End)
{
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (V->LargePages) {
        MiReleaseLargePages(P, V);      // always the whole VAD
        return;
    }
    for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE) {
        uint16_t *State = &V->PageState[(Va - V->Start) / PAGE_SIZE];
        uint16_t Was = *State;
        if (V->Type == MEM_PRIVATE && (Was & MI_PAGE_COMMITTED))
            AddCommitted(As, -1);
        if (Was & MI_PAGE_PRIVATE)
            As->CopiedPages--;
        *State = 0;
        uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
        if (!Pte || !(*Pte & PTE_ADDR_MASK))
            continue;
        if (MiIsPageFilePte(*Pte)) {
            MiFreePageFileSlot(MiPageFilePteSlot(*Pte));
            As->PagedOutPages--;
            *Pte = 0;
            continue;
        }
        // A page kept by a NOACCESS or guard protection, or being written to
        // the page file (transition), is not present but still owned.
        uint64_t Old = __atomic_exchange_n(Pte, 0, __ATOMIC_ACQ_REL);
        MiFlushProcessTlb(P, Va, 1);
        if (V->Type != MEM_PRIVATE && !(Was & MI_PAGE_PRIVATE))
            MiNoteViewPteDirty(V, Va, Old);
        MiReleasePage(Old & PTE_ADDR_MASK);
        As->ResidentPages--;
    }
}

// ---------------------------------------------------------------------------
// Address spaces
// ---------------------------------------------------------------------------

NTSTATUS MmCreateProcessAddressSpace(KPROCESS *Process)
{
    MM_ADDRESS_SPACE *As = ExAllocatePoolZero(sizeof(*As), AS_TAG);
    if (!As)
        return STATUS_INSUFFICIENT_RESOURCES;
    uint64_t Pml4Pa = MmAllocatePhysicalPages(1);
    if (!Pml4Pa) {
        ExFreePoolWithTag(As, AS_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    uint64_t *Pml4 = MmPhysToVirt(Pml4Pa);
    uint64_t *Kernel = MmPhysToVirt(MmGetKernelDirectoryTableBase());
    memset(Pml4, 0, PAGE_SIZE / 2);
    memcpy(Pml4 + 256, Kernel + 256, PAGE_SIZE / 2);

    InitializeListHead(&As->VadList);
    As->Process = Process;
    // ASLR: bottom-up allocations start up to 1 GiB above the lowest address
    // (14 bits of entropy, still below 4 GiB for programs that truncate
    // pointers), top-down ones up to 4 GiB below the highest (16 bits).
    uint64_t Random = KeGetRandom64();
    As->BottomUpStart = MM_LOWEST_USER_ADDRESS + (Random & 0x3FFF) * MM_ALLOCATION_GRANULARITY;
    As->TopDownLimit = MM_HIGHEST_USER_ADDRESS + 1 - ((Random >> 16) & 0xFFFF) * MM_ALLOCATION_GRANULARITY;
    Process->AddressSpace = As;
    Process->DirectoryTableBase = Pml4Pa;

    KIRQL Old;
    KeAcquireSpinLock(&MiAddressSpaceListLock, &Old);
    InsertTailList(&MiAddressSpaceList, &As->Link);
    KeReleaseSpinLock(&MiAddressSpaceListLock, Old);

    // KUSER_SHARED_DATA first, so that nothing else can take its address.
    NTSTATUS Status = MiMapSharedUserData(Process);
    if (!NT_SUCCESS(Status)) {
        MmDeleteProcessAddressSpace(Process);
        return Status;
    }
    return STATUS_SUCCESS;
}

static void FreeTables(uint64_t TablePa, int Level)
{
    uint64_t *T = MmPhysToVirt(TablePa);
    if (Level > 1) {
        for (unsigned i = 0; i < 512; i++)
            if ((T[i] & PTE_PRESENT) && !(T[i] & PTE_LARGE))
                FreeTables(T[i] & PTE_ADDR_MASK, Level - 1);
    }
    MmFreePhysicalPages(TablePa, 1);
}

static void FreeVad(MMVAD *V)
{
    ExFreePoolWithTag(V->PageState, VAD_TAG);
    ExFreePoolWithTag(V, VAD_TAG);
}

void MmDeleteProcessAddressSpace(KPROCESS *Process)
{
    MM_ADDRESS_SPACE *As = Process->AddressSpace;
    if (!As)
        return;
    if ((KeReadCr3() & PTE_ADDR_MASK) == Process->DirectoryTableBase)
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x2000, (uint64_t)Process, 0, 0);

    // Out of the trimmer's reach first, then wait for a page-out pass that
    // may still be using it (it holds no lock while writing pages).
    KIRQL Old;
    KeAcquireSpinLock(&MiAddressSpaceListLock, &Old);
    RemoveEntryList(&As->Link);
    As->Deleting = true;
    KeReleaseSpinLock(&MiAddressSpaceListLock, Old);
    while (__atomic_load_n(&As->PageOutRefs, __ATOMIC_ACQUIRE)) {
        LARGE_INTEGER Delay = { .QuadPart = -10000LL };     // 1 ms
        KeDelayExecutionThread(KernelMode, false, &Delay);
    }

    while (!IsListEmpty(&As->VadList)) {
        MMVAD *V = CONTAINING_RECORD(As->VadList.Flink, MMVAD, Link);
        MiReleaseRange(Process, V, V->Start, V->End);
        MiRemoveVad(As, V);
        if (V->Section)
            ObDereferenceObject(V->Section);
        FreeVad(V);
    }
    uint64_t *Pml4 = MmPhysToVirt(Process->DirectoryTableBase);
    for (unsigned i = 0; i < 256; i++)
        if (Pml4[i] & PTE_PRESENT)
            FreeTables(Pml4[i] & PTE_ADDR_MASK, 3);
    MmFreePhysicalPages(Process->DirectoryTableBase, 1);
    Process->DirectoryTableBase = MmGetKernelDirectoryTableBase();
    Process->AddressSpace = NULL;
    ExFreePoolWithTag(As, AS_TAG);
}

uint64_t MmGetUserPagePhysical(KPROCESS *Process, uint64_t Va)
{
    KPROCESS *P = ResolveProcess(Process);
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As || Va > MM_HIGHEST_USER_ADDRESS)
        return 0;
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
    uint64_t Pa = (Pte && (*Pte & PTE_PRESENT)) ? (*Pte & PTE_ADDR_MASK)
                                                : MiGetLargePagePhysical(P->DirectoryTableBase, Va & ~(PAGE_SIZE - 1));
    KeReleaseSpinLock(&As->Lock, Old);
    return Pa;
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

NTSTATUS MmAllocateVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                                 uint32_t AllocationType, uint32_t Protect)
{
    KPROCESS *P = ResolveProcess(Process);
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As)
        return STATUS_INVALID_PARAMETER;
    if (AllocationType & MEM_LARGE_PAGES)
        return MiAllocateLargePages(P, BaseAddress, RegionSize, AllocationType, Protect);
    if (!(AllocationType & (MEM_COMMIT | MEM_RESERVE)) ||
        (AllocationType & ~(MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN | MEM_RESET)))
        return STATUS_INVALID_PARAMETER;
    // Copy-on-write only makes sense for views of sections.
    if (!ValidProtection(Protect) || IsWriteCopy(Protect))
        return STATUS_INVALID_PAGE_PROTECTION;
    uint64_t Base = (uint64_t)*BaseAddress, Size = *RegionSize;
    if (Size == 0 || Size > MM_HIGHEST_USER_ADDRESS || Base > MM_HIGHEST_USER_ADDRESS)
        return STATUS_INVALID_PARAMETER;
    if (AllocationType & MEM_RESET)
        return STATUS_SUCCESS;              // contents may be discarded: keep them

    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    NTSTATUS Status = STATUS_SUCCESS;

    if (AllocationType & MEM_RESERVE) {
        uint64_t Start, End;
        if (Base) {
            Start = ALIGN_DOWN(Base, MM_ALLOCATION_GRANULARITY);
            End = ALIGN_UP(Base + Size, PAGE_SIZE);
            if (Start < MM_LOWEST_USER_ADDRESS || End > MM_HIGHEST_USER_ADDRESS + 1 || End <= Start) {
                Status = STATUS_INVALID_PARAMETER;
                goto Out;
            }
            if (!MiRangeIsFree(As, Start, End)) {
                Status = STATUS_CONFLICTING_ADDRESSES;
                goto Out;
            }
        } else {
            uint64_t Bytes = ALIGN_UP(Size, PAGE_SIZE);
            Start = MiFindFreeRange(As, Bytes, AllocationType & MEM_TOP_DOWN);
            if (!Start) {
                Status = STATUS_NO_MEMORY;
                goto Out;
            }
            End = Start + Bytes;
        }
        MMVAD *V = ExAllocatePoolZero(sizeof(MMVAD), VAD_TAG);
        uint16_t *State = ExAllocatePoolZero((End - Start) / PAGE_SIZE * sizeof(uint16_t), VAD_TAG);
        if (!V || !State) {
            ExFreePoolWithTag(V, VAD_TAG);
            ExFreePoolWithTag(State, VAD_TAG);
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto Out;
        }
        V->Start = Start;
        V->End = End;
        V->AllocationProtect = Protect;
        V->Type = MEM_PRIVATE;
        V->PageState = State;
        MiInsertVad(As, V);
        if (AllocationType & MEM_COMMIT) {
            for (uint64_t i = 0; i < MiVadPages(V); i++)
                State[i] = (uint16_t)(MI_PAGE_COMMITTED | Protect);
            AddCommitted(As, (int64_t)MiVadPages(V));
        }
        *BaseAddress = (void *)Start;
        *RegionSize = End - Start;
        goto Out;
    }

    // Commit inside an existing reservation.
    {
        uint64_t Start = ALIGN_DOWN(Base, PAGE_SIZE);
        uint64_t End = ALIGN_UP(Base + Size, PAGE_SIZE);
        MMVAD *V = Base ? MiFindVad(As, Start) : NULL;
        if (!V || End > V->End) {
            Status = V ? STATUS_CONFLICTING_ADDRESSES : STATUS_MEMORY_NOT_ALLOCATED;
            goto Out;
        }
        if (V->Type != MEM_PRIVATE || V->ShadowStack || V->LargePages) {
            Status = STATUS_CONFLICTING_ADDRESSES;   // views are committed as a whole
            goto Out;
        }
        for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE) {
            uint16_t *S = &V->PageState[(Va - V->Start) / PAGE_SIZE];
            if (!(*S & MI_PAGE_COMMITTED))
                AddCommitted(As, 1);
            *S = (uint16_t)(MI_PAGE_COMMITTED | Protect);
            uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
            if (Pte && (*Pte & PTE_PRESENT)) {
                if (!ProtCanRead(Protect) || (Protect & PAGE_GUARD)) {
                    uint64_t Pa = *Pte & PTE_ADDR_MASK;
                    *Pte = 0;
                    MiFlushProcessTlb(P, Va, 1);
                    MiReleasePage(Pa);
                    As->ResidentPages--;
                } else {
                    *Pte = (*Pte & PTE_ADDR_MASK) | PteFlags(Protect) | PTE_PRESENT;
                    MiFlushProcessTlb(P, Va, 1);
                }
            }
        }
        *BaseAddress = (void *)Start;
        *RegionSize = End - Start;
    }
Out:
    KeReleaseSpinLock(&As->Lock, Old);
    return Status;
}

// CET shadow stack for a user thread of Process: Size bytes (rounded to
// pages), committed but filled on demand like any private memory, top-down
// in the address space. *Top is the initial shadow stack pointer (one past
// the highest byte).
NTSTATUS MmCreateUserShadowStack(KPROCESS *Process, uint64_t Size, uint64_t *Top)
{
    KPROCESS *P = ResolveProcess(Process);
    void *Base = NULL;
    size_t Region = ALIGN_UP(Size, PAGE_SIZE);
    NTSTATUS Status = MmAllocateVirtualMemory(P, &Base, &Region, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,
                                              PAGE_READONLY);
    if (!NT_SUCCESS(Status))
        return Status;
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    MMVAD *V = MiFindVad(As, (uint64_t)Base);
    if (V)
        V->ShadowStack = true;      // no page is mapped yet: every PTE will use the shadow-stack encoding
    KeReleaseSpinLock(&As->Lock, Old);
    if (!V)
        return STATUS_UNSUCCESSFUL;
    *Top = (uint64_t)Base + Region;
    return STATUS_SUCCESS;
}

NTSTATUS MmFreeVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize, uint32_t FreeType)
{
    KPROCESS *P = ResolveProcess(Process);
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As || (FreeType != MEM_RELEASE && FreeType != MEM_DECOMMIT))
        return STATUS_INVALID_PARAMETER;
    uint64_t Base = (uint64_t)*BaseAddress, Size = *RegionSize;
    if (Base > MM_HIGHEST_USER_ADDRESS || Size > MM_HIGHEST_USER_ADDRESS)
        return STATUS_INVALID_PARAMETER;    // Base + Size below cannot wrap

    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    NTSTATUS Status = STATUS_SUCCESS;
    MMVAD *V = MiFindVad(As, Base);
    if (!V) {
        Status = STATUS_MEMORY_NOT_ALLOCATED;
        goto Out;
    }
    if (V->Type != MEM_PRIVATE) {
        // Views go away with NtUnmapViewOfSection only.
        Status = FreeType == MEM_RELEASE ? STATUS_UNABLE_TO_DELETE_SECTION : STATUS_UNABLE_TO_FREE_VM;
        goto Out;
    }
    if (V->ShadowStack || (V->LargePages && FreeType == MEM_DECOMMIT)) {
        // Shadow stacks go with their thread's process; large pages are
        // released as a whole.
        Status = STATUS_UNABLE_TO_FREE_VM;
        goto Out;
    }
    if (FreeType == MEM_RELEASE) {
        // Only whole reservations: base = allocation base, size 0 (or the full size).
        if (Base != V->Start || (Size != 0 && ALIGN_UP(Size, PAGE_SIZE) != V->End - V->Start)) {
            Status = STATUS_INVALID_PARAMETER;
            goto Out;
        }
        MiReleaseRange(P, V, V->Start, V->End);
        MiRemoveVad(As, V);
        *BaseAddress = (void *)V->Start;
        *RegionSize = V->End - V->Start;
        FreeVad(V);
    } else {
        uint64_t Start = ALIGN_DOWN(Base, PAGE_SIZE);
        uint64_t End = Size ? ALIGN_UP(Base + Size, PAGE_SIZE) : V->End;
        if (Size == 0 && Base != V->Start) {
            Status = STATUS_INVALID_PARAMETER;   // size 0 decommits the whole reservation
            goto Out;
        }
        if (End > V->End) {
            Status = STATUS_INVALID_PARAMETER;
            goto Out;
        }
        MiReleaseRange(P, V, Start, End);
        *BaseAddress = (void *)Start;
        *RegionSize = End - Start;
    }
Out:
    KeReleaseSpinLock(&As->Lock, Old);
    return Status;
}

NTSTATUS MmProtectVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize,
                                uint32_t NewProtect, uint32_t *OldProtect)
{
    KPROCESS *P = ResolveProcess(Process);
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As)
        return STATUS_INVALID_PARAMETER;
    if (!ValidProtection(NewProtect))
        return STATUS_INVALID_PAGE_PROTECTION;
    uint64_t Base = (uint64_t)*BaseAddress;
    if (Base > MM_HIGHEST_USER_ADDRESS || *RegionSize > MM_HIGHEST_USER_ADDRESS)
        return STATUS_INVALID_PARAMETER;
    uint64_t Start = ALIGN_DOWN(Base, PAGE_SIZE);
    uint64_t End = ALIGN_UP(Base + *RegionSize, PAGE_SIZE);
    if (End <= Start)
        return STATUS_INVALID_PARAMETER;

    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    NTSTATUS Status = STATUS_SUCCESS;
    MMVAD *V = MiFindVad(As, Start);
    if (!V || End > V->End) {
        Status = V ? STATUS_CONFLICTING_ADDRESSES : STATUS_MEMORY_NOT_ALLOCATED;
        goto Out;
    }
    uint32_t Stored = NewProtect;
    if (V->ShadowStack || V->LargePages || MiIsSharedUserDataVad(V)) {
        // A writable shadow stack would defeat it; large pages keep the
        // protection they were allocated with; the shared user data page
        // stays read-only (userdata.c).
        Status = STATUS_INVALID_PAGE_PROTECTION;
        goto Out;
    }
    if (V->Type == MEM_PRIVATE) {
        if (IsWriteCopy(NewProtect)) {
            Status = STATUS_INVALID_PAGE_PROTECTION;
            goto Out;
        }
    } else if (!NT_SUCCESS(Status = ViewProtection(V, NewProtect, &Stored))) {
        goto Out;
    }
    for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE)
        if (!(V->PageState[(Va - V->Start) / PAGE_SIZE] & MI_PAGE_COMMITTED)) {
            Status = STATUS_NOT_COMMITTED;
            goto Out;
        }
    if (OldProtect)
        *OldProtect = V->PageState[(Start - V->Start) / PAGE_SIZE] & MI_PROTECT_MASK;
    for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE) {
        uint16_t *State = &V->PageState[(Va - V->Start) / PAGE_SIZE];
        uint32_t Protect = Stored;
        // A page already copied stays private: "write by copy" is plain
        // "read/write" for it.
        if (*State & MI_PAGE_PRIVATE) {
            if ((Protect & 0xFF) == PAGE_WRITECOPY)
                Protect = (Protect & ~0xFFu) | PAGE_READWRITE;
            else if ((Protect & 0xFF) == PAGE_EXECUTE_WRITECOPY)
                Protect = (Protect & ~0xFFu) | PAGE_EXECUTE_READWRITE;
        }
        *State = (uint16_t)((*State & (MI_PAGE_COMMITTED | MI_PAGE_PRIVATE)) | Protect);
        uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
        if (!Pte || !(*Pte & PTE_ADDR_MASK) || MiIsPageFilePte(*Pte))
            continue;                       // a paged-out page gets the new protection when read in
        if (!ProtCanRead(Protect) || (Protect & PAGE_GUARD))
            *Pte &= ~PTE_PRESENT;           // keep the page, fault on access
        else
            *Pte = (*Pte & (PTE_ADDR_MASK | PTE_DIRTY)) | MiPteFlags(V, *State) | PTE_PRESENT;
        MiFlushProcessTlb(P, Va, 1);
    }
    *BaseAddress = (void *)Start;
    *RegionSize = End - Start;
Out:
    KeReleaseSpinLock(&As->Lock, Old);
    return Status;
}

NTSTATUS MmQueryVirtualMemory(KPROCESS *Process, const void *Address, MEMORY_BASIC_INFORMATION *Info)
{
    KPROCESS *P = ResolveProcess(Process);
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    uint64_t A = ALIGN_DOWN((uint64_t)Address, PAGE_SIZE);
    if (!As || A > MM_HIGHEST_USER_ADDRESS)
        return STATUS_INVALID_PARAMETER;
    memset(Info, 0, sizeof(*Info));

    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    MMVAD *V = MiFindVad(As, A);
    if (!V) {
        // Free region up to the next VAD.
        MMVAD *W = MiFindVadAtOrAbove(As, A);
        uint64_t Next = W ? W->Start : MM_HIGHEST_USER_ADDRESS + 1;
        Info->BaseAddress = (void *)A;
        Info->RegionSize = Next - A;
        Info->State = MEM_FREE;
        Info->Protect = PAGE_NOACCESS;
    } else {
        // A region is a run of pages with the same state and protection
        // (whether a page was copied does not matter).
        uint16_t First = V->PageState[(A - V->Start) / PAGE_SIZE] & ~MI_PAGE_PRIVATE;
        uint64_t End = A;
        while (End < V->End && (V->PageState[(End - V->Start) / PAGE_SIZE] & ~MI_PAGE_PRIVATE) == First)
            End += PAGE_SIZE;
        Info->BaseAddress = (void *)A;
        Info->AllocationBase = (void *)V->Start;
        Info->AllocationProtect = V->AllocationProtect;
        Info->RegionSize = End - A;
        Info->State = (First & MI_PAGE_COMMITTED) ? MEM_COMMIT : MEM_RESERVE;
        Info->Protect = (First & MI_PAGE_COMMITTED) ? (First & MI_PROTECT_MASK) : 0;
        Info->Type = V->Type;
    }
    KeReleaseSpinLock(&As->Lock, Old);
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Page faults on user addresses
// ---------------------------------------------------------------------------

#define PF_PRESENT 0x01
#define PF_WRITE   0x02
#define PF_USER    0x04
#define PF_FETCH   0x10
#define PF_SHSTK   0x40    // shadow-stack access (CET)

// Gives the process its own copy of a copy-on-write view page. Caller holds
// As->Lock. Source is the section's page (referenced by the PTE, or by the
// caller if the PTE is empty).
static NTSTATUS CopyOnWrite(KPROCESS *P, MMVAD *V, uint64_t Va, uint64_t *Pte, uint64_t Source, bool Mapped)
{
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    uint16_t *State = &V->PageState[(Va - V->Start) / PAGE_SIZE];
    uint64_t Copy = MmAllocatePhysicalPages(1);
    if (!Copy)
        return STATUS_NO_MEMORY;
    memcpy(MmPhysToVirt(Copy), MmPhysToVirt(Source), PAGE_SIZE);

    // From now on the page reads as plain read/write (or execute/read/write).
    uint32_t Protect = *State & MI_PROTECT_MASK;
    if ((Protect & 0xFF) == PAGE_WRITECOPY)
        Protect = (Protect & ~0xFFu) | PAGE_READWRITE;
    else if ((Protect & 0xFF) == PAGE_EXECUTE_WRITECOPY)
        Protect = (Protect & ~0xFFu) | PAGE_EXECUTE_READWRITE;
    *State = (uint16_t)(MI_PAGE_COMMITTED | MI_PAGE_PRIVATE | Protect);
    As->CopiedPages++;
    MiNotePrivate(As);

    *Pte = Copy | MiPteFlags(V, *State) | PTE_PRESENT;
    if (!Mapped)
        MiNoteResident(As);
    MiFlushProcessTlb(P, Va, 1);
    MiReleasePage(Source);
    MI_COUNT(CopyOnWriteFaults, 1);
    return STATUS_SUCCESS;
}

static NTSTATUS UserFault(uint64_t ErrorCode, uint64_t Address, KPROCESSOR_MODE Mode)
{
    KTHREAD *Thread = KeGetCurrentThread();
    KPROCESS *P = Thread->ActiveProcess;
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As)
        return STATUS_ACCESS_VIOLATION;
    if (KeGetCurrentIrql() > APC_LEVEL)
        KeBugCheck(KE_STOP_IRQL_NOT_LESS_OR_EQUAL, Address, KeGetCurrentIrql(), ErrorCode, 0x50);

    uint64_t Va = ALIGN_DOWN(Address, PAGE_SIZE);
    bool Write = ErrorCode & PF_WRITE;
    bool TrimmedOnce = false;
    uint64_t PagedIn = 0, PagedInEntry = 0;     // a page read from the page file, for its PTE entry
Retry:;
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    As->PageFaults++;
    MI_COUNT(PageFaults, 1);
    NTSTATUS Status = STATUS_ACCESS_VIOLATION;
    MMVAD *V = MiFindVad(As, Va);
    if (!V || V->LargePages)
        goto Out;       // large pages are always mapped: a fault there is a protection fault
    uint16_t *State = &V->PageState[(Va - V->Start) / PAGE_SIZE];
    uint32_t Prot = *State & MI_PROTECT_MASK;
    if (!(*State & MI_PAGE_COMMITTED) || !ProtCanRead(Prot))
        goto Out;

    if (Prot & PAGE_GUARD) {
        // One-shot guard page. Inside the thread's user stack reservation,
        // the stack grows: the page below becomes the new guard page.
        *State = (uint16_t)(*State & ~PAGE_GUARD);
        Prot &= ~PAGE_GUARD;
        Status = STATUS_GUARD_PAGE_VIOLATION;
        if (Va >= Thread->UserStackReserveBase && Va < Thread->UserStackBase) {
            if (Va - PAGE_SIZE >= V->Start && Va - PAGE_SIZE >= Thread->UserStackReserveBase) {
                uint16_t *Below = State - 1;
                if (!(*Below & MI_PAGE_COMMITTED))
                    AddCommitted(As, 1);
                *Below = (uint16_t)(MI_PAGE_COMMITTED | PAGE_READWRITE | PAGE_GUARD);
                Status = STATUS_SUCCESS;     // retry the access on the now normal page
            } else {
                Status = STATUS_STACK_OVERFLOW;
            }
        }
        if (Status != STATUS_SUCCESS)
            goto Out;
    }

    // Shadow-stack accesses (CALL pushes, RET pops) are allowed on shadow
    // stack pages only, and they are the only writes those pages allow.
    if (!(ErrorCode & PF_SHSTK) != !V->ShadowStack && (Write || (ErrorCode & PF_SHSTK)))
        goto Out;
    if (Write && !ProtCanWrite(Prot) && !(ErrorCode & PF_SHSTK))
        goto Out;
    if ((ErrorCode & PF_FETCH) && !ProtCanExecute(Prot))
        goto Out;

    uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, true);
    if (!Pte) {
        Status = STATUS_NO_MEMORY;
        goto Out;
    }
    if (*Pte & PTE_PRESENT) {
        if (Write && !(*Pte & PTE_WRITE) && MiIsCopyOnWrite(V, *State)) {
            Status = CopyOnWrite(P, V, Va, Pte, *Pte & PTE_ADDR_MASK, true);
            goto Out;
        }
        // A kernel access to a present page that is allowed by the VAD is an
        // SMAP violation: let the caller's fixup (if any) decide.
        if (Mode == KernelMode && (ErrorCode & PF_PRESENT)) {
            Status = STATUS_ACCESS_VIOLATION;
            goto Out;
        }
        // Present and allowed by the VAD: another thread resolved it, or the
        // protection was relaxed. Refresh the PTE (keeping its dirty bit)
        // and retry.
        *Pte = (*Pte & (PTE_ADDR_MASK | PTE_DIRTY)) | MiPteFlags(V, *State) | PTE_PRESENT;
        MiFlushProcessTlb(P, Va, 1);
        Status = STATUS_SUCCESS;
        goto Out;
    }

    if (MiIsPageFilePte(*Pte)) {
        uint64_t Entry = *Pte;
        if (PagedIn && PagedInEntry == Entry) {
            // Read on the previous pass and still wanted: install it.
            MiFreePageFileSlot(MiPageFilePteSlot(Entry));
            As->PagedOutPages--;
            *Pte = PagedIn | MiPteFlags(V, *State) | PTE_PRESENT;
            PagedIn = 0;
            MiNoteResident(As);
            MiFlushProcessTlb(P, Va, 1);
            Status = STATUS_SUCCESS;
            goto Out;
        }
        // Read the slot without locks, then retry the fault. The slot
        // cannot be reused before this PTE changes; if it changed, the
        // page read is dropped.
        KeReleaseSpinLock(&As->Lock, Old);
        if (PagedIn)
            MmFreePhysicalPages(PagedIn, 1);
        PagedIn = MmAllocatePhysicalPages(1);
        if (!PagedIn) {
            Status = STATUS_NO_MEMORY;
            KeAcquireSpinLock(&As->Lock, &Old);
            goto Out;
        }
        Status = MiReadPageFile(MiPageFilePteSlot(Entry), PagedIn);
        if (!NT_SUCCESS(Status)) {
            KdPrint("mm: page file read failed (0x%08x) at %p\n", (unsigned)Status, (void *)Va);
            MmFreePhysicalPages(PagedIn, 1);
            return STATUS_IN_PAGE_ERROR;
        }
        PagedInEntry = Entry;
        goto Retry;
    }

    uint64_t Pa = *Pte & PTE_ADDR_MASK;     // kept by a NOACCESS/guard protect, or in transition
    if (Pa) {
        *Pte = Pa | (*Pte & PTE_DIRTY) | MiPteFlags(V, *State) | PTE_PRESENT;
        MiFlushProcessTlb(P, Va, 1);
        Status = STATUS_SUCCESS;            // a write to a copy-on-write page faults again
        goto Out;
    }

    if (V->Type == MEM_PRIVATE) {
        Pa = MmAllocatePhysicalPages(1);
        if (!Pa) {
            Status = STATUS_NO_MEMORY;
            goto Out;
        }
        memset(MmPhysToVirt(Pa), 0, PAGE_SIZE);
        MI_COUNT(DemandZeroFaults, 1);
    } else {
        uint64_t Index = V->FirstPage + (Va - V->Start) / PAGE_SIZE;
        Status = MiAcquireSegmentPage(V->Segment, Index, false, &Pa);
        if (Status == STATUS_PENDING) {
            // The page must be read from its file: drop the lock (the view's
            // section stays referenced), read it, then retry the fault.
            SECTION *Section = V->Section;
            ObReferenceObject(Section);
            KeReleaseSpinLock(&As->Lock, Old);
            Status = MiAcquireSegmentPage(Section->Segment, Index, true, &Pa);
            if (NT_SUCCESS(Status))
                MiReleasePage(Pa);           // the segment keeps it
            ObDereferenceObject(Section);
            if (NT_SUCCESS(Status))
                goto Retry;
            if (PagedIn)
                MmFreePhysicalPages(PagedIn, 1);
            return Status;
        }
        if (!NT_SUCCESS(Status))
            goto Out;
        if (Write && MiIsCopyOnWrite(V, *State)) {
            Status = CopyOnWrite(P, V, Va, Pte, Pa, false);
            goto Out;
        }
    }
    *Pte = Pa | MiPteFlags(V, *State) | PTE_PRESENT;
    MiNoteResident(As);
    MiFlushProcessTlb(P, Va, 1);
    Status = STATUS_SUCCESS;
Out:
    KeReleaseSpinLock(&As->Lock, Old);
    if (Status == STATUS_NO_MEMORY && !TrimmedOnce) {
        // Out of pages: take back what can be taken from working sets and
        // the file cache, write pages to the page file, then try once more.
        TrimmedOnce = true;
        MmTrimWorkingSets(NULL, MM_TRIM_ALL | MM_TRIM_ZERO_PAGES);
        MiWriteBackDirtyPages();
        MmTrimSectionCache();
        MiPageOutWorkingSets(MM_TRIM_ALL, 256);
        goto Retry;
    }
    if (PagedIn)
        MmFreePhysicalPages(PagedIn, 1);   // not needed after all
    return Status;
}

NTSTATUS MmAccessFault(uint64_t ErrorCode, uint64_t Address, KPROCESSOR_MODE Mode, KTRAP_FRAME *Frame)
{
    if (Address < MM_USER_PROBE_ADDRESS) {
        // A kernel read of a present user page can only be an SMAP
        // violation; a kernel write may hit a copy-on-write page (copy
        // routines writing to a view), UserFault tells them apart.
        if (Mode == KernelMode && (ErrorCode & PF_PRESENT) && !(ErrorCode & PF_WRITE))
            return STATUS_ACCESS_VIOLATION;
        return UserFault(ErrorCode, Address, Mode);
    }
    return STATUS_ACCESS_VIOLATION;         // kernel space is never demand paged
}

// ---------------------------------------------------------------------------
// Counters
// ---------------------------------------------------------------------------

NTSTATUS MmQueryProcessVmCounters(KPROCESS *Process, VM_COUNTERS_EX *C)
{
    KPROCESS *P = ResolveProcess(Process);
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As)
        return STATUS_INVALID_PARAMETER;
    memset(C, 0, sizeof(*C));
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    C->PeakVirtualSize = As->PeakVirtualSize;
    C->VirtualSize = As->VirtualSize;
    C->PageFaultCount = (uint32_t)As->PageFaults;
    C->PeakWorkingSetSize = As->PeakResidentPages * PAGE_SIZE;
    C->WorkingSetSize = As->ResidentPages * PAGE_SIZE;
    C->PagefileUsage = (As->CommittedPages + As->CopiedPages) * PAGE_SIZE;
    C->PeakPagefileUsage = As->PeakPrivatePages * PAGE_SIZE;
    C->PrivateUsage = C->PagefileUsage;
    KeReleaseSpinLock(&As->Lock, Old);
    return STATUS_SUCCESS;
}
