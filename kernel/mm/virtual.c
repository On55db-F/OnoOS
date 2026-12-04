// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Process address spaces: virtual address descriptors (VADs), the NT
// virtual memory services and user-mode page faults.
//
// Each process has a PML4 whose upper half is copied from the kernel's (the
// kernel-half PDPTs are shared, see paging.c) and a list of VADs sorted by
// address. A VAD describes one reservation (64 KiB aligned) and keeps, per
// page, whether it is committed and its protection. Committed pages get a
// physical page on first touch (demand-zero). Semantics follow the public
// documentation of NtAllocateVirtualMemory, NtFreeVirtualMemory,
// NtProtectVirtualMemory and NtQueryVirtualMemory.

#include <onoos/mm.h>
#include <onoos/amd64.h>

#define VAD_TAG   POOL_TAG('V', 'a', 'd', ' ')
#define AS_TAG    POOL_TAG('M', 'm', 'A', 's')

#define PAGE_COMMITTED 0x8000u      // in MMVAD.PageState, with the PAGE_* protection

typedef struct MMVAD {
    LIST_ENTRY Link;                // MM_ADDRESS_SPACE.VadList, sorted by Start
    uint64_t Start;                 // first byte (64 KiB aligned)
    uint64_t End;                   // one past the last byte (page aligned)
    uint32_t AllocationProtect;
    uint32_t Type;                  // MEM_PRIVATE (MEM_IMAGE / MEM_MAPPED later)
    uint16_t *PageState;            // per page: PAGE_COMMITTED | protection
} MMVAD;

struct MM_ADDRESS_SPACE {
    KSPIN_LOCK Lock;
    LIST_ENTRY VadList;
    uint64_t CommittedPages;
    uint64_t ResidentPages;
};

static inline uint64_t VadPages(const MMVAD *V) { return (V->End - V->Start) / PAGE_SIZE; }

static KPROCESS *ResolveProcess(KPROCESS *Process)
{
    return Process ? Process : KeGetCurrentThread()->ActiveProcess;
}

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

// ---------------------------------------------------------------------------
// VAD lookup
// ---------------------------------------------------------------------------

static MMVAD *FindVad(MM_ADDRESS_SPACE *As, uint64_t Address)
{
    for (LIST_ENTRY *E = As->VadList.Flink; E != &As->VadList; E = E->Flink) {
        MMVAD *V = CONTAINING_RECORD(E, MMVAD, Link);
        if (Address < V->Start)
            return NULL;
        if (Address < V->End)
            return V;
    }
    return NULL;
}

static bool RangeIsFree(MM_ADDRESS_SPACE *As, uint64_t Start, uint64_t End)
{
    for (LIST_ENTRY *E = As->VadList.Flink; E != &As->VadList; E = E->Flink) {
        MMVAD *V = CONTAINING_RECORD(E, MMVAD, Link);
        if (V->Start >= End)
            return true;
        if (V->End > Start)
            return false;
    }
    return true;
}

// Finds a free, 64 KiB aligned range of Size bytes.
static uint64_t FindFreeRange(MM_ADDRESS_SPACE *As, uint64_t Size, bool TopDown)
{
    uint64_t Lowest = MM_LOWEST_USER_ADDRESS, Highest = MM_HIGHEST_USER_ADDRESS + 1;
    if (TopDown) {
        uint64_t Limit = Highest;
        for (LIST_ENTRY *E = As->VadList.Blink; ; E = E->Blink) {
            uint64_t GapStart = E == &As->VadList ? Lowest
                              : ALIGN_UP(CONTAINING_RECORD(E, MMVAD, Link)->End, MM_ALLOCATION_GRANULARITY);
            if (Limit >= Size && ALIGN_DOWN(Limit - Size, MM_ALLOCATION_GRANULARITY) >= GapStart)
                return ALIGN_DOWN(Limit - Size, MM_ALLOCATION_GRANULARITY);
            if (E == &As->VadList)
                return 0;
            Limit = CONTAINING_RECORD(E, MMVAD, Link)->Start;
        }
    }
    uint64_t Candidate = Lowest;
    for (LIST_ENTRY *E = As->VadList.Flink; E != &As->VadList; E = E->Flink) {
        MMVAD *V = CONTAINING_RECORD(E, MMVAD, Link);
        if (Candidate + Size <= V->Start)
            return Candidate;
        Candidate = ALIGN_UP(V->End, MM_ALLOCATION_GRANULARITY);
    }
    return Candidate + Size <= Highest ? Candidate : 0;
}

static void InsertVad(MM_ADDRESS_SPACE *As, MMVAD *New)
{
    LIST_ENTRY *E = As->VadList.Flink;
    while (E != &As->VadList && CONTAINING_RECORD(E, MMVAD, Link)->Start < New->Start)
        E = E->Flink;
    InsertBeforeList(E, &New->Link);
}

// Releases the physical pages of [Start, End) inside V.
static void DecommitRange(KPROCESS *P, MMVAD *V, uint64_t Start, uint64_t End)
{
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE) {
        uint16_t *State = &V->PageState[(Va - V->Start) / PAGE_SIZE];
        if (*State & PAGE_COMMITTED)
            As->CommittedPages--;
        *State = 0;
        uint64_t Pte = MiUnmapPage(P->DirectoryTableBase, Va);
        if (Pte & PTE_PRESENT) {
            MmFreePhysicalPages(Pte & PTE_ADDR_MASK, 1);
            As->ResidentPages--;
        }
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
    Process->AddressSpace = As;
    Process->DirectoryTableBase = Pml4Pa;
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

void MmDeleteProcessAddressSpace(KPROCESS *Process)
{
    MM_ADDRESS_SPACE *As = Process->AddressSpace;
    if (!As)
        return;
    if ((KeReadCr3() & PTE_ADDR_MASK) == Process->DirectoryTableBase)
        KeBugCheck(KE_STOP_MEMORY_MANAGEMENT, 0x2000, (uint64_t)Process, 0, 0);

    while (!IsListEmpty(&As->VadList)) {
        MMVAD *V = CONTAINING_RECORD(RemoveHeadList(&As->VadList), MMVAD, Link);
        DecommitRange(Process, V, V->Start, V->End);
        ExFreePoolWithTag(V->PageState, VAD_TAG);
        ExFreePoolWithTag(V, VAD_TAG);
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
    if (!(AllocationType & (MEM_COMMIT | MEM_RESERVE)) ||
        (AllocationType & ~(MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN | MEM_RESET)))
        return STATUS_INVALID_PARAMETER;
    if (!ValidProtection(Protect))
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
            if (!RangeIsFree(As, Start, End)) {
                Status = STATUS_CONFLICTING_ADDRESSES;
                goto Out;
            }
        } else {
            uint64_t Bytes = ALIGN_UP(Size, PAGE_SIZE);
            Start = FindFreeRange(As, Bytes, AllocationType & MEM_TOP_DOWN);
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
        InsertVad(As, V);
        if (AllocationType & MEM_COMMIT) {
            for (uint64_t i = 0; i < VadPages(V); i++)
                State[i] = (uint16_t)(PAGE_COMMITTED | Protect);
            As->CommittedPages += VadPages(V);
        }
        *BaseAddress = (void *)Start;
        *RegionSize = End - Start;
        goto Out;
    }

    // Commit inside an existing reservation.
    {
        uint64_t Start = ALIGN_DOWN(Base, PAGE_SIZE);
        uint64_t End = ALIGN_UP(Base + Size, PAGE_SIZE);
        MMVAD *V = Base ? FindVad(As, Start) : NULL;
        if (!V || End > V->End) {
            Status = V ? STATUS_CONFLICTING_ADDRESSES : STATUS_MEMORY_NOT_ALLOCATED;
            goto Out;
        }
        for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE) {
            uint16_t *S = &V->PageState[(Va - V->Start) / PAGE_SIZE];
            if (!(*S & PAGE_COMMITTED))
                As->CommittedPages++;
            *S = (uint16_t)(PAGE_COMMITTED | Protect);
            uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
            if (Pte && (*Pte & PTE_PRESENT)) {
                if (!ProtCanRead(Protect) || (Protect & PAGE_GUARD)) {
                    MmFreePhysicalPages(*Pte & PTE_ADDR_MASK, 1);
                    *Pte = 0;
                    As->ResidentPages--;
                } else {
                    *Pte = (*Pte & PTE_ADDR_MASK) | PteFlags(Protect) | PTE_PRESENT;
                }
                MiFlushTlbPage(Va);
            }
        }
        *BaseAddress = (void *)Start;
        *RegionSize = End - Start;
    }
Out:
    KeReleaseSpinLock(&As->Lock, Old);
    return Status;
}

NTSTATUS MmFreeVirtualMemory(KPROCESS *Process, void **BaseAddress, size_t *RegionSize, uint32_t FreeType)
{
    KPROCESS *P = ResolveProcess(Process);
    MM_ADDRESS_SPACE *As = P->AddressSpace;
    if (!As || (FreeType != MEM_RELEASE && FreeType != MEM_DECOMMIT))
        return STATUS_INVALID_PARAMETER;
    uint64_t Base = (uint64_t)*BaseAddress, Size = *RegionSize;

    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    NTSTATUS Status = STATUS_SUCCESS;
    MMVAD *V = FindVad(As, Base);
    if (!V) {
        Status = STATUS_MEMORY_NOT_ALLOCATED;
        goto Out;
    }
    if (FreeType == MEM_RELEASE) {
        // Only whole reservations: base = allocation base, size 0 (or the full size).
        if (Base != V->Start || (Size != 0 && ALIGN_UP(Size, PAGE_SIZE) != V->End - V->Start)) {
            Status = STATUS_INVALID_PARAMETER;
            goto Out;
        }
        DecommitRange(P, V, V->Start, V->End);
        RemoveEntryList(&V->Link);
        *BaseAddress = (void *)V->Start;
        *RegionSize = V->End - V->Start;
        ExFreePoolWithTag(V->PageState, VAD_TAG);
        ExFreePoolWithTag(V, VAD_TAG);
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
        DecommitRange(P, V, Start, End);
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
    uint64_t Start = ALIGN_DOWN(Base, PAGE_SIZE);
    uint64_t End = ALIGN_UP(Base + *RegionSize, PAGE_SIZE);
    if (End <= Start)
        return STATUS_INVALID_PARAMETER;

    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    NTSTATUS Status = STATUS_SUCCESS;
    MMVAD *V = FindVad(As, Start);
    if (!V || End > V->End) {
        Status = V ? STATUS_CONFLICTING_ADDRESSES : STATUS_MEMORY_NOT_ALLOCATED;
        goto Out;
    }
    for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE)
        if (!(V->PageState[(Va - V->Start) / PAGE_SIZE] & PAGE_COMMITTED)) {
            Status = STATUS_NOT_COMMITTED;
            goto Out;
        }
    if (OldProtect)
        *OldProtect = V->PageState[(Start - V->Start) / PAGE_SIZE] & 0x7FF;
    for (uint64_t Va = Start; Va < End; Va += PAGE_SIZE) {
        V->PageState[(Va - V->Start) / PAGE_SIZE] = (uint16_t)(PAGE_COMMITTED | NewProtect);
        uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, false);
        if (Pte && (*Pte & PTE_PRESENT)) {
            if (!ProtCanRead(NewProtect) || (NewProtect & PAGE_GUARD))
                *Pte &= ~PTE_PRESENT;       // keep the page, fault on access
            else
                *Pte = (*Pte & PTE_ADDR_MASK) | PteFlags(NewProtect) | PTE_PRESENT;
            MiFlushTlbPage(Va);
        } else if (Pte && (*Pte & PTE_ADDR_MASK) && ProtCanRead(NewProtect) && !(NewProtect & PAGE_GUARD)) {
            *Pte = (*Pte & PTE_ADDR_MASK) | PteFlags(NewProtect) | PTE_PRESENT;
            MiFlushTlbPage(Va);
        }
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
    MMVAD *V = FindVad(As, A);
    if (!V) {
        // Free region up to the next VAD.
        uint64_t Next = MM_HIGHEST_USER_ADDRESS + 1;
        for (LIST_ENTRY *E = As->VadList.Flink; E != &As->VadList; E = E->Flink) {
            MMVAD *W = CONTAINING_RECORD(E, MMVAD, Link);
            if (W->Start > A) {
                Next = W->Start;
                break;
            }
        }
        Info->BaseAddress = (void *)A;
        Info->RegionSize = Next - A;
        Info->State = MEM_FREE;
        Info->Protect = PAGE_NOACCESS;
    } else {
        uint16_t First = V->PageState[(A - V->Start) / PAGE_SIZE];
        uint64_t End = A;
        while (End < V->End && V->PageState[(End - V->Start) / PAGE_SIZE] == First)
            End += PAGE_SIZE;
        Info->BaseAddress = (void *)A;
        Info->AllocationBase = (void *)V->Start;
        Info->AllocationProtect = V->AllocationProtect;
        Info->RegionSize = End - A;
        Info->State = (First & PAGE_COMMITTED) ? MEM_COMMIT : MEM_RESERVE;
        Info->Protect = (First & PAGE_COMMITTED) ? (First & 0x7FFu) : 0;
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
    KIRQL Old;
    KeAcquireSpinLock(&As->Lock, &Old);
    NTSTATUS Status = STATUS_ACCESS_VIOLATION;
    MMVAD *V = FindVad(As, Va);
    if (!V)
        goto Out;
    uint16_t *State = &V->PageState[(Va - V->Start) / PAGE_SIZE];
    uint32_t Prot = *State & 0x7FF;
    if (!(*State & PAGE_COMMITTED) || !ProtCanRead(Prot))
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
                if (!(*Below & PAGE_COMMITTED))
                    As->CommittedPages++;
                *Below = (uint16_t)(PAGE_COMMITTED | PAGE_READWRITE | PAGE_GUARD);
                Status = STATUS_SUCCESS;     // retry the access on the now normal page
            } else {
                Status = STATUS_STACK_OVERFLOW;
            }
        }
        if (Status != STATUS_SUCCESS)
            goto Out;
    }

    if ((ErrorCode & PF_WRITE) && !ProtCanWrite(Prot))
        goto Out;
    if ((ErrorCode & PF_FETCH) && !ProtCanExecute(Prot))
        goto Out;

    uint64_t *Pte = MiGetPte(P->DirectoryTableBase, Va, true);
    if (!Pte) {
        Status = STATUS_NO_MEMORY;
        goto Out;
    }
    if (*Pte & PTE_PRESENT) {
        // Present and allowed by the VAD: another thread resolved it, or the
        // protection was relaxed. Refresh the PTE and retry.
        *Pte = (*Pte & PTE_ADDR_MASK) | PteFlags(Prot) | PTE_PRESENT;
        MiFlushTlbPage(Va);
        Status = STATUS_SUCCESS;
        goto Out;
    }
    uint64_t Pa = *Pte & PTE_ADDR_MASK;     // kept by a NOACCESS/guard protect
    if (!Pa) {
        Pa = MmAllocatePhysicalPages(1);
        if (!Pa) {
            Status = STATUS_NO_MEMORY;
            goto Out;
        }
        memset(MmPhysToVirt(Pa), 0, PAGE_SIZE);
        As->ResidentPages++;
    }
    *Pte = Pa | PteFlags(Prot) | PTE_PRESENT;
    MiFlushTlbPage(Va);
    Status = STATUS_SUCCESS;
Out:
    KeReleaseSpinLock(&As->Lock, Old);
    return Status;
}

NTSTATUS MmAccessFault(uint64_t ErrorCode, uint64_t Address, KPROCESSOR_MODE Mode, KTRAP_FRAME *Frame)
{
    if (Address < MM_USER_PROBE_ADDRESS) {
        // A kernel access to a present user page is an SMAP violation or a
        // write to a read-only page: let the caller's fixup (if any) decide.
        if (Mode == KernelMode && (ErrorCode & PF_PRESENT))
            return STATUS_ACCESS_VIOLATION;
        return UserFault(ErrorCode, Address, Mode);
    }
    return STATUS_ACCESS_VIOLATION;         // kernel space is never demand paged
}
