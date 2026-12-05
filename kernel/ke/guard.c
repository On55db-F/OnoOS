// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Control-flow guard for the kernel's indirect calls: the valid targets and
// the slow path of the check (the fast path is KiGuardDispatch in
// ke/amd64/guard.S; docs/HARDENING.md has the design and the costs).
//
//   - The kernel image: one bit per byte of the image, set for each entry of
//     the function table the linker builds with /guard:cf (every function
//     whose address is taken, and the entry point). The bitmap is built at
//     boot and made read-only.
//   - Driver images (MmLoadSystemImage): a driver built with /guard:cf gets
//     the same kind of bitmap, and its own guard function pointers are
//     pointed at the kernel's routines. A driver without a function table
//     (built by a toolchain without guard support) is valid as a whole, so
//     that such drivers keep working.
//   - Anything else (pool, stacks, user memory, the middle of a function)
//     stops the system: KERNEL_SECURITY_CHECK_FAILURE, type 10.
//
// The state (bitmap pointers, image ranges) lives on a page of its own that
// is read-only except while a driver is registered, so changing it needs a
// page table write first.

#include <onoos/ke.h>
#include <onoos/mm.h>
#include <onoos/pe.h>

#define KI_GUARD_MAX_IMAGES 64

typedef struct {
    uint64_t Start;                 // 0 = free slot
    uint64_t End;
    const uint8_t *Bitmap;          // NULL: the whole image is valid
    uint64_t BitmapBytes;
} KI_GUARD_IMAGE;

typedef struct {
    const uint8_t *Bitmap;          // offsets 0, 8, 16: used by guard.S
    uint64_t ImageBase;
    uint64_t ImageSize;
    uint64_t BitmapBytes;
    uint64_t Targets;
    KI_GUARD_IMAGE Images[KI_GUARD_MAX_IMAGES];
} KI_GUARD_STATE;

_Static_assert(__builtin_offsetof(KI_GUARD_STATE, Bitmap) == 0, "guard.S");
_Static_assert(__builtin_offsetof(KI_GUARD_STATE, ImageBase) == 8, "guard.S");
_Static_assert(__builtin_offsetof(KI_GUARD_STATE, ImageSize) == 16, "guard.S");
_Static_assert(sizeof(KI_GUARD_STATE) <= PAGE_SIZE, "one page");

__attribute__((section(".guard"), aligned(PAGE_SIZE))) KI_GUARD_STATE KiGuardState;

static KSPIN_LOCK KiGuardLock;      // registration of driver images

// Self-test hook: an invalid target is then sent to KiGuardRejected once
// instead of stopping the system. Writable, but it can only turn a call
// into a call of KiGuardRejected, never into a call of the invalid target.
static volatile bool KiGuardTestArmed;
static volatile uint64_t KiGuardTestRejected;
#define KI_GUARD_REJECTED 0x6775617264ULL

static uint64_t KiGuardRejected(void)
{
    return KI_GUARD_REJECTED;
}

static inline bool BitSet(const uint8_t *Bitmap, uint64_t Offset)
{
    return Bitmap[Offset >> 3] & (1u << (Offset & 7));
}

static void SetStateWritable(bool Writable)
{
    MmSetKernelPagesWritable(&KiGuardState, PAGE_SIZE, Writable);
}

// Builds the bitmap of an image's valid call targets from its load
// configuration. NULL if the image has no guard function table (or it is
// malformed, or memory ran out: then *Malformed tells which).
static uint8_t *BuildBitmap(const uint8_t *Base, uint64_t Size, uint64_t *BitmapBytes, uint64_t *Count,
                            bool *Malformed)
{
    *Malformed = false;
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)Base;
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(Base + Dos->PeHeaderOffset);
    if (Nt->OptionalHeader.NumberOfRvaAndSizes <= PE_DIR_LOAD_CONFIG)
        return NULL;
    const PE_DATA_DIRECTORY *Dir = &Nt->OptionalHeader.DataDirectory[PE_DIR_LOAD_CONFIG];
    if (!Dir->VirtualAddress || Dir->Size < PE_LOAD_CONFIG_GUARD_END ||
        (uint64_t)Dir->VirtualAddress + PE_LOAD_CONFIG_GUARD_END > Size)
        return NULL;
    const uint8_t *Config = Base + Dir->VirtualAddress;
    uint32_t ConfigSize, Flags;
    uint64_t TableVa, Entries;
    memcpy(&ConfigSize, Config, 4);
    memcpy(&TableVa, Config + PE_LOAD_CONFIG_GUARD_FUNCTION_TABLE, 8);
    memcpy(&Entries, Config + PE_LOAD_CONFIG_GUARD_FUNCTION_COUNT, 8);
    memcpy(&Flags, Config + PE_LOAD_CONFIG_GUARD_FLAGS, 4);
    if (ConfigSize < PE_LOAD_CONFIG_GUARD_END || !(Flags & PE_GUARD_CF_FUNCTION_TABLE_PRESENT) || !TableVa)
        return NULL;
    uint64_t Stride = 4 + (Flags >> PE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT);
    uint64_t Table = TableVa - (uint64_t)Base;
    if (TableVa < (uint64_t)Base || Table > Size || Entries > (Size - Table) / Stride) {
        *Malformed = true;
        return NULL;
    }

    uint64_t Bytes = ALIGN_UP((Size + 7) / 8, PAGE_SIZE);
    uint8_t *Bitmap = MmAllocateNonPagedMemory(Bytes);
    if (!Bitmap) {
        *Malformed = true;
        return NULL;
    }
    memset(Bitmap, 0, Bytes);
    uint64_t Valid = 0;
    for (uint64_t i = 0; i < Entries; i++) {
        uint32_t Rva;
        memcpy(&Rva, Base + Table + i * Stride, 4);
        if (Rva < Size) {
            Bitmap[Rva >> 3] |= (uint8_t)(1u << (Rva & 7));
            Valid++;
        }
    }
    MmSetKernelPagesWritable(Bitmap, Bytes, false);
    *BitmapBytes = Bytes;
    *Count = Valid;
    return Bitmap;
}

void KiGuardInitialize(void)
{
    extern const uint8_t __ImageBase[];
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)__ImageBase;
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(__ImageBase + Dos->PeHeaderOffset);
    uint64_t Size = ALIGN_UP(Nt->OptionalHeader.SizeOfImage, PAGE_SIZE);
    uint64_t Bytes = 0, Count = 0;
    bool Malformed;
    uint8_t *Bitmap = BuildBitmap(__ImageBase, Size, &Bytes, &Count, &Malformed);
    if (!Bitmap) {
        KdPrint("ke: control-flow guard OFF (%s)\n", Malformed ? "bad function table or no memory"
                                                               : "the kernel has no function table");
        SetStateWritable(false);
        return;
    }
    KiGuardState.ImageBase = (uint64_t)__ImageBase;
    KiGuardState.ImageSize = Size;
    KiGuardState.BitmapBytes = Bytes;
    KiGuardState.Targets = Count;
    __atomic_store_n(&KiGuardState.Bitmap, Bitmap, __ATOMIC_RELEASE);   // the check is on from here
    SetStateWritable(false);
    KdPrint("ke: control-flow guard on: %llu valid call targets in the kernel, %llu KiB bitmap\n",
            (unsigned long long)Count, (unsigned long long)(Bytes >> 10));
}

// Called by KiGuardDispatch / KiGuardCheck for a target the fast path did
// not accept. Any IRQL, no locks: returns where to jump.
uint64_t KiGuardCheckTarget(uint64_t Target)
{
    const KI_GUARD_STATE *S = &KiGuardState;
    const uint8_t *Bitmap = __atomic_load_n(&S->Bitmap, __ATOMIC_ACQUIRE);
    if (!Bitmap)
        return Target;
    if (Target - S->ImageBase < S->ImageSize) {
        if (BitSet(Bitmap, Target - S->ImageBase))
            return Target;
    } else {
        for (unsigned i = 0; i < KI_GUARD_MAX_IMAGES; i++) {
            const KI_GUARD_IMAGE *I = &S->Images[i];
            uint64_t Start = __atomic_load_n(&I->Start, __ATOMIC_ACQUIRE);
            if (!Start || Target < Start || Target >= I->End)
                continue;
            if (!I->Bitmap || BitSet(I->Bitmap, Target - Start))
                return Target;
            break;
        }
    }
    if (KiGuardTestArmed) {
        KiGuardTestArmed = false;
        KiGuardTestRejected = Target;
        return (uint64_t)KiGuardRejected;
    }
    KeBugCheck(KE_STOP_SECURITY_CHECK_FAILURE, KE_SECURITY_CHECK_GUARD_ICALL, Target,
               (uint64_t)__builtin_return_address(0), 0);
}

// A driver image, after relocation and before its code runs or its pages
// become read-only: points its guard function pointers at the kernel's
// routines and records its valid targets.
NTSTATUS KiGuardRegisterImage(uint8_t *Base, uint64_t Size)
{
    extern const uint64_t __guard_dispatch_icall_fptr, __guard_check_icall_fptr;
    unsigned Patched = 0;
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)Base;
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(Base + Dos->PeHeaderOffset);
    if (Nt->OptionalHeader.NumberOfRvaAndSizes > PE_DIR_LOAD_CONFIG) {
        const PE_DATA_DIRECTORY *Dir = &Nt->OptionalHeader.DataDirectory[PE_DIR_LOAD_CONFIG];
        if (Dir->VirtualAddress && Dir->Size >= PE_LOAD_CONFIG_GUARD_FUNCTION_TABLE &&
            (uint64_t)Dir->VirtualAddress + PE_LOAD_CONFIG_GUARD_FUNCTION_TABLE <= Size) {
            static const uint32_t Slots[2] = { PE_LOAD_CONFIG_GUARD_CHECK_FUNCTION,
                                                PE_LOAD_CONFIG_GUARD_DISPATCH_FUNCTION };
            const uint64_t Routines[2] = { __guard_check_icall_fptr, __guard_dispatch_icall_fptr };
            for (unsigned k = 0; k < 2; k++) {
                uint64_t Va;
                memcpy(&Va, Base + Dir->VirtualAddress + Slots[k], 8);
                if (Va >= (uint64_t)Base && Va - (uint64_t)Base <= Size - 8 && !(Va & 7)) {
                    memcpy((void *)Va, &Routines[k], 8);
                    Patched++;
                }
            }
        }
    }

    uint64_t Bytes = 0, Count = 0;
    bool Malformed;
    uint8_t *Bitmap = BuildBitmap(Base, Size, &Bytes, &Count, &Malformed);
    if (Malformed)
        return STATUS_INVALID_IMAGE_FORMAT;

    NTSTATUS Status = STATUS_INSUFFICIENT_RESOURCES;
    KIRQL Old;
    KeAcquireSpinLock(&KiGuardLock, &Old);
    for (unsigned i = 0; i < KI_GUARD_MAX_IMAGES; i++) {
        KI_GUARD_IMAGE *I = &KiGuardState.Images[i];
        if (I->Start)
            continue;
        SetStateWritable(true);
        I->End = (uint64_t)Base + Size;
        I->Bitmap = Bitmap;
        I->BitmapBytes = Bytes;
        __atomic_store_n(&I->Start, (uint64_t)Base, __ATOMIC_RELEASE);
        SetStateWritable(false);
        Status = STATUS_SUCCESS;
        break;
    }
    KeReleaseSpinLock(&KiGuardLock, Old);
    if (!NT_SUCCESS(Status) && Bitmap) {
        MmSetKernelPagesWritable(Bitmap, Bytes, true);
        MmFreeNonPagedMemory(Bitmap, Bytes);
    }
    if (NT_SUCCESS(Status))
        KdPrint("ke: control-flow guard: image at %p, %s, %u guard pointers set\n", Base,
                Bitmap ? "its function table checked" : "no function table: valid as a whole", Patched);
    return Status;
}

void KiGuardUnregisterImage(uint8_t *Base)
{
    const uint8_t *Bitmap = NULL;
    uint64_t Bytes = 0;
    KIRQL Old;
    KeAcquireSpinLock(&KiGuardLock, &Old);
    for (unsigned i = 0; i < KI_GUARD_MAX_IMAGES; i++) {
        KI_GUARD_IMAGE *I = &KiGuardState.Images[i];
        if (I->Start != (uint64_t)Base)
            continue;
        SetStateWritable(true);
        __atomic_store_n(&I->Start, 0, __ATOMIC_RELEASE);
        Bitmap = I->Bitmap;
        Bytes = I->BitmapBytes;
        I->End = 0;
        I->Bitmap = NULL;
        SetStateWritable(false);
        break;
    }
    KeReleaseSpinLock(&KiGuardLock, Old);
    if (Bitmap) {
        MmSetKernelPagesWritable((void *)Bitmap, Bytes, true);
        MmFreeNonPagedMemory((void *)Bitmap, Bytes);
    }
}

// --- Self-test -----------------------------------------------------------------

typedef uint64_t (*KI_GUARD_TEST_FN)(uint64_t);

__attribute__((noinline)) static uint64_t KiGuardTestTarget(uint64_t Value)
{
    return Value + 1;
}

void KiGuardSelfTest(void (*Check)(bool Ok, const char *What))
{
    if (!KiGuardState.Bitmap) {
        Check(true, "cfg: control-flow guard not built in (no function table)");
        return;
    }
    volatile KI_GUARD_TEST_FN Fn = KiGuardTestTarget;
    Check(Fn(41) == 42, "cfg: an indirect call to a valid kernel function goes through");

    // The middle of a function: a classic ROP/JOP pivot.
    uint64_t Bad = (uint64_t)KiGuardTestTarget + 1;
    KiGuardTestArmed = true;
    Fn = (KI_GUARD_TEST_FN)Bad;
    uint64_t R = Fn(1);
    Check(R == KI_GUARD_REJECTED && KiGuardTestRejected == Bad && !KiGuardTestArmed,
          "cfg: an indirect call into the middle of a function is refused");

    // Data (pool memory) outside every image.
    void *Pool = ExAllocatePoolWithTag(64, 'tfgC');
    KiGuardTestArmed = true;
    Fn = (KI_GUARD_TEST_FN)Pool;
    R = Fn(1);
    Check(R == KI_GUARD_REJECTED && KiGuardTestRejected == (uint64_t)Pool,
          "cfg: an indirect call to pool memory is refused");
    ExFreePoolWithTag(Pool, 'tfgC');
    KiGuardTestArmed = false;

    // The state page cannot be written without a page table change.
    uint64_t *Pte = MiGetPte(0, (uint64_t)&KiGuardState, false);
    Check(Pte && !(*Pte & PTE_WRITE), "cfg: the guard state page is read-only");
    Pte = MiGetPte(0, (uint64_t)KiGuardState.Bitmap, false);
    Check(Pte && !(*Pte & PTE_WRITE), "cfg: the kernel's valid-target bitmap is read-only");
}
