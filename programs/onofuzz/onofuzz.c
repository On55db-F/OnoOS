// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onofuzz: system call fuzzer (test ISO only, see tools/syscall-fuzz.sh).
//
// The kernel runs it several times after onoinit when the system files hold
// ONOFUZZ.EXE. Each run calls every Nt* service of <onoos/syscall.h>, plus
// numbers past the end of the table, many thousand times with hostile
// arguments:
//   - pointers: NULL, kernel addresses (image, direct map, top page),
//     non-canonical ones, the last user page and the probe limit, a
//     no-access guard page right after the scratch buffer (so that buffers
//     straddle it), a read-only page, unaligned ones, and pointers into a
//     scratch buffer refilled before every call with nested structures
//     (OBJECT_ATTRIBUTES, UNICODE_STRING, security descriptors, sizes) whose
//     own pointers are hostile too;
//   - handles: real ones of every type (event, section, token, process,
//     thread, duplicates), closed ones, pseudo handles, kernel-handle
//     values, garbage;
//   - lengths, access masks, flags and information classes at their edges.
//
// What counts as a kernel bug: a STOP or a hang (seen by the test script),
// kernel pool that the runs leave behind (reported by the kernel at the
// end), and what this program checks after every call:
//   - a read-only page is never changed (the kernel must not write through
//     a user pointer to read-only memory);
//   - no kernel address ever appears in user memory that the call wrote
//     (information leak, defeats address randomisation);
//   - NtContinue never resumes user mode with a kernel code segment, IOPL,
//     or other privileged RFLAGS bits, whatever the context asked for.
// A finding prints "onofuzz: BUG"; the test script fails on it.
//
// The program protects itself from the services that would legitimately end
// or hang it (terminating itself, freeing or protecting its own memory,
// infinite waits, APCs to random code): those get arguments that point at
// a sacrificial region, short time-outs and a known APC routine. Everything
// else is random. Set the seed with -DONOFUZZ_SEED=n to replay a run (the
// seed of each run is printed first).

#include <onoos/ntapi.h>
#include <onoos/context.h>
#include <onoos/syscall.h>

NTSTATUS FuzzSyscall(uint32_t Number, const uint64_t Args[16]);
uint64_t FuzzContinue(CONTEXT *Context, uint32_t Number, uint32_t TestAlert);
uint32_t FuzzReadCs(void);
uint32_t FuzzReadSs(void);
uint64_t FuzzReadFlags(void);

#ifndef ONOFUZZ_ITERATIONS
#define ONOFUZZ_ITERATIONS 30000
#endif

#define ARRAY_SIZE(A) (sizeof(A) / sizeof((A)[0]))
#define PAGE 4096u
#define SCRATCH_SIZE (16 * PAGE)
#define VICTIM_SIZE (64 * PAGE)
#define KERNEL_LOW 0xFFFF800000000000ULL

// --- Output ------------------------------------------------------------------

static void Print(const char *Format, ...)
{
    char Text[256];
    WCHAR Wide[256];
    va_list Args;
    va_start(Args, Format);
    int Length = _vsnprintf(Text, sizeof(Text) - 1, Format, Args);
    va_end(Args);
    if (Length < 0)
        Length = sizeof(Text) - 1;
    for (int i = 0; i < Length; i++)
        Wide[i] = (uint8_t)Text[i];
    UNICODE_STRING String = { (USHORT)(Length * 2), (USHORT)(Length * 2), 0, Wide };
    NtDisplayString(&String);
}

static unsigned Bugs;

#define BUG(...)                                                                \
    do {                                                                        \
        Bugs++;                                                                 \
        Print("onofuzz: BUG: " __VA_ARGS__);                                    \
    } while (0)

// --- Random numbers (xorshift64*) ----------------------------------------------

static uint64_t State;

static uint64_t Rand(void)
{
    State ^= State >> 12;
    State ^= State << 25;
    State ^= State >> 27;
    return State * 0x2545F4914F6CDD1DULL;
}

static uint32_t Below(uint32_t N)
{
    return (uint32_t)(Rand() % N);
}

static bool Chance(uint32_t Percent)
{
    return Below(100) < Percent;
}

// --- Services ------------------------------------------------------------------

typedef struct {
    uint32_t Number;
    uint32_t Args;
    const char *Name;
    uint32_t Calls, Successes;
} SERVICE;

#define SERVICE_ENTRY(Number, Name, Args) { Number, Args, #Name, 0, 0 },
static SERVICE Services[] = { ONOOS_SYSTEM_SERVICES(SERVICE_ENTRY) };
#define SERVICE_COUNT (sizeof(Services) / sizeof(Services[0]))

static bool Is(const SERVICE *S, const char *Name)
{
    const char *A = S->Name;
    while (*A && *A == *Name) {
        A++;
        Name++;
    }
    return *A == *Name;
}


// Argument kinds of each service, used by gentle calls: h handle, H handle
// output, o OBJECT_ATTRIBUTES, a access mask, i class / flags / small value,
// b boolean, l length, p buffer or structure, s security descriptor,
// z APC routine, x anything. The memory-changing services and the waits
// are constrained by Prepare whatever their kinds say.
static const struct {
    const char *Name, *Kinds;
} Signatures[] = {
    { "NtTerminateProcess", "hx" }, { "NtTerminateThread", "hx" }, { "NtDisplayString", "p" },
    { "NtAllocateVirtualMemory", "hpxpii" }, { "NtFreeVirtualMemory", "hppi" },
    { "NtProtectVirtualMemory", "hppip" }, { "NtQuerySystemTime", "p" }, { "NtQueryVirtualMemory", "hpiplp" },
    { "NtClose", "h" }, { "NtDuplicateObject", "hhhHaii" }, { "NtWaitForSingleObject", "hbp" },
    { "NtWaitForMultipleObjects", "ipibp" }, { "NtDelayExecution", "bp" }, { "NtCreateEvent", "Haoib" },
    { "NtOpenEvent", "Hao" }, { "NtSetEvent", "hp" }, { "NtResetEvent", "hp" }, { "NtClearEvent", "h" },
    { "NtCreateSection", "Haopiih" }, { "NtOpenSection", "Hao" }, { "NtMapViewOfSection", "hhpllppiii" },
    { "NtUnmapViewOfSection", "hx" }, { "NtQuerySection", "hiplp" }, { "NtQueryInformationProcess", "hiplp" },
    { "NtOpenProcessToken", "haH" }, { "NtOpenProcessTokenEx", "haiH" }, { "NtOpenThreadToken", "habH" },
    { "NtOpenThreadTokenEx", "habiH" }, { "NtQueryInformationToken", "hiplp" },
    { "NtSetInformationToken", "hipl" }, { "NtAdjustTokenPrivileges", "hbplpp" },
    { "NtDuplicateToken", "haobiH" }, { "NtAccessCheck", "shappppp" }, { "NtPrivilegeCheck", "hpp" },
    { "NtQuerySecurityObject", "hiplp" }, { "NtSetSecurityObject", "his" }, { "NtQueueApcThread", "hzxxx" },
    { "NtAlertThread", "h" }, { "NtImpersonateThread", "hhp" }, { "NtSetInformationThread", "hipl" },
    { "NtCreateToken", "Haoippppppppp" }, { "NtFilterToken", "hipppH" },
    { "NtAccessCheckByType", "sphapipppppp" }, { "NtAccessCheckByTypeResultList", "sphapipppppp" },
    { "NtAllocateLocallyUniqueId", "p" }, { "NtImpersonateAnonymousToken", "h" },
    { "NtCompareTokens", "hhp" }, { "NtAdjustGroupsToken", "hbplpp" }, { "NtCreateFile", "Haoppiiiipl" },
    { "NtOpenFile", "Haopii" }, { "NtReadFile", "hhzxpplpp" }, { "NtWriteFile", "hhzxpplpp" },
    { "NtQueryInformationFile", "hppli" }, { "NtSetInformationFile", "hppli" }, { "NtFlushVirtualMemory", "hppp" },
    { "NtCreateLogonSession", "p" }, { "NtDeleteLogonSession", "p" },
    { "NtCreateLowBoxToken", "Hhaopipix" },
    { "NtAlpcCreatePort", "Hop" }, { "NtAlpcConnectPort", "Hpoopipppp" },
    { "NtAlpcAcceptConnectPort", "Hhiopppppb" }, { "NtAlpcSendWaitReceivePort", "hipppppp" },
    { "NtAlpcImpersonateClientOfPort", "hpo" }, { "NtAlpcDisconnectPort", "hi" }, { "NtGetRandomBytes", "pl" },
    { "NtSecurePrompt", "hpp" },
};

static const char *KindsOf(const SERVICE *S)
{
    for (uint32_t i = 0; i < ARRAY_SIZE(Signatures); i++)
        if (Is(S, Signatures[i].Name))
            return Signatures[i].Kinds;
    return "";
}

// --- Memory the kernel is given ----------------------------------------------------

static uint8_t *Scratch;        // SCRATCH_SIZE, refilled before every call
static uint8_t *Before;         // copy of Scratch as filled
static uint8_t *Guard;          // no-access page right after Scratch
static uint8_t *ReadOnly;       // read-only page with a known pattern
static uint8_t *Victim;         // what services that change memory may change
static uint64_t *Slots;         // base address / size / timeout slots (one page)
static uint32_t ReadOnlySum;

static const uint64_t KernelAddresses[] = {
    0xFFFFF80000000000ULL,      // kernel image
    0xFFFFF80000001000ULL,
    0xFFFF800000000000ULL,      // direct map
    0xFFFF800000100000ULL,
    0xFFFFFFFFFFFFF000ULL,      // top page
    0xFFFFFFFFFFFFFFF0ULL,
};
static const uint64_t OddAddresses[] = {
    0x0000800000000000ULL,      // first non-canonical
    0x8000000000000000ULL,
    0x00007FFFFFFEFFF8ULL,      // last user page
    0x00007FFFFFFF0000ULL,      // probe limit
    0x00007FFFFFFFFFF8ULL,
    0x1000, 0x10000, 1, 8,
};

static uint32_t Checksum(const uint8_t *P, size_t N)
{
    uint32_t H = 2166136261u;
    for (size_t i = 0; i < N; i++)
        H = (H ^ P[i]) * 16777619u;
    return H;
}

// Half of the calls are "gentle": most arguments are plausible (pointers to
// well-formed structures, real handles, small values), so that the services
// get past their first checks and the deeper paths are exercised; the other
// arguments stay hostile.
static bool Gentle;

static uint64_t Pointer(void)
{
    static const uint32_t Structs[] = { 0, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000 };
    if (Gentle && Chance(85))
        return (uint64_t)Scratch + Structs[Below(ARRAY_SIZE(Structs))];
    switch (Below(12)) {
    case 0: return 0;
    case 1: return KernelAddresses[Below(ARRAY_SIZE(KernelAddresses))];
    case 2: return OddAddresses[Below(ARRAY_SIZE(OddAddresses))];
    case 3: return (uint64_t)(Guard - 8 * Below(8));                 // straddles the guard page
    case 4: return (uint64_t)Guard + Below(PAGE);
    case 5: return (uint64_t)ReadOnly + 8 * Below(PAGE / 8);
    case 6: return (uint64_t)Scratch + Below(SCRATCH_SIZE);           // unaligned
    case 7: return (uint64_t)(Scratch + SCRATCH_SIZE - 1 - Below(64));
    default: {
        return (uint64_t)Scratch + (Chance(60) ? Structs[Below(ARRAY_SIZE(Structs))] : 8 * Below(SCRATCH_SIZE / 8));
    }
    }
}

// --- Handles -----------------------------------------------------------------------

static HANDLE Real[16];
static uint32_t RealCount;
static HANDLE SafeReal[8];      // never this process or thread: terminating them is harmless
static uint32_t SafeCount;
static HANDLE Closed;

static uint64_t Handle(bool Safe)
{
    if (Gentle && Chance(85))
        return Safe ? (uint64_t)SafeReal[Below(SafeCount)] : (uint64_t)Real[Below(RealCount)];
    switch (Below(10)) {
    case 0: case 1: case 2: case 3:
        if (Safe)
            return (uint64_t)SafeReal[Below(SafeCount)];
        return (uint64_t)Real[Below(RealCount)];
    case 4: return (uint64_t)Closed;
    case 5: return Safe ? 0x7FFF0000u : (uint64_t)(intptr_t)-(int)(1 + Below(3));   // -1, -2, -3
    case 6: return 0xFFFFFFFF80000000ULL | (4 * Below(64));                        // kernel handles
    case 7: return Safe ? (uint64_t)SafeReal[0] + 1 : 4 * Below(64);               // unaligned / small
    case 8: return Rand();
    default: return Safe ? 0xDEADBEEFu : 0;
    }
}

// --- Scalars ---------------------------------------------------------------------------

static uint64_t Scalar(void)
{
    static const uint64_t Edges[] = {
        0, 1, 2, 3, 4, 7, 8, 0x10, 0x20, 0x30, 0x40, 0x7F, 0x80, 0xFF, 0x100, 0xFFF, 0x1000, 0x1001,
        0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF, 0x100000000ULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFF000ULL,
        0x02000000 /* MAXIMUM_ALLOWED */, 0x10000000 /* GENERIC_ALL */, 0x001F0FFF, 0x000F01FF,
        0x01000000 /* ACCESS_SYSTEM_SECURITY */, 0xF0000000,
    };
    if (Gentle && Chance(85)) {
        static const uint64_t Plausible[] = { 0, 0, 1, 2, 3, 4, 5, 8, 0x10, 0x20, 0x40, 0x100, PAGE, 2 * PAGE,
                                              0x02000000, 0x001F0FFF, 0x000F01FF, 0x0008, 0x00020000 };
        return Plausible[Below(ARRAY_SIZE(Plausible))];
    }
    switch (Below(4)) {
    case 0: return Edges[Below(ARRAY_SIZE(Edges))];
    case 1: return Below(64);
    case 2: return (uint32_t)Rand();
    default: return Rand();
    }
}

static uint64_t Argument(void)
{
    if (Gentle) {
        switch (Below(10)) {
        case 0: case 1: case 2: case 3: return Pointer();
        case 4: case 5: case 6: return Handle(false);
        default: return Scalar();
        }
    }
    switch (Below(10)) {
    case 0: case 1: case 2: case 3: return Pointer();
    case 4: case 5: return Handle(false);
    default: return Scalar();
    }
}


static void ApcLanding(void *Context, void *Argument1, void *Argument2);

// A plausible value of the given kind (gentle calls), hostile now and then.
static uint64_t ArgumentOfKind(char Kind)
{
    if (Chance(10))
        return Argument();
    switch (Kind) {
    case 'h': return Handle(false);
    case 'H': return (uint64_t)Scratch + 0x3000 + 8 * Below(16);
    case 'o': return Chance(30) ? 0 : (uint64_t)Scratch + (Chance(50) ? 0 : 0x800);
    case 'a': {
        static const uint64_t Masks[] = { 0x02000000, 0x001F0FFF, 0x000F01FF, 0x00020000, 0x00100000, 0x0008,
                                          0x10000000, 0x80000000, 0 };
        return Masks[Below(ARRAY_SIZE(Masks))];
    }
    case 'i': return Below(Chance(70) ? 4 : 48);
    case 'b': return Below(2);
    case 'l': return Chance(70) ? 8 * Below(0x200) : Scalar();
    case 's': return (uint64_t)Scratch + 0x400;
    case 'z': return Chance(70) ? 0 : (uint64_t)ApcLanding;
    case 'p': {
        static const uint32_t Offsets[] = { 0x1000, 0x1800, 0x3000, 0x3800, 0x100, 0x200, 0x400, 0x2000 };
        return (uint64_t)Scratch + Offsets[Below(ARRAY_SIZE(Offsets))];
    }
    default: return Argument();
    }
}

// --- Scratch contents ----------------------------------------------------------------

static void PutUnicodeString(uint32_t Offset)
{
    uint16_t Length = (uint16_t)(Chance(70) ? 2 * Below(40) : Rand());
    uint16_t Max = (uint16_t)(Chance(70) ? Length + 2 * Below(4) : Rand());
    uint64_t Buffer = Chance(70) ? (uint64_t)Scratch + 0x2000 + Below(8) : Pointer();
    memcpy(Scratch + Offset, &Length, 2);
    memcpy(Scratch + Offset + 2, &Max, 2);
    memset(Scratch + Offset + 4, 0, 4);
    memcpy(Scratch + Offset + 8, &Buffer, 8);
}

static void PutObjectAttributes(uint32_t Offset)
{
    OBJECT_ATTRIBUTES A;
    memset(&A, 0, sizeof(A));
    A.Length = Chance(80) ? sizeof(OBJECT_ATTRIBUTES) : (uint32_t)Scalar();
    A.RootDirectory = Chance(Gentle ? 90 : 70) ? NULL : (HANDLE)Handle(false);
    A.ObjectName = Gentle && Chance(50) ? NULL
                   : Chance(70) ? (UNICODE_STRING *)(Scratch + 0x100) : (UNICODE_STRING *)Pointer();
    A.Attributes = Chance(Gentle ? 90 : 50) ? 0x40 /* OBJ_CASE_INSENSITIVE */ : (uint32_t)Scalar();
    A.SecurityDescriptor = Chance(70) ? NULL : (void *)(Chance(60) ? (uint64_t)Scratch + 0x400 : Pointer());
    A.SecurityQualityOfService = Chance(Gentle ? 95 : 80) ? NULL : (void *)Pointer();
    memcpy(Scratch + Offset, &A, sizeof(A));
}

// A self-relative descriptor: header, then an owner SID and a DACL whose
// sizes, counts and offsets are often slightly wrong.
static void PutSecurityDescriptor(uint32_t Offset)
{
    uint8_t *D = Scratch + Offset;
    D[0] = Chance(90) ? 1 : (uint8_t)Rand();
    D[1] = 0;
    uint16_t Control = (uint16_t)(0x8000 | (Chance(80) ? 0x0004 : 0) | (Rand() & 0x3F3B));
    memcpy(D + 2, &Control, 2);
    uint32_t Owner = Chance(80) ? 20 : (uint32_t)Scalar(), Group = Chance(50) ? 0 : 20;
    uint32_t Sacl = Chance(80) ? 0 : (uint32_t)Scalar(), Dacl = Chance(80) ? 32 : (uint32_t)Scalar();
    memcpy(D + 4, &Owner, 4);
    memcpy(D + 8, &Group, 4);
    memcpy(D + 12, &Sacl, 4);
    memcpy(D + 16, &Dacl, 4);
    // S-1-5-18 (sometimes with a lying sub-authority count).
    static const uint8_t System[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    memcpy(D + 20, System, 12);
    if (Chance(10))
        D[21] = (uint8_t)Rand();
    // ACL: revision 2, size, count; one allow ACE for Everyone.
    uint16_t AclSize = Chance(80) ? 28 : (uint16_t)Rand(), Count = Chance(80) ? 1 : (uint16_t)Rand();
    D[32] = 2;
    D[33] = 0;
    memcpy(D + 34, &AclSize, 2);
    memcpy(D + 36, &Count, 2);
    D[38] = D[39] = 0;
    D[40] = Chance(80) ? 0 : (uint8_t)Rand();       // ACCESS_ALLOWED / DENIED / ...
    D[41] = (uint8_t)Rand();
    uint16_t AceSize = Chance(80) ? 20 : (uint16_t)Rand();
    memcpy(D + 42, &AceSize, 2);
    uint32_t Mask = (uint32_t)Scalar();
    memcpy(D + 44, &Mask, 4);
    static const uint8_t World[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    memcpy(D + 48, World, 12);
}

static void FillScratch(void)
{
    uint64_t *W = (uint64_t *)Scratch;
    for (uint32_t i = 0; i < SCRATCH_SIZE / 8; i++) {
        if (Gentle && Chance(70)) {
            W[i] = 0;
            continue;
        }
        switch (Below(8)) {
        case 0: case 1: W[i] = Pointer(); break;
        case 2: W[i] = Chance(50) ? (uint64_t)Handle(false) : 0; break;
        case 3: case 4: W[i] = Scalar(); break;
        default: W[i] = Rand(); break;
        }
    }
    PutObjectAttributes(0);
    PutUnicodeString(0x100);
    if (Gentle) {
        // TOKEN_PRIVILEGES {1, {SeChangeNotify, enabled}} at 0x1000, handles
        // at 0x1800 (handle arrays), a length-prefixed text at 0x2000.
        uint32_t Tp[4] = { 1 + Below(2), 23 + Below(4), 0, 2 };
        memcpy(Scratch + 0x1000, Tp, sizeof(Tp));
        for (uint32_t i = 0; i < 8; i++)
            ((uint64_t *)(Scratch + 0x1800))[i] = Handle(false);
    }
    PutSecurityDescriptor(0x400);
    if (Chance(50))
        PutObjectAttributes(0x800);
    // Text for the strings at 0x2000: an absolute name, letters, and now and
    // then other characters.
    for (uint32_t i = 0; i < 64; i++)
        ((WCHAR *)(Scratch + 0x2000))[i] = Chance(80) ? (WCHAR)('A' + Below(26)) : (WCHAR)Rand();
    if (Gentle)
        ((WCHAR *)(Scratch + 0x2000))[0] = '\\';
    if (Gentle && Chance(40)) {
        // One of a few names every instance uses: the kernel runs two
        // instances at once, so they race on the same named objects
        // (create, open, set security, close) from two processors.
        // Ports too, the LSA's included (it must survive anything).
        static const char *const Names[] = { "\\BaseNamedObjects\\OnoFuzz0", "\\RPC Control\\OnoFuzz0",
                                             "\\RPC Control\\OnoLsa" };
        const char *Shared = Names[Below(ARRAY_SIZE(Names))];
        WCHAR *Text = (WCHAR *)(Scratch + 0x2000);
        uint16_t Chars = 0;
        while (Shared[Chars])
            Chars++;
        for (uint16_t i = 0; i < Chars; i++)
            Text[i] = (WCHAR)Shared[i];
        if (Text[Chars - 1] == '0')
            Text[Chars - 1] = (WCHAR)('0' + Below(4));
        uint16_t Bytes = (uint16_t)(Chars * 2);
        uint64_t Buffer = (uint64_t)Text;
        memcpy(Scratch + 0x100, &Bytes, 2);
        memcpy(Scratch + 0x102, &Bytes, 2);
        memcpy(Scratch + 0x108, &Buffer, 8);
    }
    memcpy(Before, Scratch, SCRATCH_SIZE);
}

// Slot for a base address argument of a service that changes memory: holds
// an address in the victim region or an invalid one, never this program's.
static uint64_t BaseSlot(int Index)
{
    uint64_t *S = &Slots[Index];
    switch (Below(6)) {
    case 0: *S = 0; break;
    case 1: *S = KernelAddresses[Below(ARRAY_SIZE(KernelAddresses))]; break;
    case 2: *S = OddAddresses[Below(4)]; break;
    default: *S = (uint64_t)Victim + PAGE * Below(VICTIM_SIZE / PAGE) + (Chance(80) ? 0 : Below(PAGE)); break;
    }
    if (Chance(5))
        return KernelAddresses[0];      // the slot pointer itself invalid
    return (uint64_t)S;
}

static uint64_t SizeSlot(int Index)
{
    static const uint64_t Sizes[] = { 0, 1, PAGE, PAGE + 1, 16 * PAGE, VICTIM_SIZE, VICTIM_SIZE + PAGE,
                                      0x7FFFFFFF, 0xFFFFFFFFFFFFF000ULL, 0x800000000000ULL };
    Slots[Index] = Chance(70) ? Sizes[Below(ARRAY_SIZE(Sizes))] : Rand();
    return Chance(90) ? (uint64_t)&Slots[Index] : Pointer();
}

// Time-out slot: zero or a few milliseconds (relative), never infinite.
static uint64_t TimeoutSlot(int Index)
{
    int64_t T = Chance(50) ? 0 : -(int64_t)(Below(20000));    // 100 ns units, up to 2 ms
    if (Chance(5))
        T = 1;          // absolute time in 1601: already past
    memcpy(&Slots[Index], &T, 8);
    if (Chance(5))
        return KernelAddresses[Below(ARRAY_SIZE(KernelAddresses))];   // must fail before waiting
    return (uint64_t)&Slots[Index];
}

static volatile uint32_t ApcCount;

static void ApcLanding(void *Context, void *Argument1, void *Argument2)
{
    ApcCount++;
}

// --- Self-protecting argument policy ---------------------------------------------

static bool Prepare(SERVICE *S, uint64_t A[16])
{
    const char *Kinds = Gentle ? KindsOf(S) : "";
    for (int i = 0; i < 16; i++)
        A[i] = *Kinds ? ArgumentOfKind(*Kinds++) : Argument();

    if (Is(S, "NtTerminateProcess") || Is(S, "NtTerminateThread")) {
        // Handle values are reused once closed, and the fuzzer closes and
        // duplicates handles at random (its own process included): only a
        // handle made just now is sure not to name this process or thread.
        static HANDLE Fresh;
        if (Fresh)
            NtClose(Fresh);
        Fresh = NULL;
        if (Chance(50) && NT_SUCCESS(NtCreateEvent(&Fresh, 0x1F0003, NULL, NotificationEvent, false)))
            A[0] = (uint64_t)Fresh;
        else
            A[0] = Chance(50) ? 0xFFFFFFFF80000000ULL | (4 * Below(64)) : 0x7FFF0000u + 4 * Below(64);
    } else if (Is(S, "NtDisplayString")) {
        if (!Chance(2))
            return false;               // keep the serial log readable
    } else if (Is(S, "NtAllocateVirtualMemory")) {
        A[1] = BaseSlot(0);
        A[3] = SizeSlot(1);
    } else if (Is(S, "NtFreeVirtualMemory") || Is(S, "NtProtectVirtualMemory") ||
               Is(S, "NtFlushVirtualMemory")) {
        A[1] = BaseSlot(0);
        A[2] = SizeSlot(1);
        if (Is(S, "NtProtectVirtualMemory"))
            A[4] = Chance(90) ? (uint64_t)&Slots[2] : Pointer();
        if (Is(S, "NtFlushVirtualMemory"))
            A[3] = Chance(90) ? (uint64_t)&Slots[3] : Pointer();
    } else if (Is(S, "NtUnmapViewOfSection")) {
        BaseSlot(0);
        A[1] = Slots[0];
    } else if (Is(S, "NtMapViewOfSection")) {
        A[2] = BaseSlot(0);
        A[5] = Chance(50) ? 0 : SizeSlot(1);      // section offset
        A[6] = SizeSlot(2);                        // view size
    } else if (Is(S, "NtWaitForSingleObject")) {
        A[2] = TimeoutSlot(0);
    } else if (Is(S, "NtWaitForMultipleObjects")) {
        A[4] = TimeoutSlot(0);
    } else if (Is(S, "NtDelayExecution")) {
        A[1] = TimeoutSlot(0);
    } else if (Is(S, "NtAlpcConnectPort")) {
        A[10] = TimeoutSlot(0);         // nobody may ever accept
    } else if (Is(S, "NtAlpcSendWaitReceivePort")) {
        A[7] = TimeoutSlot(0);          // nor reply, nor send anything
    } else if (Is(S, "NtSecurePrompt")) {
        // Never a prompt that waits long for a key nobody types: the
        // structure is the fuzzer's own, with a timeout of a few ms.
        static ONO_SECURE_PROMPT Prompt;
        uint8_t *B = (uint8_t *)&Prompt;
        for (size_t i = 0; i < sizeof(Prompt); i++)
            B[i] = (uint8_t)Rand();
        if (Chance(70))
            Prompt.Kind = 1 + (uint32_t)Below(2);
        Prompt.TimeoutMs = 1 + (uint32_t)Below(20);
        A[2] = (uint64_t)&Prompt;
    } else if (Is(S, "NtQueueApcThread")) {
        A[1] = (uint64_t)ApcLanding;
    } else if (Is(S, "NtContinue")) {
        return false;                   // separate test (FuzzContinueOnce)
    }
    return true;
}

// --- Checks after a call -------------------------------------------------------

// A value that looks like an address in one of the kernel's regions (see
// kernel/include/onoos/mm.h): direct map, system VA, image. Kernel data
// pointers are 8-byte aligned; data that merely falls in range (times,
// descriptor bytes) mostly is not.
static bool IsKernelValue(uint64_t V)
{
    bool Region = (V >= 0xFFFF800000000000ULL && V < 0xFFFF801000000000ULL) ||   // direct map, 64 GiB
                  (V >= 0xFFFFF00000000000ULL && V < 0xFFFFF01000000000ULL) ||   // system VA
                  (V >= 0xFFFFF80000000000ULL && V < 0xFFFFF88000000000ULL);     // image (KASLR: anywhere in its 512 GiB slot)
    if (!Region || (V & 7))
        return false;
    for (uint32_t i = 0; i < ARRAY_SIZE(KernelAddresses); i++)
        if (V - KernelAddresses[i] < 0x2000 || KernelAddresses[i] - V < 0x2000)
            return false;               // one of ours, maybe copied back
    return true;
}

static void CheckAfter(SERVICE *S, const uint64_t A[16], NTSTATUS Status)
{
    if (Checksum(ReadOnly, PAGE) != ReadOnlySum) {
        BUG("%s wrote to a read-only page (status 0x%08X)\n", S->Name, (unsigned)Status);
        memset(Slots, 0, 8);
    }
    // Services whose outputs are counters or times, not addresses.
    if (Is(S, "NtQuerySystemTime") || Is(S, "NtAllocateLocallyUniqueId"))
        return;
    const uint64_t *Now = (const uint64_t *)Scratch, *Was = (const uint64_t *)Before;
    for (uint32_t i = 0; i < SCRATCH_SIZE / 8; i++) {
        // A 4-byte output (a length, a status) written into the low half
        // of a planted kernel address leaves its high half unchanged: only
        // a word whose high half was written can be a leaked pointer.
        if (Now[i] != Was[i] && (Now[i] ^ Was[i]) >> 32 && IsKernelValue(Now[i])) {
            BUG("%s wrote kernel address %p to user memory (offset 0x%x, status 0x%08X)\n", S->Name,
                (void *)Now[i], i * 8, (unsigned)Status);
            break;
        }
    }
    for (uint32_t i = 0; i < 8; i++) {
        if (IsKernelValue(Slots[i]) && Slots[i] != KernelAddresses[0]) {
            BUG("%s wrote kernel address %p to a slot\n", S->Name, (void *)Slots[i]);
            break;
        }
    }
}

// --- NtContinue: hostile control state must be sanitised -----------------------------

static uint32_t ContinueNumber;

static void FuzzContinueOnce(void)
{
    static CONTEXT Context __attribute__((aligned(16)));
    static uint8_t CleanFx[512] __attribute__((aligned(16)));
    memset(&Context, 0, sizeof(Context));
    __asm__ volatile("fxsave64 %0" : "=m"(CleanFx));
    memcpy(&Context.FltSave, CleanFx, sizeof(CleanFx));

    Context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (Chance(30)) {
        Context.ContextFlags |= CONTEXT_FLOATING_POINT;
        Context.FltSave.MxCsr = (uint32_t)Rand();        // reserved bits must not reach FXRSTOR
        Context.FltSave.ControlWord = (uint16_t)(0x037F | (Rand() & 0x0C00));
    }
    if (Chance(30))
        Context.ContextFlags |= CONTEXT_DEBUG_REGISTERS | CONTEXT_SEGMENTS;
    static const uint16_t Selectors[] = { 0x10, 0x18, 0x08, 0x00, 0x2B, 0x33, 0x23, 0xFFFF, 0x40 };
    Context.SegCs = Selectors[Below(ARRAY_SIZE(Selectors))];
    Context.SegSs = Selectors[Below(ARRAY_SIZE(Selectors))];
    Context.SegDs = Context.SegEs = Context.SegFs = Context.SegGs = Selectors[Below(ARRAY_SIZE(Selectors))];
    // IOPL 3, NT, RF, VM, AC, VIF/VIP, ID, TF (single step would kill us
    // if allowed: that too would show the flag was not removed).
    Context.EFlags = (uint32_t)(0x3000 | 0x4000 | 0x10000 | 0x20000 | 0x40000 | 0x180000 | 0x200000 |
                                (Chance(20) ? 0x100 : 0) | (Rand() & 0x8D5));
    Context.Dr0 = KernelAddresses[0];
    Context.Dr7 = Chance(50) ? 0xFFFFFFFFFFFFFFFFULL : 0x401;
    Context.Rax = 0x4F4E4F4F;           // marker: resumed through the context

    uint64_t R = FuzzContinue(&Context, ContinueNumber, Chance(20));
    __asm__ volatile("fxrstor64 %0" : : "m"(CleanFx));
    if (R != 0x4F4E4F4F)
        return;                         // refused: fine
    uint32_t Cs = FuzzReadCs(), Ss = FuzzReadSs();
    uint64_t Flags = FuzzReadFlags();
    if ((Cs & 3) != 3 || (Ss & 3) != 3)
        BUG("NtContinue resumed with CS 0x%x SS 0x%x (asked CS 0x%x)\n", Cs, Ss, Context.SegCs);
    if (Flags & (0x3000 | 0x4000 | 0x20000 | 0x100 | 0x40000))
        BUG("NtContinue resumed with RFLAGS 0x%llx (IOPL/NT/VM/TF/AC)\n", (unsigned long long)Flags);
    if (!(Flags & 0x200))
        BUG("NtContinue resumed with interrupts off (RFLAGS 0x%llx)\n", (unsigned long long)Flags);
}

// --- Set-up ------------------------------------------------------------------------

static void *Allocate(SIZE_T Size, ULONG Protect)
{
    void *Base = NULL;
    if (!NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &Base, 0, &Size, MEM_RESERVE | MEM_COMMIT, Protect)))
        return NULL;
    return Base;
}

static bool SetUp(void)
{
    // Scratch + guard in one reservation: the guard is the next page.
    Scratch = Allocate(SCRATCH_SIZE + PAGE, PAGE_READWRITE);
    Before = Allocate(SCRATCH_SIZE, PAGE_READWRITE);
    ReadOnly = Allocate(PAGE, PAGE_READWRITE);
    Victim = Allocate(VICTIM_SIZE, PAGE_READWRITE);
    Slots = Allocate(PAGE, PAGE_READWRITE);
    if (!Scratch || !Before || !ReadOnly || !Victim || !Slots)
        return false;
    Guard = Scratch + SCRATCH_SIZE;
    void *B = Guard;
    SIZE_T Size = PAGE;
    ULONG Old;
    if (!NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &B, &Size, PAGE_NOACCESS, &Old)))
        return false;
    for (uint32_t i = 0; i < PAGE; i++)
        ReadOnly[i] = (uint8_t)(i * 7 + 3);
    ReadOnlySum = Checksum(ReadOnly, PAGE);
    B = ReadOnly;
    Size = PAGE;
    if (!NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &B, &Size, PAGE_READONLY, &Old)))
        return false;

    // Handles of every type.
    HANDLE H;
    if (NT_SUCCESS(NtCreateEvent(&H, 0x1F0003, NULL, NotificationEvent, false)))
        Real[RealCount++] = SafeReal[SafeCount++] = H;
    if (NT_SUCCESS(NtCreateEvent(&H, 0x1F0003, NULL, SynchronizationEvent, true)))
        Real[RealCount++] = SafeReal[SafeCount++] = H;
    LARGE_INTEGER Max = { .QuadPart = 4 * PAGE };
    if (NT_SUCCESS(NtCreateSection(&H, 0xF001F, NULL, &Max, PAGE_READWRITE, 0x08000000 /* SEC_COMMIT */, NULL)))
        Real[RealCount++] = SafeReal[SafeCount++] = H;
    if (NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), 0xF01FF, &H)))
        Real[RealCount++] = SafeReal[SafeCount++] = H;
    if (NT_SUCCESS(NtDuplicateObject(NtCurrentProcess(), NtCurrentProcess(), NtCurrentProcess(), &H, 0, 0, 2)))
        Real[RealCount++] = H;          // this process: never terminated
    if (NT_SUCCESS(NtDuplicateObject(NtCurrentProcess(), NtCurrentThread(), NtCurrentProcess(), &H, 0, 0, 2)))
        Real[RealCount++] = H;          // this thread
    if (NT_SUCCESS(NtCreateEvent(&H, 0x1F0003, NULL, NotificationEvent, false))) {
        Closed = H;
        NtClose(H);
    }
    Real[RealCount++] = NtCurrentProcess();
    Real[RealCount++] = NtCurrentThread();
    if (!SafeCount)
        return false;

    // Give up SeCreatePermanentPrivilege for good: a permanent object made
    // by a privileged run would otherwise look like leaked kernel pool.
    HANDLE Token;
    if (NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), 0x20 /* TOKEN_ADJUST_PRIVILEGES */, &Token))) {
        uint32_t Tp[4] = { 1, 16 /* SE_CREATE_PERMANENT_PRIVILEGE */, 0, 4 /* SE_PRIVILEGE_REMOVED */ };
        NtAdjustTokenPrivileges(Token, false, (TOKEN_PRIVILEGES *)Tp, 0, NULL, NULL);
        NtClose(Token);
    }

    for (uint32_t i = 0; i < SERVICE_COUNT; i++)
        if (Is(&Services[i], "NtContinue"))
            ContinueNumber = Services[i].Number;
    return true;
}

// Seed: time and cycle counter, unless fixed at build time.
static uint64_t Seed(void)
{
#ifdef ONOFUZZ_SEED
    return ONOFUZZ_SEED;
#else
    LARGE_INTEGER Now;
    NtQuerySystemTime(&Now);
    uint32_t Lo, Hi;
    __asm__ volatile("rdtsc" : "=a"(Lo), "=d"(Hi));
    uint64_t S = (uint64_t)Now.QuadPart ^ ((uint64_t)Hi << 32 | Lo) ^ 0x9E3779B97F4A7C15ULL;
    return S ? S : 1;
#endif
}

NTSTATUS NtProcessStartup(ONOOS_PEB *Peb)
{
    uint64_t S = Seed();
    State = S;
    Print("onofuzz: seed 0x%llx, %u services, %u iterations\n", (unsigned long long)S, (unsigned)SERVICE_COUNT,
          (unsigned)ONOFUZZ_ITERATIONS);
    if (!SetUp()) {
        Print("onofuzz: set-up failed\n");
        return STATUS_UNSUCCESSFUL;
    }

    uint64_t A[16];
    uint32_t OutOfRange = 0, ContinueRuns = 0;
    for (uint32_t It = 0; It < ONOFUZZ_ITERATIONS; It++) {
        if (Chance(2)) {
            // Numbers past the table, and with high bits set.
            // The table has gaps: the first number past it is the table
            // size, not the number of services.
            uint32_t N = Chance(50) ? (uint32_t)ONOOS_SYSTEM_SERVICE_COUNT + Below(64) : (uint32_t)Rand();
            if (N < ONOOS_SYSTEM_SERVICE_COUNT)
                N += ONOOS_SYSTEM_SERVICE_COUNT;
            Gentle = false;
            for (int i = 0; i < 16; i++)
                A[i] = Argument();
            NTSTATUS St = FuzzSyscall(N, A);
            if (St != (NTSTATUS)0xC000001C /* STATUS_INVALID_SYSTEM_SERVICE */)
                BUG("service number 0x%x returned 0x%08X\n", N, (unsigned)St);
            OutOfRange++;
            continue;
        }
        if (Chance(1)) {
            FuzzContinueOnce();
            ContinueRuns++;
            continue;
        }
        SERVICE *Svc = &Services[Below(SERVICE_COUNT)];
        Gentle = Chance(50);
        FillScratch();
        if (!Prepare(Svc, A))
            continue;
        NTSTATUS Status = FuzzSyscall(Svc->Number, A);
        Svc->Calls++;
        if (NT_SUCCESS(Status))
            Svc->Successes++;
        CheckAfter(Svc, A, Status);
        if (NT_SUCCESS(Status) && Is(Svc, "NtCreateLogonSession")) {
            // End the session at once: sessions without tokens would
            // otherwise pile up (up to the kernel's cap) and read as a leak.
            LUID Session;
            memcpy(&Session, (const void *)A[0], sizeof(Session));
            NtDeleteLogonSession(&Session);
        }
        if ((It + 1) % 10000 == 0)
            Print("onofuzz: %u calls, %u findings\n", It + 1, Bugs);
    }

    Print("onofuzz: calls per service (successful):");
    for (uint32_t i = 0; i < SERVICE_COUNT; i++)
        Print("%s %s %u (%u)", i % 4 ? "," : "\nonofuzz: ", Services[i].Name + 2, Services[i].Calls,
              Services[i].Successes);
    Print("\nonofuzz: %u out-of-range numbers, %u NtContinue contexts, %u user APCs ran\n", OutOfRange,
          ContinueRuns, ApcCount);
    Print("onofuzz: round done, %u findings\n", Bugs);
    return Bugs ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
}
