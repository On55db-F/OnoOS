// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// System service dispatch. The table is generated from the service list in
// <onoos/syscall.h>, the same list ntdll builds its stubs from.

#include <onoos/ke.h>
#include <onoos/amd64.h>
#include <onoos/mm.h>
#include <onoos/ps.h>
#include <onoos/syscall.h>

#define MSR_STAR   0xC0000081u
#define MSR_LSTAR  0xC0000082u
#define MSR_FMASK  0xC0000084u

#define RFLAGS_TF  (1ULL << 8)
#define RFLAGS_IF  (1ULL << 9)
#define RFLAGS_DF  (1ULL << 10)
#define RFLAGS_NT  (1ULL << 14)
#define RFLAGS_AC  (1ULL << 18)

extern void KiSystemCall64(void);

typedef NTSTATUS (*KI_SYSTEM_SERVICE)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                      uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                      uint64_t, uint64_t, uint64_t, uint64_t);

typedef struct {
    KI_SYSTEM_SERVICE Routine;
    uint8_t ArgumentCount;
    const char *Name;
} KI_SERVICE_ENTRY;

#define KI_DECLARE_SERVICE(Number, Name, Args) NTSTATUS Name();
ONOOS_SYSTEM_SERVICES(KI_DECLARE_SERVICE)

#define KI_SERVICE_ENTRY_OF(Number, Name, Args) [Number] = { (KI_SYSTEM_SERVICE)Name, Args, #Name },
static const KI_SERVICE_ENTRY KiServiceTable[ONOOS_SYSTEM_SERVICE_COUNT] = {
    ONOOS_SYSTEM_SERVICES(KI_SERVICE_ENTRY_OF)
};

#define KI_CHECK_ARGS(Number, Name, Args) \
    _Static_assert((Args) <= ONOOS_MAX_SYSTEM_SERVICE_ARGUMENTS, #Name ": too many arguments"); \
    _Static_assert((Number) < ONOOS_SYSTEM_SERVICE_COUNT, #Name ": number out of range");
#define ONOOS_MAX_SYSTEM_SERVICE_ARGUMENTS ONOOS_MAX_SYSCALL_ARGUMENTS
ONOOS_SYSTEM_SERVICES(KI_CHECK_ARGS)

void KiInitializeSystemCalls(void)
{
    // SYSCALL loads CS = STAR[47:32] (0x10) and SS = CS + 8 (0x18).
    // SYSRET (64-bit) loads CS = STAR[63:48] + 16 (0x33) and SS = STAR[63:48]
    // + 8 (0x2B), both with RPL 3. 0x23 is the base Windows x64 uses too.
    uint64_t Star = ((uint64_t)(KGDT_R3_CMCODE | 3) << 48) | ((uint64_t)KGDT_R0_CODE << 32);
    KeWriteMsr(MSR_STAR, Star);
    KeWriteMsr(MSR_LSTAR, (uint64_t)KiSystemCall64);
    KeWriteMsr(MSR_FMASK, RFLAGS_TF | RFLAGS_IF | RFLAGS_DF | RFLAGS_NT | RFLAGS_AC);
    KeWriteMsr(MSR_EFER, KeReadMsr(MSR_EFER) | EFER_SCE);
}

// Index & (Index < Size ? ~0 : 0), computed without a branch: the bound is
// enforced even on a mispredicted path (Spectre variant 1, bounds check
// bypass), so a user-chosen service number can never steer a speculative
// load or call past the table.
static inline uint32_t KiIndexNoSpeculation(uint32_t Index, uint32_t Size)
{
    uint64_t Mask;
    __asm__("cmpq %2, %1\n\tsbbq %0, %0" : "=r"(Mask) : "r"((uint64_t)Index), "r"((uint64_t)Size) : "cc");
    return Index & (uint32_t)Mask;
}

// The last system calls made on each processor, printed by the bug check
// screen: with the fuzzer's seed this tells which calls, from which threads
// and in which order, led to a crash, including one that depends on a race
// between processors. A few stores per call.
#define KI_TRACE_DEPTH 16

typedef struct {
    uint64_t Tsc;
    uint64_t Arguments[4];
    uint64_t ProcessId, ThreadId;
    uint32_t Number;
} KI_SYSCALL_TRACE;

static KI_SYSCALL_TRACE KiSyscallTrace[MAXIMUM_PROCESSORS][KI_TRACE_DEPTH];
static uint32_t KiSyscallTraceNext[MAXIMUM_PROCESSORS];

static inline void KiTraceSystemCall(const KTRAP_FRAME *Frame)
{
    uint32_t Cpu = KeGetPcr()->Number;
    if (Cpu >= MAXIMUM_PROCESSORS)
        return;
    ETHREAD *Thread = PsGetCurrentThread();
    KI_SYSCALL_TRACE *T = &KiSyscallTrace[Cpu][KiSyscallTraceNext[Cpu]++ % KI_TRACE_DEPTH];
    T->Tsc = __builtin_ia32_rdtsc();
    T->Number = (uint32_t)Frame->Rax;
    T->Arguments[0] = Frame->R10;
    T->Arguments[1] = Frame->Rdx;
    T->Arguments[2] = Frame->R8;
    T->Arguments[3] = Frame->R9;
    T->ProcessId = (uint64_t)Thread->Cid.UniqueProcess;
    T->ThreadId = (uint64_t)Thread->Cid.UniqueThread;
}

// Called by KeBugCheck with the other processors frozen.
void KiDumpSystemCallTrace(void)
{
    for (uint32_t Cpu = 0; Cpu < MAXIMUM_PROCESSORS; Cpu++) {
        uint32_t Next = KiSyscallTraceNext[Cpu];
        if (!Next)
            continue;
        KdPrint("Last system calls on processor %u (oldest first):\n", Cpu);
        uint32_t Count = Next < KI_TRACE_DEPTH ? Next : KI_TRACE_DEPTH;
        for (uint32_t i = Next - Count; i != Next; i++) {
            const KI_SYSCALL_TRACE *T = &KiSyscallTrace[Cpu][i % KI_TRACE_DEPTH];
            const char *Name = T->Number < ONOOS_SYSTEM_SERVICE_COUNT && KiServiceTable[T->Number].Name
                                   ? KiServiceTable[T->Number].Name : "(invalid)";
            KdPrint("  %016llx p%llu t%llu 0x%03x %-28s %p %p %p %p\n", (unsigned long long)T->Tsc,
                    (unsigned long long)T->ProcessId, (unsigned long long)T->ThreadId, T->Number, Name,
                    (void *)T->Arguments[0], (void *)T->Arguments[1], (void *)T->Arguments[2],
                    (void *)T->Arguments[3]);
        }
    }
}

void KiSystemServiceDispatch(KTRAP_FRAME *Frame)
{
    KiTraceSystemCall(Frame);
    uint32_t Number = (uint32_t)Frame->Rax;
    if (Number >= ONOOS_SYSTEM_SERVICE_COUNT || !KiServiceTable[Number].Routine) {
        Frame->Rax = (uint64_t)(int64_t)STATUS_INVALID_SYSTEM_SERVICE;
        return;
    }
    Number = KiIndexNoSpeculation(Number, ONOOS_SYSTEM_SERVICE_COUNT);
    // App Sandbox (sb/): a sandboxed process may call only the services of
    // its profile. One load and one bit test; NULL for every other process.
    const uint8_t *Filter = PsGetCurrentProcess()->SyscallFilter;
    if (Filter && !(Filter[Number >> 3] & (1u << (Number & 7)))) {
        Frame->Rax = (uint64_t)(int64_t)STATUS_ACCESS_DENIED;
        return;
    }

    const KI_SERVICE_ENTRY *Service = &KiServiceTable[Number];
    uint64_t A[ONOOS_MAX_SYSCALL_ARGUMENTS] = { Frame->R10, Frame->Rdx, Frame->R8, Frame->R9 };
    if (Service->ArgumentCount > 4) {
        // Arguments 5+ follow the stub's return address and the home area.
        NTSTATUS Status = MmCopyFromUser(&A[4], (const void *)(Frame->Rsp + 0x28),
                                         (Service->ArgumentCount - 4) * sizeof(uint64_t));
        if (!NT_SUCCESS(Status)) {
            Frame->Rax = (uint64_t)(int64_t)Status;
            return;
        }
    }

    ETHREAD *Thread = PsGetCurrentThread();
    Thread->SystemCallFrame = Frame;
    Thread->Tcb.PreviousMode = UserMode;
    NTSTATUS Status = Service->Routine(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7],
                                       A[8], A[9], A[10], A[11], A[12], A[13], A[14], A[15]);
    // NtContinue replaced the whole user state, RAX included.
    if (Frame->ErrorCode != KI_FRAME_FULL_RESTORE)
        Frame->Rax = (uint64_t)(int64_t)Status;

    // User APCs armed by an alertable wait or NtTestAlert run on the way out
    // (the frame is redirected to ntdll!KiUserApcDispatcher).
    if (Thread->Tcb.UserApcPending) {
        KIRQL Old;
        KeRaiseIrql(APC_LEVEL, &Old);
        KiDeliverApc(UserMode, Frame);
        KeLowerIrql(Old);
    }
    Thread->SystemCallFrame = NULL;
}
