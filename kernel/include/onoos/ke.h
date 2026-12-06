// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Kernel core (Ke): processor control region, IRQL, spin locks, DPCs,
// dispatcher objects, threads, processes and the scheduler.
//
// The model follows the publicly documented NT design (Microsoft Learn driver
// documentation, "Windows Internals"): IRQL is the x86-64 task priority
// register (CR8), DISPATCH_LEVEL is a software interrupt, dispatcher objects
// carry a signal state and a wait list. The structures are OnoOS's own and
// are not binary compatible with Windows kernel structures.

#ifndef ONOOS_KE_H
#define ONOOS_KE_H

#include <onoos/kernel.h>
#include <onoos/list.h>
#include <onoos/ntdef.h>

// ---------------------------------------------------------------------------
// Segments
// ---------------------------------------------------------------------------

// Segment selectors. The layout matches the documented selector values that
// existing x86-64 Windows software expects (user CS = 0x33, user SS = 0x2B).
#define KGDT_R0_CODE    0x10
#define KGDT_R0_DATA    0x18
#define KGDT_R3_CMCODE  0x20   // reserved for a future WoW64-like layer (null for now)
#define KGDT_R3_DATA    0x28
#define KGDT_R3_CODE    0x30
#define KGDT_TSS        0x40
#define RPL_USER        3

// Register state saved by the trap and interrupt stubs (lowest address
// first). The system-call entry builds the same frame with Vector = 0x1FF.
typedef struct {
    uint64_t R15, R14, R13, R12, R11, R10, R9, R8;
    uint64_t Rbp, Rdi, Rsi, Rdx, Rcx, Rbx, Rax;
    uint64_t Vector;
    uint64_t ErrorCode;
    // Pushed by the CPU.
    uint64_t Rip, SegCs, RFlags, Rsp, SegSs;
} KTRAP_FRAME;

#define KI_SYSCALL_FRAME_VECTOR 0x1FF
// ErrorCode of a system-call frame: return with IRETQ and restore every
// register (set by NtContinue; SYSRET would lose RCX and R11).
#define KI_FRAME_FULL_RESTORE   1

static inline KPROCESSOR_MODE KiFrameMode(const KTRAP_FRAME *F)
{
    return (F->SegCs & 3) ? UserMode : KernelMode;
}

// Boot self-test support: while armed, a page fault or a control protection
// fault (#CP) raised by an indirect call is recovered by "returning" from the
// faulting call. Used to prove that NX and CET are enforced.
typedef struct {
    volatile bool Armed;
    volatile bool Faulted;
    volatile uint8_t Vector;        // 14 (#PF) or 21 (#CP)
    volatile uint64_t ErrorCode;
    volatile uint64_t Address;
} KI_FAULT_PROBE;

extern KI_FAULT_PROBE KiFaultProbe;

// ---------------------------------------------------------------------------
// IRQL
// ---------------------------------------------------------------------------
// The IRQL is the value of CR8. An interrupt vector V is masked while
// IRQL >= V >> 4, so every IRQL owns the 16 vectors 0xN0-0xNF. APC_LEVEL and
// DISPATCH_LEVEL are software interrupts: local APIC self-IPIs on 0x1F and
// 0x2F, held pending by the APIC until the IRQL drops below their level.

typedef uint8_t KIRQL;

#define PASSIVE_LEVEL   0
#define LOW_LEVEL       0
#define APC_LEVEL       1
#define DISPATCH_LEVEL  2
#define CMCI_LEVEL      5
#define CLOCK_LEVEL     13
#define IPI_LEVEL       14
#define POWER_LEVEL     14
#define PROFILE_LEVEL   15
#define HIGH_LEVEL      15

// Interrupt vectors.
#define KI_DISPATCH_VECTOR   0x2F   // DISPATCH_LEVEL software interrupt (self-IPI)
#define KI_DEVICE_VECTOR_MIN 0x30   // device interrupts: IRQL 3 .. 12
#define KI_DEVICE_VECTOR_MAX 0xCF
#define KI_CLOCK_VECTOR      0xD1   // local APIC timer
#define KI_APC_VECTOR        0x1F   // APC_LEVEL software interrupt (self-IPI)
#define KI_IPI_VECTOR        0xE1   // inter-processor requests
#define KI_APIC_ERROR_VECTOR 0xFE
#define KI_SPURIOUS_VECTOR   0xFF

static inline KIRQL KeGetCurrentIrql(void)
{
    uint64_t Cr8;
    __asm__ volatile("mov %%cr8, %0" : "=r"(Cr8));
    return (KIRQL)Cr8;
}

static inline void KiSetIrql(KIRQL Irql)
{
    __asm__ volatile("mov %0, %%cr8" : : "r"((uint64_t)Irql) : "memory");
}

// Raise: NewIrql must be >= the current IRQL. Lower: must be <= current.
void KeRaiseIrql(KIRQL NewIrql, KIRQL *OldIrql);
void KeLowerIrql(KIRQL NewIrql);
KIRQL KeRaiseIrqlToDpcLevel(void);

#define KeBugCheckIrqlAbove(Max) \
    do { if (KeGetCurrentIrql() > (Max)) KeBugCheck(KE_STOP_IRQL_NOT_LESS_OR_EQUAL, KeGetCurrentIrql(), (Max), 0, 0); } while (0)

static inline bool KeAreInterruptsEnabled(void)
{
    uint64_t Flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(Flags));
    return Flags & 0x200;
}

static inline void KeEnableInterrupts(void) { __asm__ volatile("sti" ::: "memory"); }

// Disables interrupts and returns whether they were enabled.
static inline bool KeDisableInterruptsSave(void)
{
    bool Enabled = KeAreInterruptsEnabled();
    __asm__ volatile("cli" ::: "memory");
    return Enabled;
}

static inline void KeRestoreInterrupts(bool Enabled)
{
    if (Enabled)
        __asm__ volatile("sti" ::: "memory");
}

// ---------------------------------------------------------------------------
// Spin locks
// ---------------------------------------------------------------------------

typedef volatile uint64_t KSPIN_LOCK;

void KeInitializeSpinLock(KSPIN_LOCK *Lock);
// Raises to DISPATCH_LEVEL, then acquires.
void KeAcquireSpinLock(KSPIN_LOCK *Lock, KIRQL *OldIrql);
void KeReleaseSpinLock(KSPIN_LOCK *Lock, KIRQL OldIrql);
// Caller already runs at DISPATCH_LEVEL or above.
void KeAcquireSpinLockAtDpcLevel(KSPIN_LOCK *Lock);
void KeReleaseSpinLockFromDpcLevel(KSPIN_LOCK *Lock);
bool KeTryToAcquireSpinLockAtDpcLevel(KSPIN_LOCK *Lock);
// Raises to Irql (>= DISPATCH_LEVEL, e.g. an interrupt's IRQL), then acquires.
// Use for data shared with an interrupt service routine.
KIRQL KeAcquireSpinLockRaiseToIrql(KSPIN_LOCK *Lock, KIRQL Irql);

// ---------------------------------------------------------------------------
// DPCs (deferred procedure calls), run at DISPATCH_LEVEL
// ---------------------------------------------------------------------------

typedef struct KDPC KDPC;
typedef void (*KDEFERRED_ROUTINE)(KDPC *Dpc, void *DeferredContext, void *Arg1, void *Arg2);

struct KPCR;

struct KDPC {
    LIST_ENTRY DpcListEntry;
    KDEFERRED_ROUTINE DeferredRoutine;
    void *DeferredContext;
    void *SystemArgument1;
    void *SystemArgument2;
    struct KPCR *volatile DpcData;  // processor whose queue holds it, NULL if not queued
    uint32_t TargetProcessor;       // KE_DPC_CURRENT_PROCESSOR or a processor number
};

#define KE_DPC_CURRENT_PROCESSOR 0xFFFFFFFFu

void KeInitializeDpc(KDPC *Dpc, KDEFERRED_ROUTINE Routine, void *Context);
// Queues the DPC on the current processor (or its target processor). May be
// called at any IRQL (including from an ISR). Returns false if the DPC was
// already queued, on any processor.
bool KeInsertQueueDpc(KDPC *Dpc, void *Arg1, void *Arg2);
bool KeRemoveQueueDpc(KDPC *Dpc);
// Runs the DPC on processor Number from now on (KE_DPC_CURRENT_PROCESSOR =
// wherever it is queued).
void KeSetTargetProcessorDpc(KDPC *Dpc, uint32_t Number);

// ---------------------------------------------------------------------------
// Dispatcher objects
// ---------------------------------------------------------------------------

enum {
    KObjectEventNotification = 0,
    KObjectEventSynchronization = 1,
    KObjectMutant = 2,
    KObjectProcess = 3,
    KObjectSemaphore = 5,
    KObjectThread = 6,
    KObjectTimerNotification = 8,
    KObjectTimerSynchronization = 9,
};

typedef struct {
    uint8_t Type;               // KObject*
    uint8_t Reserved[3];
    volatile int32_t SignalState;
    LIST_ENTRY WaitListHead;    // KWAIT_BLOCK.WaitListEntry
} DISPATCHER_HEADER;

typedef struct KTHREAD KTHREAD;
typedef struct KPROCESS KPROCESS;

typedef struct KWAIT_BLOCK {
    LIST_ENTRY WaitListEntry;   // in the object's WaitListHead
    KTHREAD *Thread;
    DISPATCHER_HEADER *Object;
    uint16_t WaitKey;           // index in the wait array (STATUS_WAIT_0 + key)
    uint8_t WaitType;           // WaitAny or WaitAll
    uint8_t Reserved;
} KWAIT_BLOCK;

#define THREAD_WAIT_OBJECTS   3    // waits up to this many objects need no wait block array
#define MAXIMUM_WAIT_OBJECTS  64

typedef enum {
    Executive = 0,
    FreePage,
    PageIn,
    PoolAllocation,
    DelayExecution,
    Suspended,
    UserRequest,
    WrExecutive,
    WrQueue = 15,
    WrMutex = 29,
} KWAIT_REASON;

typedef struct {
    DISPATCHER_HEADER Header;
} KEVENT;

typedef struct {
    DISPATCHER_HEADER Header;   // SignalState: 1 = free, <= 0 = owned (recursion)
    LIST_ENTRY MutantListEntry; // in the owner's MutantListHead
    KTHREAD *OwnerThread;
    bool Abandoned;
    uint8_t ApcDisable;
} KMUTANT;

typedef KMUTANT KMUTEX;

typedef struct {
    DISPATCHER_HEADER Header;   // SignalState = count
    int32_t Limit;
} KSEMAPHORE;

typedef struct KTIMER {
    DISPATCHER_HEADER Header;
    uint64_t DueTime;           // absolute interrupt time (100 ns units)
    LIST_ENTRY TimerListEntry;
    KDPC *Dpc;
    uint32_t Period;            // milliseconds, 0 = one-shot
    bool Inserted;
} KTIMER;

// Events.
void KeInitializeEvent(KEVENT *Event, EVENT_TYPE Type, bool State);
int32_t KeSetEvent(KEVENT *Event, KPRIORITY Increment, bool Wait);
int32_t KeResetEvent(KEVENT *Event);
void KeClearEvent(KEVENT *Event);
int32_t KePulseEvent(KEVENT *Event, KPRIORITY Increment, bool Wait);
int32_t KeReadStateEvent(KEVENT *Event);

// Mutants (KMUTEX in driver terms). Abandoned when the owner terminates.
void KeInitializeMutant(KMUTANT *Mutant, bool InitialOwner);
void KeInitializeMutex(KMUTEX *Mutex, uint32_t Level);
int32_t KeReleaseMutant(KMUTANT *Mutant, KPRIORITY Increment, bool Abandon, bool Wait);
int32_t KeReleaseMutex(KMUTEX *Mutex, bool Wait);
int32_t KeReadStateMutant(KMUTANT *Mutant);

// Semaphores.
void KeInitializeSemaphore(KSEMAPHORE *Semaphore, int32_t Count, int32_t Limit);
// Returns the previous count; bug checks if the limit would be exceeded
// (use KeReleaseSemaphoreEx for a status instead).
int32_t KeReleaseSemaphore(KSEMAPHORE *Semaphore, KPRIORITY Increment, int32_t Adjustment, bool Wait);
NTSTATUS KeReleaseSemaphoreEx(KSEMAPHORE *Semaphore, int32_t Adjustment, int32_t *PreviousCount);
int32_t KeReadStateSemaphore(KSEMAPHORE *Semaphore);

// Timers. DueTime < 0: relative (100 ns units); >= 0: absolute system time.
void KeInitializeTimer(KTIMER *Timer);
void KeInitializeTimerEx(KTIMER *Timer, TIMER_TYPE Type);
bool KeSetTimer(KTIMER *Timer, LARGE_INTEGER DueTime, KDPC *Dpc);
bool KeSetTimerEx(KTIMER *Timer, LARGE_INTEGER DueTime, int32_t PeriodMs, KDPC *Dpc);
bool KeCancelTimer(KTIMER *Timer);
bool KeReadStateTimer(KTIMER *Timer);

// Waits. Timeout NULL = infinite; *Timeout == 0 = poll. Waits with a nonzero
// timeout need IRQL <= APC_LEVEL; a zero-timeout poll is allowed at
// DISPATCH_LEVEL. Returns STATUS_WAIT_0 + index, STATUS_ABANDONED_WAIT_0 +
// index, STATUS_TIMEOUT or STATUS_ALERTED.
NTSTATUS KeWaitForSingleObject(void *Object, KWAIT_REASON Reason, KPROCESSOR_MODE Mode,
                               bool Alertable, const LARGE_INTEGER *Timeout);
NTSTATUS KeWaitForMultipleObjects(uint32_t Count, void *Objects[], WAIT_TYPE WaitType,
                                  KWAIT_REASON Reason, KPROCESSOR_MODE Mode, bool Alertable,
                                  const LARGE_INTEGER *Timeout, KWAIT_BLOCK *WaitBlockArray);
#define KeWaitForMutexObject KeWaitForSingleObject
NTSTATUS KeDelayExecutionThread(KPROCESSOR_MODE Mode, bool Alertable, const LARGE_INTEGER *Interval);

// ---------------------------------------------------------------------------
// Processes and threads
// ---------------------------------------------------------------------------

// Processor sets (KAFFINITY, ntdef.h): one bit per processor number.
#define MAXIMUM_PROCESSORS  64
#define AFFINITY_MASK(n)    ((KAFFINITY)1 << (n))

typedef struct MM_ADDRESS_SPACE MM_ADDRESS_SPACE;
typedef struct HANDLE_TABLE HANDLE_TABLE;

// The Ke part of a process: its address space and handle table. ps/ embeds
// it as the first member of EPROCESS.
struct KPROCESS {
    DISPATCHER_HEADER Header;       // signalled when the process ends
    uint64_t DirectoryTableBase;    // physical address of the PML4
    MM_ADDRESS_SPACE *AddressSpace; // user-mode VADs (NULL for the system process)
    HANDLE_TABLE *ObjectTable;      // handles of this process
    LIST_ENTRY ThreadListHead;      // KTHREAD.ThreadListEntry
    KSPIN_LOCK ProcessLock;
    volatile KAFFINITY ActiveProcessors; // processors with this address space in CR3
    KAFFINITY Affinity;             // default affinity of new threads
    KPRIORITY BasePriority;
    uint64_t UserApcDispatcher;     // ntdll!KiUserApcDispatcher in this process (ps/)
    volatile int32_t ThreadCount;
    uint64_t KernelTime, UserTime;  // clock ticks
    char ImageName[16];
};

typedef enum {
    Initialized = 0,
    Ready = 1,
    Running = 2,
    Standby = 3,
    Terminated = 4,
    Waiting = 5,
} KTHREAD_STATE;

typedef void (*KSTART_ROUTINE)(void *Context);

#define LOW_PRIORITY               0
#define LOW_REALTIME_PRIORITY      16
#define HIGH_PRIORITY              31
#define MAXIMUM_PRIORITY           32
#define KE_DEFAULT_PRIORITY        8
#define KE_SYSTEM_THREAD_PRIORITY  8

#define KE_KERNEL_STACK_SIZE       (32 * 1024)

// Priority increments for waits satisfied by these objects (the documented
// driver constants). A boost lifts a thread of the dynamic range (1-15)
// above its base priority until it has used up quanta; real-time threads
// (16-31) are never boosted.
#define IO_NO_INCREMENT            0
#define EVENT_INCREMENT            1
#define SEMAPHORE_INCREMENT        1
#define MUTANT_INCREMENT           1
#define IO_DISK_INCREMENT          1
#define IO_KEYBOARD_INCREMENT      6
#define IO_MOUSE_INCREMENT         6
#define IO_SOUND_INCREMENT         8

// ---------------------------------------------------------------------------
// APCs (asynchronous procedure calls)
// ---------------------------------------------------------------------------
// An APC runs a routine in the context of a given thread.
//  - Special kernel APC (NormalRoutine NULL): only KernelRoutine runs, at
//    APC_LEVEL, as soon as the thread runs at PASSIVE_LEVEL outside a guarded
//    region, even inside a wait (which then resumes transparently).
//  - Normal kernel APC: KernelRoutine at APC_LEVEL, then NormalRoutine at
//    PASSIVE_LEVEL; held back inside critical regions and while another
//    normal kernel APC runs.
//  - User APC: KernelRoutine at APC_LEVEL when the thread is about to return
//    to user mode, then NormalRoutine in user mode (through
//    ntdll!KiUserApcDispatcher). Delivered only after an alertable user-mode
//    wait or NtTestAlert, as on Windows.
// APCs of a thread attached to another process wait until it detaches.

typedef struct KAPC KAPC;
typedef void (*KNORMAL_ROUTINE)(void *NormalContext, void *SystemArgument1, void *SystemArgument2);
typedef void (*KKERNEL_ROUTINE)(KAPC *Apc, KNORMAL_ROUTINE *NormalRoutine, void **NormalContext,
                                void **SystemArgument1, void **SystemArgument2);
typedef void (*KRUNDOWN_ROUTINE)(KAPC *Apc);

struct KAPC {
    LIST_ENTRY ApcListEntry;
    KTHREAD *Thread;
    KKERNEL_ROUTINE KernelRoutine;
    KRUNDOWN_ROUTINE RundownRoutine;  // called instead when the thread ends with the APC queued
    KNORMAL_ROUTINE NormalRoutine;    // NULL = special kernel APC
    void *NormalContext;
    void *SystemArgument1;
    void *SystemArgument2;
    uint8_t ApcMode;                  // KernelMode or UserMode
    volatile bool Inserted;
};

// KernelRoutine is required (it may do nothing); it may change or clear the
// normal routine and its arguments, or free the APC.
void KeInitializeApc(KAPC *Apc, KTHREAD *Thread, KKERNEL_ROUTINE KernelRoutine,
                     KRUNDOWN_ROUTINE RundownRoutine, KNORMAL_ROUTINE NormalRoutine,
                     KPROCESSOR_MODE ApcMode, void *NormalContext);
// Queues the APC. Returns false if it is already queued or the thread no
// longer accepts APCs (terminating). IRQL <= DISPATCH_LEVEL.
bool KeInsertQueueApc(KAPC *Apc, void *SystemArgument1, void *SystemArgument2, KPRIORITY Increment);
bool KeRemoveQueueApc(KAPC *Apc);
// Critical region: no normal kernel APCs. Guarded region: no kernel APCs at
// all. Both nest and only affect the current thread.
void KeEnterCriticalRegion(void);
void KeLeaveCriticalRegion(void);
void KeEnterGuardedRegion(void);
void KeLeaveGuardedRegion(void);
bool KeAreApcsDisabled(void);
// Returns whether the current thread was alerted (and clears it). For
// UserMode, also arms delivery of queued user APCs on the return to user
// mode (NtTestAlert).
bool KeTestAlertThread(KPROCESSOR_MODE Mode);

// FXSAVE image (512 bytes, 16-byte aligned) for the user-mode x87/SSE state.
typedef struct __attribute__((aligned(16))) {
    uint8_t Data[512];
} KFX_SAVE_AREA;

// Bytes of the XSAVE image (standard format) kept inside every KTHREAD: up
// to the end of the AMX tile configuration (offset 2752 + 64), which covers
// x87, SSE, AVX and AVX-512. AMX tile data (8 KiB) lives in the pool, and
// only for threads that use it.
#define KI_XSTATE_INLINE_SIZE 2816

struct KTHREAD {
    DISPATCHER_HEADER Header;       // signalled when the thread terminates

    // Context switch state. Offsets used by assembly: keep first.
    uint64_t KernelRsp;             // saved RSP while switched out
    uint64_t InitialStack;          // top of the kernel stack (TSS.Rsp0)
    uint64_t StackLimit;            // lowest usable address of the kernel stack
    uint64_t UserGsBase;            // user-mode GS base (the TEB), loaded on switch

    KPROCESS *Process;              // owning process
    KPROCESS *ActiveProcess;        // address space in use (differs while attached)
    LIST_ENTRY ThreadListEntry;     // in Process->ThreadListHead

    volatile uint8_t State;         // KTHREAD_STATE
    int8_t Priority;
    int8_t BasePriority;
    int8_t Quantum;                 // clock ticks left
    uint8_t WaitMode;               // KPROCESSOR_MODE
    uint8_t WaitReason;
    bool Alertable;
    volatile bool Alerted;
    bool AutoDelete;                // free the KTHREAD when it terminates
    bool SystemThread;
    uint8_t PreviousMode;           // KPROCESSOR_MODE of the current system service
    uint8_t WaitIrql;               // IRQL the current wait was entered from

    // Multiprocessor scheduling.
    KAFFINITY Affinity;             // processors the thread may run on
    KAFFINITY UserAffinity;         // saved by KeSetSystemAffinityThread
    bool SystemAffinityActive;
    uint32_t NextProcessor;         // processor it last ran on
    uint32_t ReadyProcessor;        // whose ready queue holds it (State == Ready)

    // APCs. Queues and flags are protected by the dispatcher lock.
    LIST_ENTRY ApcListHead[2];      // [KernelMode], [UserMode]
    volatile bool KernelApcPending;
    volatile bool UserApcPending;
    bool KernelApcInProgress;
    bool ApcQueueable;              // false once the thread is terminating
    int16_t KernelApcDisable;       // < 0 inside critical regions
    int16_t SpecialApcDisable;      // < 0 inside guarded regions

    LIST_ENTRY QueueEntry;          // ready queue or reaper list
    NTSTATUS WaitStatus;
    KWAIT_BLOCK *WaitBlockList;
    uint32_t WaitCount;
    KWAIT_BLOCK WaitBlock[THREAD_WAIT_OBJECTS + 1];   // last one: timeout timer
    KTIMER Timer;                   // wait timeouts and delays
    LIST_ENTRY MutantListHead;      // owned mutants

    KSTART_ROUTINE StartRoutine;
    void *StartContext;
    NTSTATUS ExitStatus;
    void *Teb;                      // user-mode thread environment block (ps/)
    // User stack reservation [UserStackReserveBase, UserStackBase), set by
    // ps/: a guard-page fault inside it grows the stack by one page.
    uint64_t UserStackBase;
    uint64_t UserStackReserveBase;
    // CET user shadow stack (ke/amd64/cet.c), set before the thread first
    // runs: UserSsp is the user shadow stack pointer while the thread is
    // switched out (IA32_PL3_SSP while it runs).
    bool UserShadowStack;
    uint64_t UserSsp;
    uint64_t KernelTime, UserTime;  // clock ticks
    uint64_t ContextSwitches;
    char Name[16];

    // User vector state (x87, SSE, AVX, AVX-512, AMX tile configuration):
    // an XSAVE image in the standard format, 64-byte aligned, kept in
    // XStateBuffer. A thread that starts using AMX tiles moves to a pool
    // block big enough for them (XStateExtended). ke/xstate.c.
    uint8_t *XStateArea;
    uint64_t XStateMask;            // components saved and restored on a switch
    void *XStateExtended;           // pool block of the AMX-sized area, or NULL
    uint8_t XStateBuffer[KI_XSTATE_INLINE_SIZE + 64];
};

// Processor control region, reached through GS in kernel mode. The first four
// fields have fixed offsets used by the system-call entry.
typedef struct KPCR {
    struct KPCR *Self;              // gs:0x00
    KTHREAD *CurrentThread;         // gs:0x08
    uint64_t KernelRsp;             // gs:0x10  top of the current thread's kernel stack
    uint64_t UserRspScratch;        // gs:0x18  user RSP saved by SYSCALL entry
    uint32_t Number;                // processor number
    uint32_t ApicId;
    KAFFINITY SetMember;            // AFFINITY_MASK(Number)
    void *Tss;                      // this processor's TSS
    uint64_t *Gdt;                  // this processor's GDT
    volatile uint64_t IpiRequests;  // KI_IPI_* bits sent by other processors
    volatile bool Started;          // set by an application processor once running
    KTHREAD *IdleThread;
    KTHREAD *DeadThread;            // terminated thread whose stack must be freed
    volatile bool QuantumEnd;
    volatile bool ReschedulePending;
    volatile bool TimerExpiryPending;
    bool InDpc;
    LIST_ENTRY DpcListHead;
    KSPIN_LOCK DpcLock;             // taken with interrupts disabled
    uint64_t InterruptCount;
    uint64_t DpcCount;
    uint64_t IdleTicks;
    uint64_t IpiCount;
    uint64_t ApcInterruptCount;
} KPCR;

_Static_assert(offsetof(KPCR, Self) == 0x00, "KPCR.Self must be at gs:0");
_Static_assert(offsetof(KPCR, CurrentThread) == 0x08, "KPCR.CurrentThread must be at gs:8");
_Static_assert(offsetof(KPCR, KernelRsp) == 0x10, "KPCR.KernelRsp must be at gs:0x10");
_Static_assert(offsetof(KPCR, UserRspScratch) == 0x18, "KPCR.UserRspScratch must be at gs:0x18");
_Static_assert(offsetof(KTHREAD, KernelRsp) == 0x18, "KTHREAD.KernelRsp is used by assembly");

static inline KPCR *KeGetPcr(void)
{
    KPCR *Pcr;
    __asm__ volatile("movq %%gs:0, %0" : "=r"(Pcr));
    return Pcr;
}

static inline KTHREAD *KeGetCurrentThread(void)
{
    KTHREAD *Thread;
    __asm__ volatile("movq %%gs:8, %0" : "=r"(Thread));
    return Thread;
}

static inline KPROCESS *KeGetCurrentProcess(void)
{
    return KeGetCurrentThread()->Process;
}

static inline uint32_t KeGetCurrentProcessorNumber(void)
{
    uint32_t Number;
    __asm__ volatile("movl %%gs:%c1, %0" : "=r"(Number) : "i"(offsetof(KPCR, Number)));
    return Number;
}

extern KPROCESS KiSystemProcess;    // owns the kernel address space and system threads

// ---------------------------------------------------------------------------
// Multiprocessor support
// ---------------------------------------------------------------------------
// Processor 0 is the boot processor. The others (application processors)
// are started from the ACPI MADT during phase 1 (KeStartAllProcessors).

extern volatile uint32_t KeNumberProcessors;     // processors running
extern volatile KAFFINITY KeActiveProcessors;    // their set
extern KPCR *KiProcessorBlock[MAXIMUM_PROCESSORS];

// Starts every enabled processor of the MADT. Called once in phase 1.
void KeStartAllProcessors(void);

// Runs Routine(Context) on every processor of Set (the current one
// included, if in Set) at IPI_LEVEL with interrupts disabled, and returns
// once all have run it. IRQL <= DISPATCH_LEVEL, interrupts enabled. The
// routine must be short and must not take spin locks that code running with
// interrupts disabled may hold.
typedef void (*KIPI_ROUTINE)(void *Context);
void KeIpiGenericCall(KAFFINITY Set, KIPI_ROUTINE Routine, void *Context);

// TLB shootdown. Invalidates [Va, Va + Pages * PAGE_SIZE) on every processor
// that may cache it: all processors for a kernel address (or Process NULL),
// otherwise only those running in Process's address space (its
// ActiveProcessors). More than KE_FLUSH_SINGLE_LIMIT pages flush the whole
// TLB. Waits until all are done. IRQL <= DISPATCH_LEVEL, interrupts
// enabled; spin locks may be held. Change the PTE first, then flush, then
// free the physical page.
#define KE_FLUSH_SINGLE_LIMIT 32
void KeFlushTlbRange(KPROCESS *Process, uint64_t Va, uint64_t Pages);
// Flushes the whole TLB of every processor running in Process (NULL = every
// processor).
void KeFlushProcessTlb(KPROCESS *Process);

// Affinity. KeSetSystemAffinityThread restricts the current thread to Set
// (moving it at once if needed) until KeRevertToUserAffinityThread.
KAFFINITY KeSetAffinityThread(KTHREAD *Thread, KAFFINITY Affinity);
void KeSetSystemAffinityThread(KAFFINITY Affinity);
void KeRevertToUserAffinityThread(void);

// Initialises a thread on a fresh kernel stack. It starts running
// Routine(Context) at PASSIVE_LEVEL once readied, and terminates when Routine
// returns. Process NULL = the system process.
NTSTATUS KeInitializeThread(KTHREAD *Thread, KPROCESS *Process, KSTART_ROUTINE Routine,
                            void *Context, KPRIORITY Priority, const char *Name);
void KeReadyThread(KTHREAD *Thread);
// Allocates, initialises and starts a kernel thread. If OutThread is NULL the
// thread frees itself when it ends; otherwise the caller owns the KTHREAD and
// frees it with KeDeleteThread once it has terminated (wait on it first).
NTSTATUS KeCreateSystemThread(KSTART_ROUTINE Routine, void *Context, KPRIORITY Priority,
                              const char *Name, KTHREAD **OutThread);
void KeDeleteThread(KTHREAD *Thread);
// Ends the current thread. Never returns.
NORETURN void KeTerminateThread(NTSTATUS ExitStatus);
KPRIORITY KeSetPriorityThread(KTHREAD *Thread, KPRIORITY Priority);
KPRIORITY KeQueryPriorityThread(KTHREAD *Thread);
bool KeAlertThread(KTHREAD *Thread, KPROCESSOR_MODE Mode);
// Gives up the rest of the quantum. Returns STATUS_SUCCESS if another thread
// ran, STATUS_NO_YIELD_PERFORMED otherwise.
NTSTATUS KeYieldExecution(void);

// Processes (Ke part). Process NULL in KeInitializeThread = KiSystemProcess.
NTSTATUS KeInitializeProcess(KPROCESS *Process, KPRIORITY BasePriority, const char *Name);
// Switches the current thread to Process's address space (attach) and back.
typedef struct {
    KPROCESS *SavedProcess;
} KAPC_STATE;
void KeStackAttachProcess(KPROCESS *Process, KAPC_STATE *State);
void KeUnstackDetachProcess(KAPC_STATE *State);

// Switches to user mode on the current thread: RIP, RSP, RCX = Arg1,
// RFLAGS.IF set, CS 0x33, SS 0x2B. The user GS base is Thread->UserGsBase.
NORETURN void KeEnterUserMode(uint64_t Rip, uint64_t Rsp, uint64_t Arg1);

// Hook for exceptions raised in user mode (ps/ installs it). Returns true if
// it handled the exception (frame updated for delivery to user mode).
typedef bool (*KUSER_EXCEPTION_HANDLER)(KTRAP_FRAME *Frame, NTSTATUS Code, uint64_t FaultAddress);
extern KUSER_EXCEPTION_HANDLER KeUserExceptionHandler;

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

#define KE_CLOCK_HZ             1000      // clock interrupt rate
#define KE_QUANTUM_TICKS        20        // 20 ms time slice
#define KE_100NS_PER_TICK       (10000000ULL / KE_CLOCK_HZ)

extern volatile uint64_t KeTickCount;     // clock ticks since boot

// 100 ns units since boot (monotonic).
uint64_t KeQueryInterruptTime(void);
// 100 ns units since 1601-01-01 UTC (from the RTC at boot + interrupt time).
void KeQuerySystemTime(LARGE_INTEGER *CurrentTime);
// High-resolution counter (TSC). Frequency in Hz if non-NULL.
uint64_t KeQueryPerformanceCounter(uint64_t *Frequency);
// Busy waits; usable at any IRQL.
void KeStallExecutionProcessor(uint32_t Microseconds);

// ---------------------------------------------------------------------------
// Interrupts
// ---------------------------------------------------------------------------

typedef struct KINTERRUPT KINTERRUPT;
// Returns true if the interrupt came from this routine's device.
typedef bool (*KSERVICE_ROUTINE)(KINTERRUPT *Interrupt, void *ServiceContext);

struct KINTERRUPT {
    LIST_ENTRY InterruptListEntry;  // chain of routines sharing the vector
    KSERVICE_ROUTINE ServiceRoutine;
    void *ServiceContext;
    KSPIN_LOCK SpinLock;            // acquire with KeAcquireInterruptSpinLock
    uint32_t Vector;
    KIRQL Irql;
    bool Connected;
    uint32_t Gsi;                   // 0xFFFFFFFF for MSI or internal vectors
    uint64_t Count;
};

// Connects a service routine to a vector. Normally used through
// HalConnectIsaInterrupt / HalConnectGsiInterrupt (hal.h).
NTSTATUS KeConnectInterrupt(KINTERRUPT *Interrupt);
void KeDisconnectInterrupt(KINTERRUPT *Interrupt);
KIRQL KeAcquireInterruptSpinLock(KINTERRUPT *Interrupt);
void KeReleaseInterruptSpinLock(KINTERRUPT *Interrupt, KIRQL OldIrql);
// Runs Routine(Context) at the interrupt's IRQL holding its spin lock.
bool KeSynchronizeExecution(KINTERRUPT *Interrupt, bool (*Routine)(void *Context), void *Context);

// ---------------------------------------------------------------------------
// Internal (Ki)
// ---------------------------------------------------------------------------

// IPI request bits (KPCR.IpiRequests).
#define KI_IPI_RESCHEDULE   0x01   // run the dispatcher (a thread became ready)
#define KI_IPI_DPC          0x02   // a DPC was queued for this processor
#define KI_IPI_APC          0x04   // the current thread may have a kernel APC
#define KI_IPI_CALL         0x08   // KeIpiGenericCall packet
#define KI_IPI_FREEZE       0x10   // stop (bug check)

void KiInitializePcr(KPCR *Pcr, uint32_t Number);
void KiInitializeProcessorTables(KPCR *Pcr);
void KiIpiInterrupt(void);
void KiIpiSend(KAFFINITY Set, uint64_t Request);
void KiApcInterrupt(KTRAP_FRAME *Frame);
void KiDeliverApc(KPROCESSOR_MODE Mode, KTRAP_FRAME *Frame);
void KiRequestApcInterrupt(KTHREAD *Thread);
void KiFreezeOtherProcessors(void);
struct _CONTEXT;
NTSTATUS KeContinue(KTRAP_FRAME *Frame, const struct _CONTEXT *Context);
void KiInitializeInterrupts(void);
void KiInitializeScheduler(void);
void KiInitializeClock(void);
void KiDispatchInterrupt(void);
void KiDeliverPendingSoftwareInterrupts(KIRQL NewIrql);
void KiClockInterrupt(KTRAP_FRAME *Frame);
void KiRequestDispatchInterrupt(void);
void KiSetKernelStack(uint64_t InitialStack);
void KiTimerExpiration(void);
uint64_t KiAcquireDispatcherLock(void);
void KiReleaseDispatcherLock(uint64_t OldIrql);
void KiSignalObject(DISPATCHER_HEADER *Object, KPRIORITY Increment);   // with the lock held
void KiWaitTest(DISPATCHER_HEADER *Object, KPRIORITY Increment);
void KiUnwaitThread(KTHREAD *Thread, NTSTATUS Status, KPRIORITY Increment);
void KiProcessorStarted(void);
void KiReadyThreadLocked(KTHREAD *Thread);
void KiInsertTimer(KTIMER *Timer);
void KiRemoveTimer(KTIMER *Timer);
void KiFxInitialize(KFX_SAVE_AREA *Area);

// Extended processor state (ke/xstate.c).
void KiXStateInitializeProcessor(bool Boot);
void KiXStateInitializeThread(KTHREAD *Thread);
void KiXStateSwitch(KTHREAD *Old, KTHREAD *New);
void KiXStateReleaseThread(KTHREAD *Thread);
bool KiXStateDeviceNotAvailable(void);
void KiXStateSelfTest(void (*Check)(bool Ok, const char *What));

// Random numbers for exploit mitigations (ke/random.c): RDRAND when
// present, mixed with the time stamp counter. Not for cryptography.
void KeInitializeRandom(uint64_t BootEntropy);

// Measured boot (ke/measure.c, docs/MEASURED-BOOT.md).
#include <onoos/measure.h>
#include <onoos/loaderblock.h>
void KeInitializeMeasurements(const LOADER_BLOCK *Lb);
void KeMeasure(uint32_t Type, uint32_t SecurityVersion, const uint8_t Digest[64], const char *Description);
bool KeQueryMeasurements(ONO_MEASUREMENT_LOG *Out);
uint32_t KeMinimumDriverSecurityVersion(void);   // anti-rollback minimum for OnoOS-signed drivers
uint64_t KeGetRandom64(void);
bool KeHasHardwareRandom(void);
void KiInitializeSecurityCookie(void);
// Control-flow guard (ke/guard.c).
void KiGuardInitialize(void);
NTSTATUS KiGuardRegisterImage(uint8_t *Base, uint64_t Size);
void KiGuardUnregisterImage(uint8_t *Base);
void KiGuardSelfTest(void (*Check)(bool Ok, const char *What));
// Self-tests only: calls Target without the guard check (NX and paging
// tests that must reach the page fault, not the guard).
void KiCallUnchecked(void *Target);
// CET (ke/amd64/cet.c): kernel indirect branch tracking, user shadow stacks.
void KiCetParseCommandLine(const char *CommandLine);
void KiCetSelfTest(void (*Check)(bool Ok, const char *What));
NTSTATUS KiCetCheckDriverImage(const uint8_t *Base, uint64_t Size, const char *Name);
bool KeCetUserShadowStacksAvailable(void);
// Creates a user shadow stack in Process; the caller sets the new thread's
// UserSsp = *Top and UserShadowStack before it first runs.
NTSTATUS KeCetCreateUserShadowStack(KPROCESS *Process, uint64_t StackReserve, uint64_t *Top);

#endif
