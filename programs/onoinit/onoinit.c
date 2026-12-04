// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onoinit: the first user-mode process of OnoOS (native subsystem, like a
// session manager). The kernel starts it once its own initialisation is
// done. For now it proves that user mode works end to end: it prints through
// a system call, uses virtual memory services, and exits with a status that
// the kernel reports. Later it will start the subsystem server and the
// first sessions.

#include <onoos/ntapi.h>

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

static bool CheckVirtualMemory(void)
{
    void *Base = NULL;
    SIZE_T Size = 3 * 4096 + 100;
    NTSTATUS Status = NtAllocateVirtualMemory(NtCurrentProcess(), &Base, 0, &Size,
                                              MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!NT_SUCCESS(Status)) {
        Print("onoinit: NtAllocateVirtualMemory failed (0x%08X)\n", (unsigned)Status);
        return false;
    }

    // Fresh pages are zero; write a pattern and read it back.
    uint32_t *Words = Base;
    for (SIZE_T i = 0; i < Size / 4; i++)
        if (Words[i] != 0)
            return false;
    for (SIZE_T i = 0; i < Size / 4; i++)
        Words[i] = (uint32_t)i * 2654435761u;
    for (SIZE_T i = 0; i < Size / 4; i++)
        if (Words[i] != (uint32_t)i * 2654435761u)
            return false;

    // Read-only, then free.
    ULONG Old = 0;
    void *ProtectBase = Base;
    SIZE_T ProtectSize = 4096;
    Status = NtProtectVirtualMemory(NtCurrentProcess(), &ProtectBase, &ProtectSize, PAGE_READONLY, &Old);
    if (!NT_SUCCESS(Status) || Old != PAGE_READWRITE)
        return false;

    SIZE_T FreeSize = 0;
    Status = NtFreeVirtualMemory(NtCurrentProcess(), &Base, &FreeSize, MEM_RELEASE);
    if (!NT_SUCCESS(Status))
        return false;

    Print("onoinit: virtual memory: allocated, used, protected and freed %llu KiB\n",
          (unsigned long long)(Size >> 10));
    return true;
}

// Uses about Depth KiB of stack, beyond the initially committed part, so the
// kernel must grow the stack on guard-page faults.
static __attribute__((noinline)) uint32_t UseStack(uint32_t Depth)
{
    volatile uint8_t Frame[1024];
    for (unsigned i = 0; i < sizeof(Frame); i += 256)
        Frame[i] = (uint8_t)Depth;
    return Depth ? Frame[0] + UseStack(Depth - 1) : 0;
}

static bool CheckObjects(void)
{
    // Unnamed synchronisation event: not signalled, then signalled.
    HANDLE Event;
    NTSTATUS Status = NtCreateEvent(&Event, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, false);
    if (!NT_SUCCESS(Status)) {
        Print("onoinit: NtCreateEvent failed (0x%08X)\n", (unsigned)Status);
        return false;
    }
    LARGE_INTEGER Zero = { .QuadPart = 0 };
    if (NtWaitForSingleObject(Event, false, &Zero) != STATUS_TIMEOUT)
        return false;
    LONG Previous = -1;
    if (!NT_SUCCESS(NtSetEvent(Event, &Previous)) || Previous != 0)
        return false;
    if (NtWaitForSingleObject(Event, false, &Zero) != STATUS_WAIT_0)
        return false;
    // A synchronisation event resets itself when a wait is satisfied.
    if (NtWaitForSingleObject(Event, false, &Zero) != STATUS_TIMEOUT)
        return false;

    // A named notification event in the object namespace, opened by name.
    static const WCHAR NameText[] = u"\\BaseNamedObjects\\OnoInitReady";
    UNICODE_STRING Name;
    RtlInitUnicodeString(&Name, NameText);
    OBJECT_ATTRIBUTES Attributes;
    InitializeObjectAttributes(&Attributes, &Name, 0, NULL, NULL);
    HANDLE Named, Opened;
    Status = NtCreateEvent(&Named, EVENT_ALL_ACCESS, &Attributes, NotificationEvent, true);
    if (NT_SUCCESS(Status)) {
        if (!NT_SUCCESS(NtOpenEvent(&Opened, SYNCHRONIZE, &Attributes)))
            return false;
        HANDLE Both[2] = { Opened, Named };
        if (NtWaitForMultipleObjects(2, Both, WaitAll, false, &Zero) != STATUS_WAIT_0)
            return false;
        // Opened with SYNCHRONIZE only: changing the state must be refused.
        if (NtSetEvent(Opened, NULL) != STATUS_ACCESS_DENIED)
            return false;
        NtClose(Opened);
        NtClose(Named);
    } else {
        Print("onoinit: named event not available (0x%08X), skipped\n", (unsigned)Status);
    }

    // A real handle to this process, then a 10 ms sleep.
    HANDLE Self;
    if (!NT_SUCCESS(NtDuplicateObject(NtCurrentProcess(), NtCurrentProcess(), NtCurrentProcess(), &Self, 0, 0,
                                      DUPLICATE_SAME_ACCESS)))
        return false;
    if (NtWaitForSingleObject(Self, false, &Zero) != STATUS_TIMEOUT)   // the process is still running
        return false;
    LARGE_INTEGER Before, After;
    LARGE_INTEGER Delay = { .QuadPart = -10 * 10000 };   // 10 ms, relative
    NtQuerySystemTime(&Before);
    if (!NT_SUCCESS(NtDelayExecution(false, &Delay)))
        return false;
    NtQuerySystemTime(&After);
    if (After.QuadPart - Before.QuadPart < 9 * 10000)
        return false;
    if (!NT_SUCCESS(NtClose(Self)) || NtClose(Self) != STATUS_INVALID_HANDLE)
        return false;
    NtClose(Event);

    // The image is visible through NtQueryVirtualMemory.
    MEMORY_BASIC_INFORMATION Info;
    if (!NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), (void *)CheckObjects, MemoryBasicInformation,
                                         &Info, sizeof(Info), NULL)) ||
        Info.State != MEM_COMMIT || Info.Protect != PAGE_EXECUTE_READ)
        return false;

    Print("onoinit: objects: events, waits, handles, sleep and memory queries work\n");
    return true;
}

// A table of pointers: the image needs base relocations if it is moved.
static const char *const Words[] = { "hello", "from", "user", "mode!" };

NTSTATUS NtProcessStartup(ONOOS_PEB *Peb)
{
    ONOOS_TEB *Teb = NtCurrentTeb();

    Print("onoinit: %s %s %s %s (process %llu, thread %llu)\n", Words[0], Words[1], Words[2], Words[3],
          (unsigned long long)Teb->UniqueProcess, (unsigned long long)Teb->UniqueThread);
    Print("onoinit: image at %p, PEB at %p, TEB at %p, stack %p-%p\n", Peb->ImageBaseAddress, Peb,
          Teb, Teb->StackLimit, Teb->StackBase);

    if (Peb != RtlGetCurrentPeb() || Teb->Self != Teb) {
        Print("onoinit: PEB/TEB mismatch\n");
        return STATUS_UNSUCCESSFUL;
    }
    if (!CheckVirtualMemory())
        return STATUS_UNSUCCESSFUL;

    if (!CheckObjects()) {
        Print("onoinit: object services check failed\n");
        return STATUS_UNSUCCESSFUL;
    }

    uint32_t Sum = UseStack(200);
    uint32_t Expected = 0;
    for (uint32_t d = 1; d <= 200; d++)
        Expected += (uint8_t)d;
    if (Sum != Expected) {
        Print("onoinit: stack growth check failed\n");
        return STATUS_UNSUCCESSFUL;
    }
    Print("onoinit: stack: grew on demand past the committed part (200 KiB deep)\n");

    // Nothing else to start yet: the subsystem server and sessions come later.
    Print("onoinit: user mode is working, exiting\n");
    return STATUS_SUCCESS;
}
