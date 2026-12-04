// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// System worker threads: run queued work items at PASSIVE_LEVEL for code
// that runs at raised IRQL (DPCs, interrupt-driven completions, object
// deletion requested at DISPATCH_LEVEL). The critical queue runs at a
// real-time priority, the delayed queue at normal system priority.

#include <onoos/ex.h>

#define WORKERS_PER_QUEUE 2

typedef struct {
    KSPIN_LOCK Lock;
    LIST_ENTRY Items;
    KSEMAPHORE Count;
} EX_WORK_QUEUE;

static EX_WORK_QUEUE Queues[2];

void ExInitializeWorkItem(WORK_QUEUE_ITEM *Item, WORKER_THREAD_ROUTINE Routine, void *Parameter)
{
    InitializeListHead(&Item->List);
    Item->WorkerRoutine = Routine;
    Item->Parameter = Parameter;
}

void ExQueueWorkItem(WORK_QUEUE_ITEM *Item, WORK_QUEUE_TYPE QueueType)
{
    EX_WORK_QUEUE *Q = &Queues[QueueType == CriticalWorkQueue ? 0 : 1];
    KIRQL Old;
    KeAcquireSpinLock(&Q->Lock, &Old);
    InsertTailList(&Q->Items, &Item->List);
    KeReleaseSpinLock(&Q->Lock, Old);
    KeReleaseSemaphore(&Q->Count, 0, 1, false);
}

static void WorkerThread(void *Context)
{
    EX_WORK_QUEUE *Q = Context;
    for (;;) {
        KeWaitForSingleObject(&Q->Count, WrQueue, KernelMode, false, NULL);
        KIRQL Old;
        KeAcquireSpinLock(&Q->Lock, &Old);
        WORK_QUEUE_ITEM *Item = CONTAINING_RECORD(RemoveHeadList(&Q->Items), WORK_QUEUE_ITEM, List);
        KeReleaseSpinLock(&Q->Lock, Old);
        Item->WorkerRoutine(Item->Parameter);
        if (KeGetCurrentIrql() != PASSIVE_LEVEL)
            KeBugCheck(KE_STOP_IRQL_NOT_LESS_OR_EQUAL, KeGetCurrentIrql(), (uint64_t)Item->WorkerRoutine, 4, 0);
    }
}

void ExInitializeWorkerThreads(void)
{
    for (int q = 0; q < 2; q++) {
        InitializeListHead(&Queues[q].Items);
        KeInitializeSemaphore(&Queues[q].Count, 0, 0x7FFFFFFF);
        for (int i = 0; i < WORKERS_PER_QUEUE; i++)
            if (!NT_SUCCESS(KeCreateSystemThread(WorkerThread, &Queues[q], q == 0 ? 13 : 12,
                                                 q == 0 ? "ExWorkCrit" : "ExWorkDelay", NULL)))
                KeBugCheck(KE_STOP_NO_MEMORY, 5, q, i, 0);
    }
}
