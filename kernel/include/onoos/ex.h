// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Executive support (Ex): system worker threads and the executive object
// types (Event, Mutant, Semaphore, Timer) used by the native API.

#ifndef ONOOS_EX_H
#define ONOOS_EX_H

#include <onoos/ob.h>

typedef void (*WORKER_THREAD_ROUTINE)(void *Parameter);

typedef struct {
    LIST_ENTRY List;
    WORKER_THREAD_ROUTINE WorkerRoutine;
    void *Parameter;
} WORK_QUEUE_ITEM;

typedef enum {
    CriticalWorkQueue = 0,
    DelayedWorkQueue = 1,
} WORK_QUEUE_TYPE;

void ExInitializeWorkItem(WORK_QUEUE_ITEM *Item, WORKER_THREAD_ROUTINE Routine, void *Parameter);
// Runs Item->WorkerRoutine(Parameter) in a system worker thread at
// PASSIVE_LEVEL. Callable at IRQL <= DISPATCH_LEVEL. The item must stay
// valid until the routine starts.
void ExQueueWorkItem(WORK_QUEUE_ITEM *Item, WORK_QUEUE_TYPE QueueType);
void ExInitializeWorkerThreads(void);

// Executive object types. Bodies: KEVENT, KMUTANT, KSEMAPHORE, KTIMER
// (all waitable through ObGetWaitableObject / KeWaitFor*).
extern OBJECT_TYPE *ExEventObjectType;
extern OBJECT_TYPE *ExMutantObjectType;
extern OBJECT_TYPE *ExSemaphoreObjectType;
extern OBJECT_TYPE *ExTimerObjectType;
void ExInitializeExecutiveObjects(void);

#endif
