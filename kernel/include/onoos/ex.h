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

// KUSER_SHARED_DATA contents (ex/shareddata.c): set up once in phase 1,
// before the first user process; the clock updates the times every tick.
void ExInitializeSharedUserData(bool SecureBoot);
void ExUpdateSharedUserTime(uint64_t Tick);
extern bool ExSecureBootEnabled;

// Capture of user-mode OBJECT_ATTRIBUTES for system services (ex/obsvc.c):
// the structure, its name, its security descriptor (as a counted kernel
// descriptor, see se.h) and its security quality of service are copied into
// kernel memory. A NULL user pointer gives *Attributes == NULL. Always call
// ExReleaseObjectAttributes, even on failure.
typedef struct {
    OBJECT_ATTRIBUTES Attributes;
    UNICODE_STRING Name;
    void *SecurityDescriptor;
    uint8_t QualityOfService[16];   // SECURITY_QUALITY_OF_SERVICE
} EX_CAPTURED_ATTRIBUTES;

NTSTATUS ExCaptureObjectAttributes(const OBJECT_ATTRIBUTES *User, EX_CAPTURED_ATTRIBUTES *Captured,
                                   const OBJECT_ATTRIBUTES **Attributes);
void ExReleaseObjectAttributes(EX_CAPTURED_ATTRIBUTES *Captured);
// Writes a new handle to user memory, closing it if that fails; returns
// Status or the copy error.
NTSTATUS ExReturnHandle(HANDLE *UserHandle, HANDLE Handle, NTSTATUS Status);

#endif
