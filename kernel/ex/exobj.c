// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Executive object types for the native synchronisation objects. Their
// bodies are the Ke dispatcher objects, so a handle can be waited on
// directly. Access masks and generic mappings are the documented ones
// (EVENT_*, MUTANT_*, SEMAPHORE_*, TIMER_* rights).

#include <onoos/ex.h>

OBJECT_TYPE *ExEventObjectType;
OBJECT_TYPE *ExMutantObjectType;
OBJECT_TYPE *ExSemaphoreObjectType;
OBJECT_TYPE *ExTimerObjectType;

static void MutantDelete(void *Object)
{
    KMUTANT *M = Object;
    if (M->OwnerThread)
        KeReleaseMutant(M, 0, true, false);
}

static void TimerDelete(void *Object)
{
    KeCancelTimer(Object);
}

static void Create(const WCHAR *Name, ACCESS_MASK Query, ACCESS_MASK Modify, ACCESS_MASK All,
                   OB_DELETE_METHOD Delete, uint32_t Tag, OBJECT_TYPE **Type)
{
    OBJECT_TYPE_INITIALIZER Init = { 0 };
    Init.GenericMapping = (GENERIC_MAPPING){ STANDARD_RIGHTS_READ | Query, STANDARD_RIGHTS_WRITE | Modify,
                                             STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE, All };
    Init.ValidAccessMask = All;
    Init.PoolTag = Tag;
    Init.WaitObjectOffset = 0;            // the body starts with its DISPATCHER_HEADER
    Init.DeleteProcedure = Delete;
    if (!NT_SUCCESS(ObCreateObjectType(Name, &Init, Type)))
        KeBugCheck(KE_STOP_OBJECT_MANAGER, 0, 30, 0, 0);
}

void ExInitializeExecutiveObjects(void)
{
    Create(u"Event", EVENT_QUERY_STATE, EVENT_MODIFY_STATE, EVENT_ALL_ACCESS, NULL,
           POOL_TAG('E', 'v', 'e', 'n'), &ExEventObjectType);
    Create(u"Mutant", MUTANT_QUERY_STATE, 0, MUTANT_ALL_ACCESS, MutantDelete,
           POOL_TAG('M', 'u', 't', 'a'), &ExMutantObjectType);
    Create(u"Semaphore", SEMAPHORE_QUERY_STATE, SEMAPHORE_MODIFY_STATE, SEMAPHORE_ALL_ACCESS, NULL,
           POOL_TAG('S', 'e', 'm', 'a'), &ExSemaphoreObjectType);
    Create(u"Timer", TIMER_QUERY_STATE, TIMER_MODIFY_STATE, TIMER_ALL_ACCESS, TimerDelete,
           POOL_TAG('T', 'i', 'm', 'e'), &ExTimerObjectType);
}
