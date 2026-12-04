// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Circular doubly linked lists (LIST_ENTRY), as used throughout the NT-style
// executive. An empty list head points to itself.

#ifndef ONOOS_LIST_H
#define ONOOS_LIST_H

#include <stdbool.h>
#include <stddef.h>

typedef struct LIST_ENTRY {
    struct LIST_ENTRY *Flink;
    struct LIST_ENTRY *Blink;
} LIST_ENTRY;

#define CONTAINING_RECORD(Address, Type, Field) \
    ((Type *)((char *)(Address) - offsetof(Type, Field)))

static inline void InitializeListHead(LIST_ENTRY *Head)
{
    Head->Flink = Head->Blink = Head;
}

static inline bool IsListEmpty(const LIST_ENTRY *Head)
{
    return Head->Flink == Head;
}

static inline void InsertTailList(LIST_ENTRY *Head, LIST_ENTRY *Entry)
{
    LIST_ENTRY *Last = Head->Blink;
    Entry->Flink = Head;
    Entry->Blink = Last;
    Last->Flink = Entry;
    Head->Blink = Entry;
}

static inline void InsertHeadList(LIST_ENTRY *Head, LIST_ENTRY *Entry)
{
    LIST_ENTRY *First = Head->Flink;
    Entry->Flink = First;
    Entry->Blink = Head;
    First->Blink = Entry;
    Head->Flink = Entry;
}

// Inserts Entry before Before (Before may be the list head: tail insert).
static inline void InsertBeforeList(LIST_ENTRY *Before, LIST_ENTRY *Entry)
{
    InsertTailList(Before, Entry);
}

// Returns true if the list is empty afterwards.
static inline bool RemoveEntryList(LIST_ENTRY *Entry)
{
    LIST_ENTRY *Flink = Entry->Flink, *Blink = Entry->Blink;
    Blink->Flink = Flink;
    Flink->Blink = Blink;
    Entry->Flink = Entry->Blink = Entry;
    return Flink == Blink;
}

static inline LIST_ENTRY *RemoveHeadList(LIST_ENTRY *Head)
{
    LIST_ENTRY *Entry = Head->Flink;
    RemoveEntryList(Entry);
    return Entry;
}

#endif
