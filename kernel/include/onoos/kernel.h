// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Common kernel declarations. Subsystem prefixes follow the NT executive
// layout: Ke (kernel core), Mm (memory), Ex (executive services), Hal
// (hardware abstraction), Rtl (runtime library), Vid (boot video console),
// Kd (debug output).

#ifndef ONOOS_KERNEL_H
#define ONOOS_KERNEL_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <onoos/loaderblock.h>
#include <onoos/ntstatus.h>

#define PAGE_SIZE   4096ULL
#define PAGE_SHIFT  12
#define ALIGN_UP(x, a)   (((x) + (a) - 1) & ~((uint64_t)(a) - 1))
#define ALIGN_DOWN(x, a) ((x) & ~((uint64_t)(a) - 1))
#define ARRAY_SIZE(a)    (sizeof(a) / sizeof((a)[0]))
#define POOL_TAG(a, b, c, d) ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))

#define NORETURN __attribute__((noreturn))
#define PACKED   __attribute__((packed))

// Physical <-> virtual through the direct map.
static inline void *MmPhysToVirt(uint64_t Pa) { return (void *)(ONOOS_DIRECT_MAP_BASE + Pa); }
static inline uint64_t MmVirtToPhysDirect(const void *Va) { return (uint64_t)Va - ONOOS_DIRECT_MAP_BASE; }

// rtl
void *memset(void *Dest, int Value, size_t Count);
void *memcpy(void *Dest, const void *Src, size_t Count);
void *memmove(void *Dest, const void *Src, size_t Count);
int memcmp(const void *A, const void *B, size_t Count);
size_t strlen(const char *Str);

typedef void (*RTL_PUTC_ROUTINE)(void *Context, char Ch);
void RtlFormatV(RTL_PUTC_ROUTINE Putc, void *Context, const char *Format, va_list Args);
size_t RtlFormatString(char *Buffer, size_t Size, const char *Format, ...);

// hal
void HalSerialInitialize(void);
void HalSerialPutChar(char Ch);
void HalMaskLegacyPic(void);

// vid
void VidInitialize(const LB_FRAMEBUFFER *Fb);
bool VidIsAvailable(void);
void VidPutChar(char Ch);
void VidSetColor(uint32_t Foreground, uint32_t Background);
void VidClear(void);

#define VID_COLOR_TEXT    0xD0D0D0
#define VID_COLOR_TITLE   0xFFFFFF
#define VID_COLOR_ACCENT  0x5FB8FF
#define VID_COLOR_WARNING 0xFFD24A
#define VID_COLOR_OK      0x7CDB7C
#define VID_COLOR_BG      0x101820
#define VID_COLOR_STOP_BG 0x3A1010

// kd: debug output to COM1 and the framebuffer console
void KdPrint(const char *Format, ...);
void KdPrintV(const char *Format, va_list Args);

// ke
void KeInitializeProcessor(void);
NORETURN void KeBugCheck(uint32_t Code, uint64_t P1, uint64_t P2, uint64_t P3, uint64_t P4);
NORETURN void KeHaltSystem(void);

// Stop codes. Numbered like the documented Windows bug check codes where one
// fits, so that crash reports read familiarly.
#define KE_STOP_UNEXPECTED_TRAP       0x0000007F
#define KE_STOP_NO_NX_SUPPORT         0x0000005D
#define KE_STOP_BAD_LOADER_BLOCK      0x00000078
#define KE_STOP_NO_MEMORY             0x0000007D
#define KE_STOP_PAGE_FAULT            0x00000050
#define KE_STOP_POOL_CORRUPTION       0x00000019
#define KE_STOP_SELF_TEST_FAILED      0x000000E2
#define KE_STOP_IRQL_NOT_LESS_OR_EQUAL 0x0000000A
#define KE_STOP_SPIN_LOCK_ERROR       0x0000000F
#define KE_STOP_INVALID_WAIT          0x00000004
#define KE_STOP_MUTEX_NOT_OWNED       0x00000041
#define KE_STOP_SEMAPHORE_LIMIT       0x0000002D
#define KE_STOP_SCHEDULER_ERROR       0x000000F7
#define KE_STOP_HAL_INITIALIZATION    0x0000005C
#define KE_STOP_OBJECT_MANAGER        0x00000018
#define KE_STOP_SECURITY_SYSTEM       0x00000029
#define KE_STOP_MEMORY_MANAGEMENT     0x0000001A
#define KE_STOP_SESSION_INIT_FAILED   0x0000006D   // the first user process failed
#define KE_STOP_SECURITY_CHECK_FAILURE 0x00000139  // a mitigation caught an exploit attempt or a bug
// KE_STOP_SECURITY_CHECK_FAILURE parameter 1:
#define KE_SECURITY_CHECK_STACK_COOKIE  2          // stack buffer overrun (stack protector)
#define KE_SECURITY_CHECK_GUARD_ICALL   10         // indirect call to an invalid target (control-flow guard)
#define KE_SECURITY_CHECK_CR4           11         // CR0.WP or a protected CR4 bit (SMEP, SMAP, UMIP, CET) was cleared
#define KE_SECURITY_CHECK_CONTROL_PROTECTION 12    // CET: control protection fault (#CP) in kernel mode

// mm
void MmInitialize(LOADER_BLOCK *Lb);
uint64_t MmAllocatePhysicalPages(uint64_t Count);   // returns 0 on failure
void MmFreePhysicalPages(uint64_t Pa, uint64_t Count);
// Count contiguous pages starting at a multiple of Align pages (a power of two).
uint64_t MmAllocatePhysicalPagesAligned(uint64_t Count, uint64_t Align);
uint64_t MmGetFreePageCount(void);
uint64_t MmGetTotalPageCount(void);

// ex
void ExInitializePool(void);
void *ExAllocatePoolWithTag(size_t Size, uint32_t Tag);   // nonpaged, IRQL <= DISPATCH_LEVEL
void *ExAllocatePoolZero(size_t Size, uint32_t Tag);
void ExFreePoolWithTag(void *Block, uint32_t Tag);
void ExGetPoolStatistics(uint64_t *BytesInUse, uint64_t *BytesReserved, uint64_t *Allocations);
typedef struct {
    uint32_t Tag;
    int64_t Allocations;            // live blocks
    int64_t Bytes;                  // live bytes, headers included
} POOL_TAG_STATISTICS;
// Copies up to Max per-tag counters; returns how many.
uint32_t ExGetPoolTagStatistics(POOL_TAG_STATISTICS *Out, uint32_t Max);

#endif
