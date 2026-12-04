// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Port and memory-mapped register access for drivers. The names follow the
// documented WDK accessor names (READ_PORT_UCHAR, READ_REGISTER_ULONG, ...).
// Register pointers must point to uncached device memory.

#ifndef ONOOS_IOACCESS_H
#define ONOOS_IOACCESS_H

#include <stdint.h>

static inline uint8_t READ_PORT_UCHAR(uint16_t Port)
{
    uint8_t V;
    __asm__ volatile("inb %1, %0" : "=a"(V) : "Nd"(Port));
    return V;
}

static inline uint16_t READ_PORT_USHORT(uint16_t Port)
{
    uint16_t V;
    __asm__ volatile("inw %1, %0" : "=a"(V) : "Nd"(Port));
    return V;
}

static inline uint32_t READ_PORT_ULONG(uint16_t Port)
{
    uint32_t V;
    __asm__ volatile("inl %1, %0" : "=a"(V) : "Nd"(Port));
    return V;
}

static inline void WRITE_PORT_UCHAR(uint16_t Port, uint8_t V)
{
    __asm__ volatile("outb %0, %1" : : "a"(V), "Nd"(Port));
}

static inline void WRITE_PORT_USHORT(uint16_t Port, uint16_t V)
{
    __asm__ volatile("outw %0, %1" : : "a"(V), "Nd"(Port));
}

static inline void WRITE_PORT_ULONG(uint16_t Port, uint32_t V)
{
    __asm__ volatile("outl %0, %1" : : "a"(V), "Nd"(Port));
}

static inline uint8_t READ_REGISTER_UCHAR(volatile void *Reg)
{
    return *(volatile uint8_t *)Reg;
}

static inline uint16_t READ_REGISTER_USHORT(volatile void *Reg)
{
    return *(volatile uint16_t *)Reg;
}

static inline uint32_t READ_REGISTER_ULONG(volatile void *Reg)
{
    return *(volatile uint32_t *)Reg;
}

static inline void WRITE_REGISTER_UCHAR(volatile void *Reg, uint8_t V)
{
    *(volatile uint8_t *)Reg = V;
}

static inline void WRITE_REGISTER_USHORT(volatile void *Reg, uint16_t V)
{
    *(volatile uint16_t *)Reg = V;
}

static inline void WRITE_REGISTER_ULONG(volatile void *Reg, uint32_t V)
{
    *(volatile uint32_t *)Reg = V;
}

// Compiler and CPU ordering barrier for descriptor rings shared with a device.
static inline void IoMemoryBarrier(void)
{
    __asm__ volatile("mfence" ::: "memory");
}

#endif
