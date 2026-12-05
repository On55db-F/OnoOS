// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// I/O manager internal definitions, shared with the built-in drivers.

#ifndef ONOOS_IOP_H
#define ONOOS_IOP_H

#include <onoos/io.h>

#define IOP_TAG IO_POOL_TAG('I', 'o', 'M', 'g')

// Creates a driver object and calls its entry point.
NTSTATUS IopStartDriver(const char *Name, PDRIVER_INITIALIZE Entry, DRIVER_OBJECT **Out);

// Next free number for "\\Device\\HarddiskN" or "\\Device\\CdRomN".
uint32_t IopAllocateDiskNumber(bool CdRom);

// Partition manager: creates partition devices for a disk or CD device.
uint32_t IopScanPartitions(DEVICE_OBJECT *Disk);   // returns the partition count

void IopSetBootDevice(DEVICE_OBJECT *Device);

// Encrypted volumes (volcrypt.c, docs/DISK-ENCRYPTION.md).
void IopTakeVolumeKeys(LOADER_BLOCK *Lb);
bool IopAttachEncryptedVolume(DEVICE_OBJECT *Device);
bool IopIsEncryptedVolumeDevice(DEVICE_OBJECT *Device);
void IopWipeUnusedVolumeKeys(void);

// Mounts the file system on a storage device if not already done.
NTSTATUS IopMountVolume(DEVICE_OBJECT *RealDevice);
void IopInitializeFileLock(void);
void IopInitializeFileObjects(void);

// Console (console.c).
void IopConsoleInitialize(const char *CommandLine);
// Called by keyboard drivers (at <= DISPATCH_LEVEL) when input arrives.
void IopNotifyConsoleInput(void);

// Case-insensitive ASCII helpers.
int IopCompareNoCase(const char *A, const char *B, size_t Count);
char IopUpper(char C);

// Built-in drivers (drivers/).
NTSTATUS FatDriverEntry(DRIVER_OBJECT *Driver);
NTSTATUS AhciDriverEntry(DRIVER_OBJECT *Driver);
NTSTATUS PciIdeDriverEntry(DRIVER_OBJECT *Driver);
NTSTATUS I8042DriverEntry(DRIVER_OBJECT *Driver);

// Busy-wait for drivers (KeStallExecutionProcessor).
void IopStall(uint32_t Microseconds);

#endif
