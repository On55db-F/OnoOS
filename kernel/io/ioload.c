// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Loading driver images (.sys) from \SystemRoot\SYSTEM\DRIVERS. Every image
// goes through code integrity in MmLoadSystemImage: an unsigned or tampered
// driver is refused before any of its code is mapped executable.

#include <onoos/iop.h>
#include <onoos/ldr.h>

NTSTATUS IoLoadDriver(const char *ImagePath, const char *DriverName, DRIVER_OBJECT **Driver)
{
    if (Driver)
        *Driver = NULL;
    LDR_MODULE *Module;
    NTSTATUS Status = MmLoadSystemImage(ImagePath, &Module);
    if (!NT_SUCCESS(Status))
        return Status;
    DRIVER_OBJECT *D = NULL;
    Status = IopStartDriver(DriverName, (PDRIVER_INITIALIZE)Module->EntryPoint, &D);
    if (!NT_SUCCESS(Status) && !D) {
        KdPrint("io: %s: DriverEntry failed (0x%08x), unloading\n", DriverName, (uint32_t)Status);
        MmUnloadSystemImage(Module);
        return Status;
    }
    if (Driver)
        *Driver = D;
    return Status;
}

// Drivers loaded at boot, after the built-in ones. A missing file is
// skipped; a present but refused one is reported.
static const struct {
    const char *Path;
    const char *Name;
} BootDrivers[] = {
    { "\\SystemRoot\\SYSTEM\\DRIVERS\\ONOTEST.SYS", "\\Driver\\OnoTest" },
};

void IoLoadBootDrivers(void)
{
    for (unsigned i = 0; i < ARRAY_SIZE(BootDrivers); i++) {
        IO_FILE *Probe;
        if (!NT_SUCCESS(IoOpenFile(BootDrivers[i].Path, &Probe)))
            continue;
        IoCloseFile(Probe);
        NTSTATUS Status = IoLoadDriver(BootDrivers[i].Path, BootDrivers[i].Name, NULL);
        if (!NT_SUCCESS(Status))
            KdPrint("io: %s not loaded (0x%08x)\n", BootDrivers[i].Path, (uint32_t)Status);
    }
}
