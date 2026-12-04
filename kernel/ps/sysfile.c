// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Access to system files (\SystemRoot\SYSTEM\*) during process creation.
// They are read from the boot volume through the I/O manager (IoLoadFile).
// If that fails (no supported storage controller, for example), the copies
// the UEFI loader preloaded (LOADER_BLOCK.BootFiles) are used instead.

#include <onoos/ps.h>
#include <onoos/io.h>
#include <onoos/mm.h>

static const LB_BOOT_FILE *PspBootFiles;
static uint32_t PspBootFileCount;

void PspInitializeSystemFiles(LOADER_BLOCK *Lb)
{
    if (Lb->BootFiles && Lb->BootFileCount <= LB_MAX_BOOT_FILES) {
        PspBootFiles = MmPhysToVirt(Lb->BootFiles);
        PspBootFileCount = Lb->BootFileCount;
    }
    for (uint32_t i = 0; i < PspBootFileCount; i++)
        KdPrint("ps: boot file %s (%llu bytes)\n", PspBootFiles[i].Name, PspBootFiles[i].Size);
}

static char Upper(char Ch)
{
    return (Ch >= 'a' && Ch <= 'z') ? (char)(Ch - 'a' + 'A') : Ch;
}

bool PspNamesEqual(const char *A, const char *B)
{
    for (; *A && *B; A++, B++)
        if (Upper(*A) != Upper(*B))
            return false;
    return *A == *B;
}

static bool IsBootFile(const void *Data)
{
    for (uint32_t i = 0; i < PspBootFileCount; i++)
        if (Data == MmPhysToVirt(PspBootFiles[i].PhysicalBase))
            return true;
    return false;
}

// Returns a read-only copy of a system file; release it with
// PspReleaseSystemFile. Callers are serialised (IoLoadFile is not
// thread-safe yet).
NTSTATUS PspReadSystemFile(const char *Name, const void **Data, uint64_t *Size)
{
    char Path[96];
    RtlFormatString(Path, sizeof(Path), "\\SystemRoot\\SYSTEM\\%s", Name);
    void *Buffer;
    NTSTATUS Status = IoLoadFile(Path, &Buffer, Size);
    if (NT_SUCCESS(Status)) {
        *Data = Buffer;
        return STATUS_SUCCESS;
    }

    for (uint32_t i = 0; i < PspBootFileCount; i++) {
        if (PspNamesEqual(PspBootFiles[i].Name, Name)) {
            KdPrint("ps: %s: not readable from disk (0x%08x), using the copy preloaded at boot\n", Name,
                    (unsigned)Status);
            *Data = MmPhysToVirt(PspBootFiles[i].PhysicalBase);
            *Size = PspBootFiles[i].Size;
            return STATUS_SUCCESS;
        }
    }
    return Status;
}

// Returns a new image section for a system file. Image sections are cached
// by path in the memory manager, so every process shares the pages of, for
// example, NTDLL.DLL. The file is read from the boot volume, or from the
// copy the loader preloaded when the volume cannot be read.
NTSTATUS PsOpenSystemImageSection(const char *Name, SECTION **Section)
{
    char Path[96];
    RtlFormatString(Path, sizeof(Path), "\\SystemRoot\\SYSTEM\\%s", Name);
    if (NT_SUCCESS(MmLookupImageSection(Path, Section)))
        return STATUS_SUCCESS;

    IO_FILE *File;
    NTSTATUS Status = IoOpenFile(Path, &File);
    if (NT_SUCCESS(Status)) {
        Status = MmCreateImageSection(Path, File, NULL, 0, Section);
        if (!NT_SUCCESS(Status))
            IoCloseFile(File);
        return Status;
    }
    for (uint32_t i = 0; i < PspBootFileCount; i++) {
        if (PspNamesEqual(PspBootFiles[i].Name, Name)) {
            KdPrint("ps: %s: not readable from disk (0x%08x), using the copy preloaded at boot\n", Name,
                    (unsigned)Status);
            return MmCreateImageSection(Path, NULL, MmPhysToVirt(PspBootFiles[i].PhysicalBase),
                                        PspBootFiles[i].Size, Section);
        }
    }
    return Status;
}

void PspReleaseSystemFile(const void *Data)
{
    if (!IsBootFile(Data))
        ExFreePoolWithTag((void *)Data, IO_FILE_TAG);
}
