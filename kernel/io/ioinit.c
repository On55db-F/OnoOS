// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// I/O system start-up: ACPI tables, PCI enumeration, built-in drivers,
// partitions, volume mounting and the boot volume.

#include <onoos/iop.h>
#include <onoos/acpi.h>
#include <onoos/pci.h>
#include <onoos/pe.h>

typedef struct {
    const char *Name;
    PDRIVER_INITIALIZE Entry;
} BUILTIN_DRIVER;

// File systems first, so that they are registered before any volume shows up.
static const BUILTIN_DRIVER BuiltinDrivers[] = {
    { "\\FileSystem\\Fat", FatDriverEntry },
    { "\\Driver\\Ahci",    AhciDriverEntry },
    { "\\Driver\\PciIde",  PciIdeDriverEntry },
    { "\\Driver\\i8042prt", I8042DriverEntry },
};

static void Report(bool Ok, const char *What)
{
    VidSetColor(Ok ? VID_COLOR_OK : VID_COLOR_WARNING, VID_COLOR_BG);
    KdPrint("  [%s] ", Ok ? " OK " : "WARN");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    KdPrint("%s\n", What);
}

static bool IsPartitionDevice(DEVICE_OBJECT *D)
{
    static const char PartMgr[] = "\\Driver\\PartMgr";
    return D->DriverObject && D->DriverObject->DriverName &&
           strlen(D->DriverObject->DriverName) == sizeof(PartMgr) - 1 &&
           IopCompareNoCase(D->DriverObject->DriverName, PartMgr, sizeof(PartMgr) - 1) == 0;
}

static bool IsStorage(DEVICE_OBJECT *D)
{
    return D->Vpb != NULL;
}

// The boot volume is the one whose \ONOOS\SYSTEM\ONOKRNL.EXE has the same
// PE headers as the kernel image in memory.
static bool IsBootVolume(DEVICE_OBJECT *Volume, const LOADER_BLOCK *Lb)
{
    char Path[IO_DEVICE_NAME_MAX + 32];
    RtlFormatString(Path, sizeof(Path), "%s\\ONOOS\\SYSTEM\\ONOKRNL.EXE", Volume->Name);
    IO_FILE *File;
    if (!NT_SUCCESS(IoOpenFile(Path, &File)))
        return false;

    const uint8_t *Image = (const uint8_t *)Lb->KernelVirtualBase;
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)Image;
    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(Image + Dos->PeHeaderOffset);
    uint32_t Headers = Nt->OptionalHeader.SizeOfHeaders;
    if (Headers > 4096)
        Headers = 4096;

    bool Match = false;
    uint8_t *Buf = ExAllocatePoolWithTag(Headers, IOP_TAG);
    uint32_t Got = 0;
    if (Buf && NT_SUCCESS(IoReadFile(File, 0, Buf, Headers, &Got)) && Got == Headers)
        Match = memcmp(Buf, Image, Headers) == 0;
    if (Buf)
        ExFreePoolWithTag(Buf, IOP_TAG);
    IoCloseFile(File);
    return Match;
}

// Reads the whole kernel file and checks that every section's file data
// matches what the loader placed in memory (read-only sections only: data
// sections are modified at run time).
//
// KASLR: the loader moved the kernel and applied its relocations (the
// headers keep the file's ImageBase), so the same fixups are applied to the
// file copy before comparing. Returns false if a fixup is malformed.
static bool RelocateFileCopy(uint8_t *Data, uint64_t Size, const uint8_t *Image, const PE_NT_HEADERS64 *Nt,
                             uint64_t Delta)
{
    if (!Delta)
        return true;
    if (Nt->OptionalHeader.NumberOfRvaAndSizes <= PE_DIR_BASERELOC)
        return false;
    const PE_DATA_DIRECTORY *Dir = &Nt->OptionalHeader.DataDirectory[PE_DIR_BASERELOC];
    if ((uint64_t)Dir->VirtualAddress + Dir->Size > Nt->OptionalHeader.SizeOfImage)
        return false;
    const uint8_t *Block = Image + Dir->VirtualAddress, *End = Block + Dir->Size;
    while (Block + sizeof(PE_BASE_RELOCATION_BLOCK) <= End) {
        const PE_BASE_RELOCATION_BLOCK *Header = (const PE_BASE_RELOCATION_BLOCK *)Block;
        if (Header->BlockSize < sizeof(*Header) || Header->BlockSize > (uint64_t)(End - Block))
            return false;
        const uint16_t *Entry = (const uint16_t *)(Header + 1);
        uint32_t Count = (Header->BlockSize - sizeof(*Header)) / 2;
        for (uint32_t i = 0; i < Count; i++) {
            if (Entry[i] >> 12 == PE_REL_BASED_ABSOLUTE)
                continue;
            if (Entry[i] >> 12 != PE_REL_BASED_DIR64)
                return false;
            uint64_t Rva = (uint64_t)Header->PageRva + (Entry[i] & 0xFFF);
            const PE_SECTION_HEADER *Sec = PeFirstSection((PE_NT_HEADERS64 *)Nt);
            for (unsigned s = 0; s < Nt->FileHeader.NumberOfSections; s++, Sec++) {
                if (Rva < Sec->VirtualAddress || Rva + 8 > (uint64_t)Sec->VirtualAddress + Sec->SizeOfRawData)
                    continue;
                uint64_t Offset = Sec->PointerToRawData + (Rva - Sec->VirtualAddress);
                if (Offset + 8 <= Size) {
                    uint64_t Value;
                    memcpy(&Value, Data + Offset, 8);
                    Value += Delta;
                    memcpy(Data + Offset, &Value, 8);
                }
                break;
            }
        }
        Block += Header->BlockSize;
    }
    return true;
}

static bool VerifyKernelFile(const LOADER_BLOCK *Lb, uint64_t *SizeOut)
{
    void *Data;
    uint64_t Size;
    if (!NT_SUCCESS(IoLoadFile("\\SystemRoot\\SYSTEM\\ONOKRNL.EXE", &Data, &Size)))
        return false;
    *SizeOut = Size;

    const uint8_t *Image = (const uint8_t *)Lb->KernelVirtualBase;
    const PE_DOS_HEADER *Dos = (const PE_DOS_HEADER *)Image;
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + Dos->PeHeaderOffset);
    PE_SECTION_HEADER *Sec = PeFirstSection(Nt);
    bool Ok = RelocateFileCopy(Data, Size, Image, Nt, Lb->KernelVirtualBase - Nt->OptionalHeader.ImageBase);
    unsigned Checked = 0;
    for (unsigned i = 0; i < Nt->FileHeader.NumberOfSections; i++, Sec++) {
        if (Sec->Characteristics & PE_SCN_MEM_WRITE)
            continue;
        uint32_t Len = Sec->SizeOfRawData < Sec->VirtualSize ? Sec->SizeOfRawData : Sec->VirtualSize;
        if ((uint64_t)Sec->PointerToRawData + Len > Size) {
            Ok = false;
            break;
        }
        if (memcmp((const uint8_t *)Data + Sec->PointerToRawData, Image + Sec->VirtualAddress, Len) != 0)
            Ok = false;
        Checked++;
    }
    ExFreePoolWithTag(Data, IO_FILE_TAG);
    return Ok && Checked > 0;
}

// Test hook: prints the first line of a few well-known files when a volume
// has them (used by tools/io-test.sh with generated disk images).
static void PrintTestFiles(DEVICE_OBJECT *Volume)
{
    static const char *const Names[] = {
        "\\ONOTEST.TXT",
        "\\OnoOS test directory\\A long file name, with spaces.txt",
    };
    for (unsigned i = 0; i < ARRAY_SIZE(Names); i++) {
        char Path[IO_DEVICE_NAME_MAX + 96];
        RtlFormatString(Path, sizeof(Path), "%s%s", Volume->Name, Names[i]);
        void *Data;
        uint64_t Size;
        if (!NT_SUCCESS(IoLoadFile(Path, &Data, &Size)))
            continue;
        char Line[80];
        size_t N = 0;
        for (const char *P = Data; N < Size && N + 1 < sizeof(Line) && P[N] != '\n' && P[N] != '\r'; N++)
            Line[N] = (P[N] >= 0x20 && P[N] < 0x7F) ? P[N] : '?';
        Line[N] = 0;
        KdPrint("io: %s (%llu bytes): %s\n", Path, Size, Line);
        ExFreePoolWithTag(Data, IO_FILE_TAG);
    }
    // Encrypted volumes: a write through the XTS layer, checked on the disk
    // image afterwards by tools/fde-test.sh.
    if (IopIsEncryptedVolumeDevice(Volume)) {
        char Path[IO_DEVICE_NAME_MAX + 32];
        RtlFormatString(Path, sizeof(Path), "%s\\ONOWRITE.TXT", Volume->Name);
        IO_FILE *File;
        if (NT_SUCCESS(IoOpenFile(Path, &File))) {
            static const char Text[] = "encrypted write ok\r\n";
            uint32_t Wrote = 0;
            NTSTATUS St = IoWriteFile(File, 0, Text, sizeof(Text) - 1, &Wrote);
            IoCloseFile(File);
            KdPrint("io: %s: write %s\n", Path, NT_SUCCESS(St) && Wrote == sizeof(Text) - 1 ? "ok" : "FAILED");
        }
    }
}

void IoInitSystem(LOADER_BLOCK *Lb)
{
    KdPrint("\nio: starting the I/O system\n");
    IopTakeVolumeKeys(Lb);
    IopInitializeFileLock();
    IopInitializeFileObjects();
    HalAcpiInitialize(Lb);
    HalPciInitialize();

    for (unsigned i = 0; i < ARRAY_SIZE(BuiltinDrivers); i++) {
        NTSTATUS Status = IopStartDriver(BuiltinDrivers[i].Name, BuiltinDrivers[i].Entry, NULL);
        if (!NT_SUCCESS(Status) && Status != STATUS_NO_SUCH_DEVICE)
            KdPrint("io: %s failed to start (0x%08x)\n", BuiltinDrivers[i].Name, (uint32_t)Status);
    }

    // Partitions of every disk and CD found by the storage drivers. The list
    // grows while it is walked; partition devices are skipped. A device with
    // no partition table is mounted as a whole ("superfloppy").
    DEVICE_OBJECT *Whole[32];
    unsigned WholeCount = 0;
    for (DEVICE_OBJECT *D = IoGetNextDevice(NULL); D; D = IoGetNextDevice(D)) {
        if (IsStorage(D) && !IsPartitionDevice(D) && IopScanPartitions(D) == 0 &&
            WholeCount < ARRAY_SIZE(Whole))
            Whole[WholeCount++] = D;
    }

    // Encrypted volumes (keys from the loader): a decrypting device is stacked
    // on each unlocked one; the encrypted device itself is never mounted.
    DEVICE_OBJECT *Encrypted[16];
    unsigned EncryptedCount = 0;
    for (DEVICE_OBJECT *D = IoGetNextDevice(NULL); D; D = IoGetNextDevice(D)) {
        bool Candidate = IsStorage(D) && IsPartitionDevice(D);
        for (unsigned i = 0; i < WholeCount; i++)
            Candidate |= Whole[i] == D;
        if (Candidate && EncryptedCount < ARRAY_SIZE(Encrypted) && IopAttachEncryptedVolume(D))
            Encrypted[EncryptedCount++] = D;
    }
    IopWipeUnusedVolumeKeys();

    unsigned Volumes = 0;
    for (DEVICE_OBJECT *D = IoGetNextDevice(NULL); D; D = IoGetNextDevice(D)) {
        bool Candidate = IsStorage(D) && (IsPartitionDevice(D) || IopIsEncryptedVolumeDevice(D));
        for (unsigned i = 0; i < WholeCount; i++)
            Candidate |= Whole[i] == D;
        for (unsigned i = 0; i < EncryptedCount; i++)
            Candidate &= Encrypted[i] != D;
        if (!Candidate || !NT_SUCCESS(IopMountVolume(D)))
            continue;
        VPB *V = D->Vpb;
        KdPrint("io: %s: %s volume \"%s\", serial %04X-%04X\n", D->Name, V->FileSystemName,
                V->VolumeLabel, V->SerialNumber >> 16, V->SerialNumber & 0xFFFF);
        Volumes++;
        PrintTestFiles(D);
        if (!IoGetBootDevice() && IsBootVolume(D, Lb))
            IopSetBootDevice(D);
    }

    IopConsoleInitialize(Lb->CommandLine);

    KdPrint("I/O self-tests:\n");
    Report(HalAcpiGetMadtInfo() != NULL, "acpi: MADT parsed");
    Report(HalPciGetDevices() != NULL, "pci: bus enumerated");
    Report(Volumes > 0, "storage: at least one FAT volume mounted");
    DEVICE_OBJECT *Boot = IoGetBootDevice();
    if (Boot) {
        KdPrint("io: boot volume is %s\n", Boot->Name);
        uint64_t Size = 0;
        bool Ok = VerifyKernelFile(Lb, &Size);
        Report(Ok, "fs: \\SystemRoot\\SYSTEM\\ONOKRNL.EXE read from disk matches the loaded kernel");
    } else {
        Report(false, "storage: boot volume not found (kernel file not readable)");
    }
    IO_FILE *Missing;
    Report(IoOpenFile("\\SystemRoot\\NO_SUCH.FIL", &Missing) == STATUS_OBJECT_NAME_NOT_FOUND || !Boot,
           "fs: a missing file reports STATUS_OBJECT_NAME_NOT_FOUND");
}
