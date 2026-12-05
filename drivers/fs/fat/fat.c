// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// FAT12 / FAT16 / FAT32 file system driver with long file names. Files are
// written in place only: a write must stay inside the file's current size,
// so no cluster is allocated and no directory entry changes.
// Written from Microsoft's public "FAT: General Overview of On-Disk Format"
// specification (boot sector and BPB, FAT type determination by cluster
// count, cluster chains, directory entries, long name entries and their
// checksum).
//
// The driver registers a control device; the I/O manager sends it
// IRP_MN_MOUNT_VOLUME for each storage device, and it creates one volume
// device per FAT volume found. Volume devices handle IRP_MJ_CREATE, READ,
// WRITE, QUERY_INFORMATION and CLOSE. Callers serialise requests (the I/O
// manager's file lock).

#include <onoos/iop.h>

#define FAT_TAG IO_POOL_TAG('F', 'a', 't', ' ')
#define FAT_VOLUME_MAGIC 0x564C4F56u   // "VOLV"

#define ATTR_READ_ONLY 0x01
#define ATTR_HIDDEN    0x02
#define ATTR_SYSTEM    0x04
#define ATTR_VOLUME_ID 0x08
#define ATTR_DIRECTORY 0x10
#define ATTR_LONG_NAME 0x0F

#define CACHE_BLOCK   4096
#define CACHE_ENTRIES 32

typedef enum { Fat12, Fat16, Fat32 } FAT_TYPE;

typedef struct {
    uint64_t Offset;          // byte offset of the block in the volume, ~0 = empty
    uint32_t Length;          // valid bytes
    uint32_t LastUse;
    uint8_t *Data;
} FAT_CACHE_BLOCK;

typedef struct {
    uint32_t Magic;
    DEVICE_OBJECT *Device;    // the disk, partition or CD device holding the volume
    FAT_TYPE Type;
    uint32_t BytesPerSector;
    uint32_t ClusterSize;
    uint32_t ClusterCount;    // data clusters, numbered 2 .. ClusterCount + 1
    uint32_t RootCluster;     // FAT32
    uint64_t FatOffset;       // bytes
    uint64_t RootOffset;      // FAT12/16 fixed root directory
    uint32_t RootBytes;
    uint64_t DataOffset;
    uint64_t VolumeBytes;
    uint32_t CacheClock;
    FAT_CACHE_BLOCK Cache[CACHE_ENTRIES];
} FAT_VOLUME;

typedef struct {
    uint32_t FirstCluster;    // 0 = FAT12/16 root directory (or empty file)
    uint32_t Size;            // files only
    uint8_t  Attributes;
    bool     Directory;
    bool     FixedRoot;
    // Last position looked up, to make sequential reads linear.
    uint32_t HintIndex;       // cluster index in the chain
    uint32_t HintCluster;
    // Files: every cluster of the chain, built on the first seek backwards
    // (random access, e.g. the page file, would otherwise walk the chain).
    uint32_t *Map;
    uint32_t MapCount;
    bool MapFailed;
} FAT_FCB;

static DEVICE_OBJECT *FatControlDevice;
static uint32_t VolumeCounter;

static NTSTATUS Complete(IRP *Irp, NTSTATUS Status, uint64_t Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static uint16_t Le16(const uint8_t *P) { return (uint16_t)(P[0] | (P[1] << 8)); }
static uint32_t Le32(const uint8_t *P) { return P[0] | (P[1] << 8) | (P[2] << 16) | ((uint32_t)P[3] << 24); }

// ---------------------------------------------------------------------------
// Block cache (FAT and directories)
// ---------------------------------------------------------------------------

static NTSTATUS CacheGet(FAT_VOLUME *V, uint64_t Offset, const uint8_t **Data, uint32_t *Valid)
{
    uint64_t Block = ALIGN_DOWN(Offset, CACHE_BLOCK);
    FAT_CACHE_BLOCK *Victim = &V->Cache[0];
    for (unsigned i = 0; i < CACHE_ENTRIES; i++) {
        FAT_CACHE_BLOCK *C = &V->Cache[i];
        if (C->Data && C->Offset == Block) {
            C->LastUse = ++V->CacheClock;
            *Data = C->Data + (Offset - Block);
            *Valid = C->Length - (uint32_t)(Offset - Block);
            return STATUS_SUCCESS;
        }
        if (!C->Data || C->LastUse < Victim->LastUse)
            Victim = C;
    }
    if (Block >= V->VolumeBytes)
        return STATUS_END_OF_FILE;
    if (!Victim->Data) {
        Victim->Data = ExAllocatePoolWithTag(CACHE_BLOCK, FAT_TAG);
        if (!Victim->Data)
            return STATUS_INSUFFICIENT_RESOURCES;
    }
    uint32_t Len = V->VolumeBytes - Block < CACHE_BLOCK ? (uint32_t)(V->VolumeBytes - Block) : CACHE_BLOCK;
    NTSTATUS Status = IoReadDeviceBytes(V->Device, Block, Victim->Data, Len);
    if (!NT_SUCCESS(Status)) {
        Victim->Offset = ~0ULL;
        return Status;
    }
    Victim->Offset = Block;
    Victim->Length = Len;
    Victim->LastUse = ++V->CacheClock;
    *Data = Victim->Data + (Offset - Block);
    *Valid = Len - (uint32_t)(Offset - Block);
    return STATUS_SUCCESS;
}

static NTSTATUS CacheRead(FAT_VOLUME *V, uint64_t Offset, void *Buffer, uint32_t Length)
{
    uint8_t *Out = Buffer;
    while (Length) {
        const uint8_t *Data;
        uint32_t Valid;
        NTSTATUS Status = CacheGet(V, Offset, &Data, &Valid);
        if (!NT_SUCCESS(Status))
            return Status;
        if (Valid == 0)
            return STATUS_END_OF_FILE;
        uint32_t Take = Valid < Length ? Valid : Length;
        memcpy(Out, Data, Take);
        Out += Take;
        Offset += Take;
        Length -= Take;
    }
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// FAT
// ---------------------------------------------------------------------------

static bool IsEndOfChain(FAT_VOLUME *V, uint32_t Cluster)
{
    switch (V->Type) {
    case Fat12: return Cluster >= 0xFF8;
    case Fat16: return Cluster >= 0xFFF8;
    default:    return Cluster >= 0x0FFFFFF8;
    }
}

static bool IsValidCluster(FAT_VOLUME *V, uint32_t Cluster)
{
    return Cluster >= 2 && Cluster < V->ClusterCount + 2;
}

static NTSTATUS NextCluster(FAT_VOLUME *V, uint32_t Cluster, uint32_t *Next)
{
    uint8_t B[4] = { 0 };
    NTSTATUS Status;
    switch (V->Type) {
    case Fat12:
        Status = CacheRead(V, V->FatOffset + Cluster + Cluster / 2, B, 2);
        *Next = (Cluster & 1) ? (Le16(B) >> 4) : (Le16(B) & 0xFFF);
        break;
    case Fat16:
        Status = CacheRead(V, V->FatOffset + (uint64_t)Cluster * 2, B, 2);
        *Next = Le16(B);
        break;
    default:
        Status = CacheRead(V, V->FatOffset + (uint64_t)Cluster * 4, B, 4);
        *Next = Le32(B) & 0x0FFFFFFF;
        break;
    }
    return Status;
}

static uint64_t ClusterOffset(FAT_VOLUME *V, uint32_t Cluster)
{
    return V->DataOffset + (uint64_t)(Cluster - 2) * V->ClusterSize;
}

// Finds the Index-th cluster of the chain (0 = first). STATUS_END_OF_FILE
// when the chain is shorter.
#define FAT_MAP_MAX (1u << 20)      // clusters (4 MiB of map)

static void BuildClusterMap(FAT_VOLUME *V, FAT_FCB *F)
{
    uint32_t Count = (uint32_t)(((uint64_t)F->Size + V->ClusterSize - 1) / V->ClusterSize);
    F->MapFailed = true;
    if (!Count || Count > FAT_MAP_MAX)
        return;
    uint32_t *Map = ExAllocatePoolWithTag((size_t)Count * sizeof(uint32_t), FAT_TAG);
    if (!Map)
        return;
    uint32_t C = F->FirstCluster;
    for (uint32_t i = 0; i < Count; i++) {
        if (!IsValidCluster(V, C)) {
            ExFreePoolWithTag(Map, FAT_TAG);
            return;
        }
        Map[i] = C;
        if (i + 1 < Count) {
            uint32_t Next;
            if (!NT_SUCCESS(NextCluster(V, C, &Next)) || IsEndOfChain(V, Next)) {
                ExFreePoolWithTag(Map, FAT_TAG);
                return;
            }
            C = Next;
        }
    }
    F->Map = Map;
    F->MapCount = Count;
    F->MapFailed = false;
}

static NTSTATUS SeekCluster(FAT_VOLUME *V, FAT_FCB *F, uint32_t Index, uint32_t *Cluster)
{
    if (!F->Directory && !F->Map && !F->MapFailed && F->HintCluster && Index < F->HintIndex)
        BuildClusterMap(V, F);
    if (F->Map && Index < F->MapCount) {
        F->HintIndex = Index;
        F->HintCluster = F->Map[Index];
        *Cluster = F->Map[Index];
        return STATUS_SUCCESS;
    }
    uint32_t C = F->FirstCluster, I = 0;
    if (F->HintCluster && F->HintIndex <= Index) {
        C = F->HintCluster;
        I = F->HintIndex;
    }
    while (I < Index) {
        if (!IsValidCluster(V, C))
            return STATUS_FILE_CORRUPT_ERROR;
        uint32_t Next;
        NTSTATUS Status = NextCluster(V, C, &Next);
        if (!NT_SUCCESS(Status))
            return Status;
        if (IsEndOfChain(V, Next))
            return STATUS_END_OF_FILE;
        C = Next;
        I++;
    }
    if (!IsValidCluster(V, C))
        return STATUS_FILE_CORRUPT_ERROR;
    F->HintIndex = I;
    F->HintCluster = C;
    *Cluster = C;
    return STATUS_SUCCESS;
}

// Reads file or directory data. Directories have no size: their data ends
// with the cluster chain (or the fixed root area).
static NTSTATUS ReadData(FAT_VOLUME *V, FAT_FCB *F, uint64_t Offset, void *Buffer, uint32_t Length,
                         uint32_t *Got, bool ThroughCache)
{
    *Got = 0;
    uint8_t *Out = Buffer;

    if (F->FixedRoot) {
        if (Offset >= V->RootBytes)
            return STATUS_END_OF_FILE;
        if (Length > V->RootBytes - Offset)
            Length = (uint32_t)(V->RootBytes - Offset);
        NTSTATUS Status = CacheRead(V, V->RootOffset + Offset, Buffer, Length);
        if (NT_SUCCESS(Status))
            *Got = Length;
        return Status;
    }

    if (!F->Directory) {
        if (Offset >= F->Size)
            return STATUS_END_OF_FILE;
        if (Length > F->Size - Offset)
            Length = (uint32_t)(F->Size - Offset);
    }
    if (F->FirstCluster == 0)
        return STATUS_END_OF_FILE;

    while (Length) {
        uint32_t Index = (uint32_t)(Offset / V->ClusterSize);
        uint32_t Within = (uint32_t)(Offset % V->ClusterSize);
        uint32_t Cluster;
        NTSTATUS Status = SeekCluster(V, F, Index, &Cluster);
        if (Status == STATUS_END_OF_FILE && *Got)
            return F->Directory ? STATUS_SUCCESS : STATUS_FILE_CORRUPT_ERROR;
        if (!NT_SUCCESS(Status))
            return Status;

        // Extend over physically contiguous clusters to read in one go.
        uint32_t Span = V->ClusterSize - Within;
        uint32_t Last = Cluster;
        while (Span < Length) {
            uint32_t Next;
            if (!NT_SUCCESS(NextCluster(V, Last, &Next)) || Next != Last + 1 || !IsValidCluster(V, Next))
                break;
            Last = Next;
            Span += V->ClusterSize;
            F->HintIndex++;
            F->HintCluster = Last;
        }
        uint32_t Take = Span < Length ? Span : Length;
        uint64_t Where = ClusterOffset(V, Cluster) + Within;
        Status = ThroughCache ? CacheRead(V, Where, Out, Take) : IoReadDeviceBytes(V->Device, Where, Out, Take);
        if (!NT_SUCCESS(Status))
            return Status;
        Out += Take;
        Offset += Take;
        Length -= Take;
        *Got += Take;
    }
    return STATUS_SUCCESS;
}

// Drops the cached blocks that overlap [Offset, Offset + Length) after a
// data write (a block can hold directory clusters next to file clusters).
static void CacheInvalidate(FAT_VOLUME *V, uint64_t Offset, uint32_t Length)
{
    for (unsigned i = 0; i < CACHE_ENTRIES; i++) {
        FAT_CACHE_BLOCK *C = &V->Cache[i];
        if (C->Data && C->Offset != ~0ULL && C->Offset < Offset + Length && Offset < C->Offset + C->Length)
            C->Offset = ~0ULL;
    }
}

// Writes file data in place, inside the file's size and cluster chain.
static NTSTATUS WriteData(FAT_VOLUME *V, FAT_FCB *F, uint64_t Offset, const void *Buffer, uint32_t Length,
                          uint32_t *Done)
{
    *Done = 0;
    const uint8_t *In = Buffer;
    if (Offset > F->Size || Length > F->Size - Offset)
        return STATUS_END_OF_FILE;      // growing files is not supported yet
    while (Length) {
        uint32_t Index = (uint32_t)(Offset / V->ClusterSize);
        uint32_t Within = (uint32_t)(Offset % V->ClusterSize);
        uint32_t Cluster;
        NTSTATUS Status = SeekCluster(V, F, Index, &Cluster);
        if (Status == STATUS_END_OF_FILE)
            return STATUS_FILE_CORRUPT_ERROR;   // chain shorter than the size
        if (!NT_SUCCESS(Status))
            return Status;
        uint32_t Take = V->ClusterSize - Within;
        if (Take > Length)
            Take = Length;
        uint64_t Where = ClusterOffset(V, Cluster) + Within;
        Status = IoWriteDeviceBytes(V->Device, Where, In, Take);
        CacheInvalidate(V, Where, Take);
        if (!NT_SUCCESS(Status))
            return Status;
        In += Take;
        Offset += Take;
        Length -= Take;
        *Done += Take;
    }
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Directories
// ---------------------------------------------------------------------------

static uint8_t ShortNameChecksum(const uint8_t Name[11])
{
    uint8_t Sum = 0;
    for (int i = 0; i < 11; i++)
        Sum = (uint8_t)(((Sum & 1) << 7) + (Sum >> 1) + Name[i]);
    return Sum;
}

// "NAME    EXT" -> "NAME.EXT"
static void ShortNameToString(const uint8_t *Raw, char Out[13])
{
    int N = 0;
    for (int i = 0; i < 8 && Raw[i] != ' '; i++)
        Out[N++] = (char)(i == 0 && Raw[0] == 0x05 ? 0xE5 : Raw[i]);
    if (Raw[8] != ' ') {
        Out[N++] = '.';
        for (int i = 8; i < 11 && Raw[i] != ' '; i++)
            Out[N++] = (char)Raw[i];
    }
    Out[N] = 0;
}

static bool NameEquals(const char *A, size_t ALen, const char *B)
{
    size_t BLen = strlen(B);
    return ALen == BLen && IopCompareNoCase(A, B, ALen) == 0;
}

// Looks for Name (Length bytes, no separators) in directory Dir.
static NTSTATUS FindInDirectory(FAT_VOLUME *V, FAT_FCB *Dir, const char *Name, size_t Length, FAT_FCB *Out)
{
    char LongName[256];
    uint8_t LongChecksum = 0;
    int LongExpect = -1;       // next expected sequence number, -1 = none

    for (uint64_t Off = 0;; Off += 32) {
        uint8_t E[32];
        uint32_t Got;
        NTSTATUS Status = ReadData(V, Dir, Off, E, 32, &Got, true);
        if (Status == STATUS_END_OF_FILE || (NT_SUCCESS(Status) && Got < 32))
            return STATUS_OBJECT_NAME_NOT_FOUND;
        if (!NT_SUCCESS(Status))
            return Status;
        if (E[0] == 0x00)
            return STATUS_OBJECT_NAME_NOT_FOUND;   // end of directory
        if (E[0] == 0xE5) {
            LongExpect = -1;
            continue;
        }

        if ((E[11] & 0x3F) == ATTR_LONG_NAME) {
            uint8_t Ord = E[0] & 0x3F;
            if (E[0] & 0x40) {                     // last (first stored) entry
                if (Ord == 0 || Ord > 20) {
                    LongExpect = -1;
                    continue;
                }
                memset(LongName, 0, sizeof(LongName));
                LongChecksum = E[13];
                LongExpect = Ord;
            }
            if (LongExpect != Ord || E[13] != LongChecksum) {
                LongExpect = -1;
                continue;
            }
            static const uint8_t Pos[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
            for (int i = 0; i < 13; i++) {
                uint16_t Ch = Le16(E + Pos[i]);
                unsigned Idx = (Ord - 1) * 13 + i;
                if (Idx >= sizeof(LongName) - 1)
                    break;
                if (Ch == 0 || Ch == 0xFFFF)
                    continue;
                LongName[Idx] = Ch < 0x80 ? (char)Ch : '?';
            }
            LongExpect = Ord - 1;
            continue;
        }

        bool HaveLong = LongExpect == 0 && ShortNameChecksum(E) == LongChecksum;
        LongExpect = -1;
        if (E[11] & ATTR_VOLUME_ID)
            continue;

        char Short[13];
        ShortNameToString(E, Short);
        if (!NameEquals(Name, Length, Short) && !(HaveLong && NameEquals(Name, Length, LongName)))
            continue;

        memset(Out, 0, sizeof(*Out));
        Out->Attributes = E[11];
        Out->Directory = E[11] & ATTR_DIRECTORY;
        Out->FirstCluster = ((uint32_t)Le16(E + 20) << 16) | Le16(E + 26);
        if (V->Type != Fat32)
            Out->FirstCluster &= 0xFFFF;
        Out->Size = Out->Directory ? 0 : Le32(E + 28);
        if (Out->Directory && Out->FirstCluster == 0) {
            // ".." pointing at the root.
            Out->FixedRoot = V->Type != Fat32;
            Out->FirstCluster = V->Type == Fat32 ? V->RootCluster : 0;
        }
        if (Out->FirstCluster && !IsValidCluster(V, Out->FirstCluster))
            return STATUS_FILE_CORRUPT_ERROR;
        return STATUS_SUCCESS;
    }
}

static void RootFcb(FAT_VOLUME *V, FAT_FCB *F)
{
    memset(F, 0, sizeof(*F));
    F->Directory = true;
    F->Attributes = ATTR_DIRECTORY;
    if (V->Type == Fat32)
        F->FirstCluster = V->RootCluster;
    else
        F->FixedRoot = true;
}

static NTSTATUS Lookup(FAT_VOLUME *V, const char *Path, FAT_FCB *Out)
{
    FAT_FCB Cur;
    RootFcb(V, &Cur);
    const char *P = Path;
    while (*P) {
        while (*P == '\\')
            P++;
        if (!*P)
            break;
        const char *End = P;
        while (*End && *End != '\\')
            End++;
        if (!Cur.Directory)
            return STATUS_OBJECT_PATH_NOT_FOUND;
        if (End - P > 255)
            return STATUS_OBJECT_NAME_INVALID;
        FAT_FCB Next;
        NTSTATUS Status = FindInDirectory(V, &Cur, P, (size_t)(End - P), &Next);
        if (Status == STATUS_OBJECT_NAME_NOT_FOUND && *End)
            return STATUS_OBJECT_PATH_NOT_FOUND;
        if (!NT_SUCCESS(Status))
            return Status;
        Cur = Next;
        P = End;
    }
    *Out = Cur;
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Mount
// ---------------------------------------------------------------------------

static NTSTATUS Mount(DEVICE_OBJECT *Real, VPB *Vpb)
{
    uint64_t DeviceBytes = IoGetDeviceLength(Real);
    if (DeviceBytes < 512)
        return STATUS_UNRECOGNIZED_VOLUME;

    uint8_t Bs[512];
    NTSTATUS Status = IoReadDeviceBytes(Real, 0, Bs, sizeof(Bs));
    if (!NT_SUCCESS(Status))
        return STATUS_UNRECOGNIZED_VOLUME;

    uint32_t Bps = Le16(Bs + 11);
    uint32_t Spc = Bs[13];
    uint32_t Rsvd = Le16(Bs + 14);
    uint32_t NumFats = Bs[16];
    uint32_t RootEnt = Le16(Bs + 17);
    uint32_t Tot = Le16(Bs + 19) ? Le16(Bs + 19) : Le32(Bs + 32);
    uint32_t FatSz = Le16(Bs + 22) ? Le16(Bs + 22) : Le32(Bs + 36);

    bool Jump = Bs[0] == 0xEB || Bs[0] == 0xE9;
    bool PowerOfTwo = Bps && !(Bps & (Bps - 1)) && Spc && !(Spc & (Spc - 1));
    if (!Jump || Bs[510] != 0x55 || Bs[511] != 0xAA || !PowerOfTwo || Bps < 512 || Bps > 4096 ||
        Rsvd == 0 || NumFats == 0 || FatSz == 0 || Tot == 0 || Bps * Spc > 65536)
        return STATUS_UNRECOGNIZED_VOLUME;

    uint32_t RootSectors = (RootEnt * 32 + Bps - 1) / Bps;
    uint64_t Meta = (uint64_t)Rsvd + (uint64_t)NumFats * FatSz + RootSectors;
    if (Meta >= Tot)
        return STATUS_UNRECOGNIZED_VOLUME;
    uint32_t Clusters = (uint32_t)((Tot - Meta) / Spc);
    FAT_TYPE Type = Clusters < 4085 ? Fat12 : Clusters < 65525 ? Fat16 : Fat32;
    if ((Type == Fat32) != (RootEnt == 0))
        return STATUS_UNRECOGNIZED_VOLUME;
    if ((uint64_t)Tot * Bps > DeviceBytes) {
        KdPrint("fat: %s: volume (%llu bytes) is larger than its device (%llu bytes)\n", Real->Name,
                (uint64_t)Tot * Bps, DeviceBytes);
        return STATUS_UNRECOGNIZED_VOLUME;
    }

    DEVICE_OBJECT *VolDev;
    char Name[IO_DEVICE_NAME_MAX];
    RtlFormatString(Name, sizeof(Name), "\\Device\\FatVolume%u", VolumeCounter++);
    Status = IoCreateDevice(FatControlDevice->DriverObject, sizeof(FAT_VOLUME), Name,
                            FILE_DEVICE_DISK_FILE_SYSTEM, 0, &VolDev);
    if (!NT_SUCCESS(Status))
        return Status;

    FAT_VOLUME *V = VolDev->DeviceExtension;
    V->Magic = FAT_VOLUME_MAGIC;
    V->Device = Real;
    V->Type = Type;
    V->BytesPerSector = Bps;
    V->ClusterSize = Bps * Spc;
    V->ClusterCount = Clusters;
    V->FatOffset = (uint64_t)Rsvd * Bps;
    V->RootOffset = ((uint64_t)Rsvd + (uint64_t)NumFats * FatSz) * Bps;
    V->RootBytes = RootSectors * Bps;
    V->DataOffset = Meta * Bps;
    V->VolumeBytes = (uint64_t)Tot * Bps;
    for (unsigned i = 0; i < CACHE_ENTRIES; i++)
        V->Cache[i].Offset = ~0ULL;

    // FAT32 extended BPB at 64, FAT12/16 at 36.
    const uint8_t *Ext = Type == Fat32 ? Bs + 64 : Bs + 36;
    if (Type == Fat32) {
        V->RootCluster = Le32(Bs + 44);
        if (!IsValidCluster(V, V->RootCluster))
            V->RootCluster = 2;
    }
    if (Ext[2] == 0x29) {
        Vpb->SerialNumber = Le32(Ext + 3);
        int N = 11;
        memcpy(Vpb->VolumeLabel, Ext + 7, 11);
        while (N && Vpb->VolumeLabel[N - 1] == ' ')
            N--;
        Vpb->VolumeLabel[N] = 0;
    }
    Vpb->FileSystemName = Type == Fat12 ? "FAT12" : Type == Fat16 ? "FAT16" : "FAT32";
    Vpb->DeviceObject = VolDev;
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

static FAT_VOLUME *VolumeOf(DEVICE_OBJECT *Device)
{
    FAT_VOLUME *V = Device->DeviceExtension;
    return (V && V->Magic == FAT_VOLUME_MAGIC) ? V : NULL;
}

static NTSTATUS FatFileSystemControl(DEVICE_OBJECT *Device, IRP *Irp)
{
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    if (Device != FatControlDevice || Sp->MinorFunction != IRP_MN_MOUNT_VOLUME)
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    return Complete(Irp, Mount(Sp->Parameters.MountVolume.DeviceObject, Sp->Parameters.MountVolume.Vpb), 0);
}

static NTSTATUS FatCreate(DEVICE_OBJECT *Device, IRP *Irp)
{
    FAT_VOLUME *V = VolumeOf(Device);
    FILE_OBJECT *File = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    if (!V || !File)
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    FAT_FCB *Fcb = ExAllocatePoolWithTag(sizeof(*Fcb), FAT_TAG);
    if (!Fcb)
        return Complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    NTSTATUS Status = Lookup(V, File->FileName, Fcb);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(Fcb, FAT_TAG);
        return Complete(Irp, Status, 0);
    }
    File->FsContext = Fcb;
    return Complete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS FatRead(DEVICE_OBJECT *Device, IRP *Irp)
{
    FAT_VOLUME *V = VolumeOf(Device);
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    FAT_FCB *Fcb = Sp->FileObject ? Sp->FileObject->FsContext : NULL;
    if (!V || !Fcb)
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (Fcb->Directory)
        return Complete(Irp, STATUS_FILE_IS_A_DIRECTORY, 0);
    uint32_t Got = 0;
    NTSTATUS Status = ReadData(V, Fcb, Sp->Parameters.Read.ByteOffset, Irp->UserBuffer,
                               Sp->Parameters.Read.Length, &Got, false);
    return Complete(Irp, Status, Got);
}

static NTSTATUS FatWrite(DEVICE_OBJECT *Device, IRP *Irp)
{
    FAT_VOLUME *V = VolumeOf(Device);
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    FAT_FCB *Fcb = Sp->FileObject ? Sp->FileObject->FsContext : NULL;
    if (!V || !Fcb)
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (Fcb->Directory)
        return Complete(Irp, STATUS_FILE_IS_A_DIRECTORY, 0);
    if (Fcb->Attributes & ATTR_READ_ONLY)
        return Complete(Irp, STATUS_ACCESS_DENIED, 0);
    uint32_t Done = 0;
    NTSTATUS Status = WriteData(V, Fcb, Sp->Parameters.Write.ByteOffset, Irp->UserBuffer,
                                Sp->Parameters.Write.Length, &Done);
    return Complete(Irp, Status, Done);
}

static NTSTATUS FatQueryInformation(DEVICE_OBJECT *Device, IRP *Irp)
{
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    FAT_FCB *Fcb = Sp->FileObject ? Sp->FileObject->FsContext : NULL;
    FAT_VOLUME *V = VolumeOf(Device);
    if (!V || !Fcb)
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (Sp->Parameters.QueryFile.FileInformationClass == FileBasicInformation) {
        if (Sp->Parameters.QueryFile.Length < sizeof(FILE_BASIC_INFORMATION))
            return Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        FILE_BASIC_INFORMATION *Basic = Irp->SystemBuffer;
        memset(Basic, 0, sizeof(*Basic));       // times are not decoded yet
        Basic->FileAttributes = Fcb->Attributes & (ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_DIRECTORY | 0x20);
        if (!Basic->FileAttributes)
            Basic->FileAttributes = FILE_ATTRIBUTE_NORMAL;
        return Complete(Irp, STATUS_SUCCESS, sizeof(*Basic));
    }
    if (Sp->Parameters.QueryFile.FileInformationClass != FileStandardInformation)
        return Complete(Irp, STATUS_NOT_SUPPORTED, 0);
    if (Sp->Parameters.QueryFile.Length < sizeof(FILE_STANDARD_INFORMATION))
        return Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    FILE_STANDARD_INFORMATION *Info = Irp->SystemBuffer;
    Info->EndOfFile = Fcb->Size;
    Info->AllocationSize = (int64_t)ALIGN_UP((uint64_t)Fcb->Size, V->ClusterSize);
    Info->NumberOfLinks = 1;
    Info->DeletePending = false;
    Info->Directory = Fcb->Directory;
    return Complete(Irp, STATUS_SUCCESS, sizeof(*Info));
}

static NTSTATUS FatClose(DEVICE_OBJECT *Device, IRP *Irp)
{
    FILE_OBJECT *File = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    if (File && File->FsContext) {
        FAT_FCB *Fcb = File->FsContext;
        if (Fcb->Map)
            ExFreePoolWithTag(Fcb->Map, FAT_TAG);
        ExFreePoolWithTag(File->FsContext, FAT_TAG);
        File->FsContext = NULL;
    }
    return Complete(Irp, STATUS_SUCCESS, 0);
}

NTSTATUS FatDriverEntry(DRIVER_OBJECT *Driver)
{
    Driver->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL] = FatFileSystemControl;
    Driver->MajorFunction[IRP_MJ_CREATE] = FatCreate;
    Driver->MajorFunction[IRP_MJ_READ] = FatRead;
    Driver->MajorFunction[IRP_MJ_WRITE] = FatWrite;
    Driver->MajorFunction[IRP_MJ_QUERY_INFORMATION] = FatQueryInformation;
    Driver->MajorFunction[IRP_MJ_CLOSE] = FatClose;

    NTSTATUS Status = IoCreateDevice(Driver, 0, "\\FileSystem\\Fat", FILE_DEVICE_DISK_FILE_SYSTEM, 0,
                                     &FatControlDevice);
    if (!NT_SUCCESS(Status))
        return Status;
    IoRegisterFileSystem(FatControlDevice);
    return STATUS_SUCCESS;
}
