// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// ACPI static table parsing: RSDP, RSDT/XSDT, MADT, FADT and MCFG. Written
// from the public ACPI Specification 6.5, chapter 5.2. There is no AML
// interpreter: the DSDT/SSDTs are located but not evaluated.

#include <onoos/acpi.h>

typedef struct PACKED {
    char     Signature[8];       // "RSD PTR "
    uint8_t  Checksum;           // first 20 bytes
    char     OemId[6];
    uint8_t  Revision;           // 0 = ACPI 1.0, 2 = ACPI 2.0+
    uint32_t RsdtAddress;
    // ACPI 2.0+
    uint32_t Length;
    uint64_t XsdtAddress;
    uint8_t  ExtendedChecksum;
    uint8_t  Reserved[3];
} ACPI_RSDP;

typedef struct PACKED {
    ACPI_TABLE_HEADER Header;
    uint32_t LocalApicAddress;
    uint32_t Flags;              // bit 0: PCAT_COMPAT
} ACPI_MADT;

typedef struct PACKED {
    ACPI_TABLE_HEADER Header;
    uint32_t FirmwareCtrl;       // 36
    uint32_t Dsdt;               // 40
    uint8_t  Reserved0;          // 44
    uint8_t  PreferredPmProfile; // 45
    uint16_t SciInt;             // 46
    uint32_t SmiCmd;             // 48
    uint8_t  AcpiEnable;         // 52
    uint8_t  AcpiDisable;
    uint8_t  S4BiosReq;
    uint8_t  PstateCnt;
    uint32_t Pm1aEvtBlk;         // 56
    uint32_t Pm1bEvtBlk;
    uint32_t Pm1aCntBlk;
    uint32_t Pm1bCntBlk;
    uint32_t Pm2CntBlk;
    uint32_t PmTmrBlk;           // 76
    uint32_t Gpe0Blk;
    uint32_t Gpe1Blk;
    uint8_t  Pm1EvtLen;          // 88
    uint8_t  Pm1CntLen;
    uint8_t  Pm2CntLen;
    uint8_t  PmTmrLen;
    uint8_t  Gpe0BlkLen;
    uint8_t  Gpe1BlkLen;
    uint8_t  Gpe1Base;
    uint8_t  CstCnt;
    uint16_t PLvl2Lat;           // 96
    uint16_t PLvl3Lat;
    uint16_t FlushSize;
    uint16_t FlushStride;
    uint8_t  DutyOffset;         // 104
    uint8_t  DutyWidth;
    uint8_t  DayAlrm;
    uint8_t  MonAlrm;
    uint8_t  Century;            // 108
    uint16_t IapcBootArch;       // 109
    uint8_t  Reserved1;          // 111
    uint32_t Flags;              // 112
    ACPI_GAS ResetReg;           // 116
    uint8_t  ResetValue;         // 128
    uint16_t ArmBootArch;        // 129
    uint8_t  MinorVersion;       // 131
    uint64_t XFirmwareCtrl;      // 132
    uint64_t XDsdt;              // 140
    ACPI_GAS XPm1aEvtBlk;        // 148
    ACPI_GAS XPm1bEvtBlk;
    ACPI_GAS XPm1aCntBlk;
    ACPI_GAS XPm1bCntBlk;
    ACPI_GAS XPm2CntBlk;
    ACPI_GAS XPmTmrBlk;          // 208
    ACPI_GAS XGpe0Blk;
    ACPI_GAS XGpe1Blk;           // 232
} ACPI_FADT;

_Static_assert(sizeof(ACPI_TABLE_HEADER) == 36, "ACPI header");
_Static_assert(__builtin_offsetof(ACPI_FADT, PmTmrBlk) == 76, "FADT PM_TMR_BLK");
_Static_assert(__builtin_offsetof(ACPI_FADT, IapcBootArch) == 109, "FADT IAPC_BOOT_ARCH");
_Static_assert(__builtin_offsetof(ACPI_FADT, ResetReg) == 116, "FADT RESET_REG");
_Static_assert(__builtin_offsetof(ACPI_FADT, XDsdt) == 140, "FADT X_DSDT");
_Static_assert(__builtin_offsetof(ACPI_FADT, XPmTmrBlk) == 208, "FADT X_PM_TMR_BLK");

#define FADT_FLAG_TMR_VAL_EXT  (1u << 8)
#define FADT_FLAG_RESET_REG_SUP (1u << 10)
#define IAPC_BOOT_ARCH_8042    (1u << 1)
#define IAPC_BOOT_ARCH_NO_VGA  (1u << 2)

#define MAX_TABLES 64

static bool AcpiReady;
static bool AcpiTried;
static const ACPI_TABLE_HEADER *Tables[MAX_TABLES];
static uint32_t TableCount;

static ACPI_MADT_INFO MadtInfo;
static bool HaveMadt;
static ACPI_FADT_INFO FadtInfo;
static bool HaveFadt;
static ACPI_ECAM_REGION Ecam[ACPI_MAX_ECAM];
static uint32_t EcamCount;

static bool Checksum(const void *Data, uint32_t Length)
{
    const uint8_t *P = Data;
    uint8_t Sum = 0;
    for (uint32_t i = 0; i < Length; i++)
        Sum += P[i];
    return Sum == 0;
}

static bool PhysicalOk(uint64_t Pa)
{
    // The direct map covers RAM and at least the low 4 GiB; firmware tables
    // live there in practice. Refuse anything that is obviously bogus.
    return Pa != 0 && Pa < (1ULL << 46);
}

static void AddTable(uint64_t Pa)
{
    if (!PhysicalOk(Pa) || TableCount >= MAX_TABLES)
        return;
    const ACPI_TABLE_HEADER *H = MmPhysToVirt(Pa);
    if (H->Length < sizeof(*H) || H->Length > (16u << 20)) {
        KdPrint("acpi: table at %p has a bad length, ignored\n", (void *)Pa);
        return;
    }
    if (!Checksum(H, H->Length)) {
        char Sig[5] = { H->Signature[0], H->Signature[1], H->Signature[2], H->Signature[3], 0 };
        KdPrint("acpi: table %s at %p fails its checksum, ignored\n", Sig, (void *)Pa);
        return;
    }
    Tables[TableCount++] = H;
}

const ACPI_TABLE_HEADER *HalAcpiFindTable(const char Signature[4], uint32_t Instance)
{
    for (uint32_t i = 0; i < TableCount; i++) {
        if (memcmp(Tables[i]->Signature, Signature, 4) == 0 && Instance-- == 0)
            return Tables[i];
    }
    return NULL;
}

static void ParseMadt(const ACPI_MADT *Madt)
{
    ACPI_MADT_INFO *M = &MadtInfo;
    M->LocalApicAddress = Madt->LocalApicAddress;
    M->PcAtCompatible = Madt->Flags & 1;

    const uint8_t *P = (const uint8_t *)(Madt + 1);
    const uint8_t *End = (const uint8_t *)Madt + Madt->Header.Length;
    while (P + 2 <= End && P[1] >= 2 && P + P[1] <= End) {
        uint8_t Type = P[0], Len = P[1];
        switch (Type) {
        case 0:   // Processor Local APIC
            if (Len >= 8 && M->ProcessorCount < ACPI_MAX_PROCESSORS) {
                uint32_t Flags;
                memcpy(&Flags, P + 4, 4);
                if (Flags & 3) {
                    ACPI_PROCESSOR *C = &M->Processors[M->ProcessorCount++];
                    C->AcpiUid = P[2];
                    C->ApicId = P[3];
                    C->Enabled = Flags & 1;
                }
            }
            break;
        case 1:   // I/O APIC
            if (Len >= 12 && M->IoApicCount < ACPI_MAX_IOAPICS) {
                ACPI_IOAPIC *A = &M->IoApics[M->IoApicCount++];
                A->Id = P[2];
                memcpy(&A->Address, P + 4, 4);
                memcpy(&A->GsiBase, P + 8, 4);
            }
            break;
        case 2:   // Interrupt Source Override
            if (Len >= 10 && P[2] == 0 && M->OverrideCount < ACPI_MAX_OVERRIDES) {
                ACPI_IRQ_OVERRIDE *O = &M->Overrides[M->OverrideCount++];
                uint16_t Flags;
                O->IsaIrq = P[3];
                memcpy(&O->Gsi, P + 4, 4);
                memcpy(&Flags, P + 8, 2);
                O->ActiveLow = (Flags & 3) == 3;               // 00 = bus default (high)
                O->LevelTriggered = ((Flags >> 2) & 3) == 3;   // 00 = bus default (edge)
            }
            break;
        case 5:   // Local APIC Address Override
            if (Len >= 12)
                memcpy(&M->LocalApicAddress, P + 4, 8);
            break;
        case 9:   // Processor Local x2APIC
            if (Len >= 16 && M->ProcessorCount < ACPI_MAX_PROCESSORS) {
                uint32_t Flags;
                memcpy(&Flags, P + 8, 4);
                if (Flags & 3) {
                    ACPI_PROCESSOR *C = &M->Processors[M->ProcessorCount++];
                    memcpy(&C->ApicId, P + 4, 4);
                    memcpy(&C->AcpiUid, P + 12, 4);
                    C->Enabled = Flags & 1;
                }
            }
            break;
        default:
            break;
        }
        P += Len;
    }
    HaveMadt = true;
}

static void ParseFadt(const ACPI_FADT *F)
{
    uint32_t Len = F->Header.Length;
    ACPI_FADT_INFO *I = &FadtInfo;
    I->Revision = F->Header.Revision;
    I->SciInterrupt = F->SciInt;
    I->Dsdt = F->Dsdt;
    if (Len >= __builtin_offsetof(ACPI_FADT, XDsdt) + 8 && F->XDsdt)
        I->Dsdt = F->XDsdt;

    if (F->PmTmrLen == 4 && F->PmTmrBlk)
        I->PmTimerPort = F->PmTmrBlk;
    if (Len >= __builtin_offsetof(ACPI_FADT, XPmTmrBlk) + sizeof(ACPI_GAS) &&
        F->XPmTmrBlk.AddressSpaceId == ACPI_GAS_IO && F->XPmTmrBlk.Address &&
        F->XPmTmrBlk.Address < 0x10000)
        I->PmTimerPort = (uint32_t)F->XPmTmrBlk.Address;
    I->PmTimer32Bit = F->Flags & FADT_FLAG_TMR_VAL_EXT;

    I->CenturyIndex = F->Century;
    if (I->Revision >= 2) {
        I->Has8042 = F->IapcBootArch & IAPC_BOOT_ARCH_8042;
        I->NoVga = F->IapcBootArch & IAPC_BOOT_ARCH_NO_VGA;
    } else {
        I->Has8042 = true;   // ACPI 1.0 machines are assumed to have one
    }
    if (Len >= __builtin_offsetof(ACPI_FADT, ResetValue) + 1 && (F->Flags & FADT_FLAG_RESET_REG_SUP)) {
        I->ResetSupported = true;
        I->ResetRegister = F->ResetReg;
        I->ResetValue = F->ResetValue;
    }
    HaveFadt = true;
}

static void ParseMcfg(const ACPI_TABLE_HEADER *H)
{
    const uint8_t *P = (const uint8_t *)H + sizeof(*H) + 8;
    const uint8_t *End = (const uint8_t *)H + H->Length;
    while (P + 16 <= End && EcamCount < ACPI_MAX_ECAM) {
        ACPI_ECAM_REGION *R = &Ecam[EcamCount];
        memcpy(&R->BaseAddress, P, 8);
        memcpy(&R->Segment, P + 8, 2);
        R->StartBus = P[10];
        R->EndBus = P[11];
        if (R->BaseAddress && R->EndBus >= R->StartBus)
            EcamCount++;
        P += 16;
    }
}

void HalAcpiInitialize(const LOADER_BLOCK *Lb)
{
    if (AcpiTried)
        return;
    AcpiTried = true;

    if (!Lb->AcpiRsdp || !PhysicalOk(Lb->AcpiRsdp)) {
        KdPrint("acpi: no RSDP from the firmware, ACPI unavailable\n");
        return;
    }
    const ACPI_RSDP *Rsdp = MmPhysToVirt(Lb->AcpiRsdp);
    if (memcmp(Rsdp->Signature, "RSD PTR ", 8) != 0 || !Checksum(Rsdp, 20)) {
        KdPrint("acpi: RSDP at %p is invalid\n", (void *)Lb->AcpiRsdp);
        return;
    }

    bool UseXsdt = Rsdp->Revision >= 2 && Rsdp->Length >= sizeof(ACPI_RSDP) &&
                   Checksum(Rsdp, Rsdp->Length) && PhysicalOk(Rsdp->XsdtAddress);
    uint64_t RootPa = UseXsdt ? Rsdp->XsdtAddress : Rsdp->RsdtAddress;
    if (!PhysicalOk(RootPa)) {
        KdPrint("acpi: no root table\n");
        return;
    }
    const ACPI_TABLE_HEADER *Root = MmPhysToVirt(RootPa);
    if (memcmp(Root->Signature, UseXsdt ? "XSDT" : "RSDT", 4) != 0 || !Checksum(Root, Root->Length)) {
        KdPrint("acpi: %s at %p is invalid\n", UseXsdt ? "XSDT" : "RSDT", (void *)RootPa);
        return;
    }

    uint32_t EntrySize = UseXsdt ? 8 : 4;
    uint32_t Entries = (Root->Length - sizeof(*Root)) / EntrySize;
    const uint8_t *E = (const uint8_t *)(Root + 1);
    for (uint32_t i = 0; i < Entries; i++) {
        uint64_t Pa = 0;
        memcpy(&Pa, E + i * EntrySize, EntrySize);
        AddTable(Pa);
    }

    const ACPI_TABLE_HEADER *Fadt = HalAcpiFindTable("FACP", 0);
    if (Fadt) {
        ParseFadt((const ACPI_FADT *)Fadt);
        if (PhysicalOk(FadtInfo.Dsdt))
            AddTable(FadtInfo.Dsdt);
    }
    const ACPI_TABLE_HEADER *Madt = HalAcpiFindTable("APIC", 0);
    if (Madt && Madt->Length >= sizeof(ACPI_MADT))
        ParseMadt((const ACPI_MADT *)Madt);
    const ACPI_TABLE_HEADER *Mcfg = HalAcpiFindTable("MCFG", 0);
    if (Mcfg)
        ParseMcfg(Mcfg);

    AcpiReady = true;

    char Oem[7];
    memcpy(Oem, Rsdp->OemId, 6);
    Oem[6] = 0;
    KdPrint("acpi: revision %u, OEM \"%s\", %s with %u tables:", Rsdp->Revision, Oem,
            UseXsdt ? "XSDT" : "RSDT", TableCount);
    for (uint32_t i = 0; i < TableCount; i++) {
        const char *S = Tables[i]->Signature;
        char Sig[5] = { S[0], S[1], S[2], S[3], 0 };
        KdPrint(" %s", Sig);
    }
    KdPrint("\n");
    if (HaveMadt) {
        KdPrint("acpi: MADT: %u CPU(s), local APIC %p, %u IOAPIC(s), %u override(s)%s\n",
                MadtInfo.ProcessorCount, (void *)MadtInfo.LocalApicAddress, MadtInfo.IoApicCount,
                MadtInfo.OverrideCount, MadtInfo.PcAtCompatible ? ", 8259 present" : "");
        for (uint32_t i = 0; i < MadtInfo.IoApicCount; i++)
            KdPrint("acpi:   IOAPIC %u at %p, GSI base %u\n", MadtInfo.IoApics[i].Id,
                    (void *)(uint64_t)MadtInfo.IoApics[i].Address, MadtInfo.IoApics[i].GsiBase);
        for (uint32_t i = 0; i < MadtInfo.OverrideCount; i++) {
            const ACPI_IRQ_OVERRIDE *O = &MadtInfo.Overrides[i];
            KdPrint("acpi:   ISA IRQ %u -> GSI %u (%s, %s)\n", O->IsaIrq, O->Gsi,
                    O->ActiveLow ? "low" : "high", O->LevelTriggered ? "level" : "edge");
        }
    }
    if (HaveFadt)
        KdPrint("acpi: FADT rev %u: SCI %u, PM timer %s0x%x (%u-bit), 8042 %s, reset %s\n",
                FadtInfo.Revision, FadtInfo.SciInterrupt, FadtInfo.PmTimerPort ? "port " : "none ",
                FadtInfo.PmTimerPort, FadtInfo.PmTimer32Bit ? 32 : 24,
                FadtInfo.Has8042 ? "yes" : "no", FadtInfo.ResetSupported ? "yes" : "no");
    for (uint32_t i = 0; i < EcamCount; i++)
        KdPrint("acpi: MCFG: segment %u, buses %u-%u, ECAM at %p\n", Ecam[i].Segment,
                Ecam[i].StartBus, Ecam[i].EndBus, (void *)Ecam[i].BaseAddress);
}

bool HalAcpiIsAvailable(void) { return AcpiReady; }
const ACPI_MADT_INFO *HalAcpiGetMadtInfo(void) { return HaveMadt ? &MadtInfo : NULL; }
const ACPI_FADT_INFO *HalAcpiGetFadtInfo(void) { return HaveFadt ? &FadtInfo : NULL; }

uint32_t HalAcpiGetEcamRegions(const ACPI_ECAM_REGION **Regions)
{
    *Regions = Ecam;
    return EcamCount;
}
