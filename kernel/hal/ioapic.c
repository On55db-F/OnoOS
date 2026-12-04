// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// IOAPIC routing, device vector allocation and the HalConnect*Interrupt
// helpers used by drivers.
// References: Intel 82093AA IOAPIC datasheet (registers, redirection table),
// ACPI specification 6.5 section 5.2.12 (MADT: IOAPIC and interrupt source
// override entries), Intel SDM vol. 3 section 11.11 (MSI address/data format).

#include <onoos/hal.h>
#include <onoos/mm.h>
#include <onoos/acpi.h>

#define IOREGSEL 0x00
#define IOWIN    0x10
#define IOAPIC_REG_ID      0x00
#define IOAPIC_REG_VERSION 0x01
#define IOAPIC_REDTBL(n)   (0x10 + 2 * (n))

#define RTE_MASKED       (1ULL << 16)
#define RTE_LEVEL        (1ULL << 15)
#define RTE_ACTIVE_LOW   (1ULL << 13)

#define MAX_IOAPICS 8

typedef struct {
    uint32_t Id;
    uint64_t PhysicalAddress;
    uint32_t GsiBase;
    uint32_t Count;               // redirection entries
    volatile uint32_t *Mmio;
} HAL_IOAPIC;

typedef struct {
    uint32_t Gsi;
    bool Level;
    bool ActiveLow;
} HAL_ISA_ROUTE;

static HAL_IOAPIC IoApics[MAX_IOAPICS];
static unsigned IoApicCount;
static HAL_ISA_ROUTE IsaRoutes[16];
static KSPIN_LOCK IoApicLock;
static KSPIN_LOCK VectorLock;
static uint8_t VectorUsed[256];

// Interrupt routing from the ACPI MADT (IOAPICs and ISA interrupt source
// overrides). Without ACPI, the PC defaults: one IOAPIC at 0xFEC00000 with
// GSI base 0, ISA IRQ n = GSI n (edge, active high), timer IRQ 0 -> GSI 2.
static void LoadMadt(void)
{
    for (unsigned i = 0; i < 16; i++)
        IsaRoutes[i] = (HAL_ISA_ROUTE){ i, false, false };

    const ACPI_MADT_INFO *Madt = HalAcpiIsAvailable() ? HalAcpiGetMadtInfo() : NULL;
    if (!Madt || !Madt->IoApicCount) {
        IoApics[0].Id = 0;
        IoApics[0].PhysicalAddress = 0xFEC00000ULL;
        IoApics[0].GsiBase = 0;
        IoApicCount = 1;
        IsaRoutes[0].Gsi = 2;
        KdPrint("hal: no ACPI MADT, using the PC default interrupt routing\n");
        return;
    }
    for (uint32_t i = 0; i < Madt->IoApicCount && IoApicCount < MAX_IOAPICS; i++, IoApicCount++) {
        IoApics[IoApicCount].Id = Madt->IoApics[i].Id;
        IoApics[IoApicCount].PhysicalAddress = Madt->IoApics[i].Address;
        IoApics[IoApicCount].GsiBase = Madt->IoApics[i].GsiBase;
    }
    for (uint32_t i = 0; i < Madt->OverrideCount; i++) {
        const ACPI_IRQ_OVERRIDE *O = &Madt->Overrides[i];
        if (O->IsaIrq < 16)
            IsaRoutes[O->IsaIrq] = (HAL_ISA_ROUTE){ O->Gsi, O->LevelTriggered, O->ActiveLow };
    }
}

static uint32_t IoApicRead(HAL_IOAPIC *A, uint32_t Reg)
{
    A->Mmio[IOREGSEL / 4] = Reg;
    return A->Mmio[IOWIN / 4];
}

static void IoApicWrite(HAL_IOAPIC *A, uint32_t Reg, uint32_t Value)
{
    A->Mmio[IOREGSEL / 4] = Reg;
    A->Mmio[IOWIN / 4] = Value;
}

static HAL_IOAPIC *IoApicForGsi(uint32_t Gsi)
{
    for (unsigned i = 0; i < IoApicCount; i++)
        if (Gsi >= IoApics[i].GsiBase && Gsi < IoApics[i].GsiBase + IoApics[i].Count)
            return &IoApics[i];
    return NULL;
}

void HalInitializeIoApics(void)
{
    LoadMadt();
    for (unsigned i = 0; i < IoApicCount; i++) {
        HAL_IOAPIC *A = &IoApics[i];
        A->Mmio = MmMapIoSpace(A->PhysicalAddress, PAGE_SIZE, MmNonCached);
        if (!A->Mmio)
            KeBugCheck(KE_STOP_HAL_INITIALIZATION, 5, A->PhysicalAddress, 0, 0);
        A->Count = ((IoApicRead(A, IOAPIC_REG_VERSION) >> 16) & 0xFF) + 1;
        for (uint32_t n = 0; n < A->Count; n++) {
            IoApicWrite(A, IOAPIC_REDTBL(n), (uint32_t)RTE_MASKED);
            IoApicWrite(A, IOAPIC_REDTBL(n) + 1, 0);
        }
        KdPrint("hal: IOAPIC %u at %p, GSI %u-%u\n", A->Id, (void *)A->PhysicalAddress, A->GsiBase,
                A->GsiBase + A->Count - 1);
    }
    for (unsigned v = 0; v < KI_DEVICE_VECTOR_MIN; v++)
        VectorUsed[v] = 1;
    for (unsigned v = KI_DEVICE_VECTOR_MAX + 1; v < 256; v++)
        VectorUsed[v] = 1;
}

NTSTATUS HalRouteGsi(uint32_t Gsi, uint8_t Vector, bool LevelTriggered, bool ActiveLow)
{
    HAL_IOAPIC *A = IoApicForGsi(Gsi);
    if (!A)
        return STATUS_INVALID_PARAMETER;
    uint32_t Pin = Gsi - A->GsiBase;
    uint64_t Low = Vector | (LevelTriggered ? RTE_LEVEL : 0) | (ActiveLow ? RTE_ACTIVE_LOW : 0);
    uint32_t Dest = KiProcessorBlock[0]->ApicId;   // boot processor
    KIRQL Old;
    KeAcquireSpinLock(&IoApicLock, &Old);
    IoApicWrite(A, IOAPIC_REDTBL(Pin), (uint32_t)RTE_MASKED);
    IoApicWrite(A, IOAPIC_REDTBL(Pin) + 1, Dest << 24);   // physical destination
    IoApicWrite(A, IOAPIC_REDTBL(Pin), (uint32_t)Low);    // fixed delivery, unmasked
    KeReleaseSpinLock(&IoApicLock, Old);
    return STATUS_SUCCESS;
}

void HalMaskGsi(uint32_t Gsi, bool Masked)
{
    HAL_IOAPIC *A = IoApicForGsi(Gsi);
    if (!A)
        return;
    uint32_t Pin = Gsi - A->GsiBase;
    KIRQL Old;
    KeAcquireSpinLock(&IoApicLock, &Old);
    uint32_t Low = IoApicRead(A, IOAPIC_REDTBL(Pin));
    Low = Masked ? (Low | (uint32_t)RTE_MASKED) : (Low & ~(uint32_t)RTE_MASKED);
    IoApicWrite(A, IOAPIC_REDTBL(Pin), Low);
    KeReleaseSpinLock(&IoApicLock, Old);
}

uint32_t HalIsaIrqToGsi(uint8_t IsaIrq, bool *LevelTriggered, bool *ActiveLow)
{
    HAL_ISA_ROUTE R = IsaRoutes[IsaIrq & 15];
    if (LevelTriggered) *LevelTriggered = R.Level;
    if (ActiveLow) *ActiveLow = R.ActiveLow;
    return R.Gsi;
}

uint8_t HalAllocateVector(KIRQL Irql)
{
    unsigned Lo = KI_DEVICE_VECTOR_MIN, Hi = KI_DEVICE_VECTOR_MAX;
    if (Irql) {
        if (Irql < 3 || Irql > 12)
            return 0;
        Lo = Irql * 16u;
        Hi = Lo + 15;
    }
    KIRQL Old;
    KeAcquireSpinLock(&VectorLock, &Old);
    // Spread devices over the IRQLs, highest first (as many vectors per IRQL
    // as possible stay free for later devices).
    uint8_t Found = 0;
    for (unsigned Slot = 0; Slot < 16 && !Found; Slot++)
        for (unsigned Base = Hi & ~15u; Base >= Lo && Base <= Hi; Base -= 16) {
            unsigned V = Base + Slot;
            if (V >= Lo && V <= Hi && !VectorUsed[V]) {
                VectorUsed[V] = 1;
                Found = (uint8_t)V;
                break;
            }
            if (Base < 16)
                break;
        }
    KeReleaseSpinLock(&VectorLock, Old);
    return Found;
}

void HalFreeVector(uint8_t Vector)
{
    if (Vector >= KI_DEVICE_VECTOR_MIN && Vector <= KI_DEVICE_VECTOR_MAX)
        VectorUsed[Vector] = 0;
}

static NTSTATUS Connect(uint32_t Gsi, KSERVICE_ROUTINE Routine, void *Context, KINTERRUPT **Out)
{
    KINTERRUPT *Int = ExAllocatePoolZero(sizeof(KINTERRUPT), POOL_TAG('I', 'n', 't', 'r'));
    if (!Int)
        return STATUS_INSUFFICIENT_RESOURCES;
    uint8_t Vector = HalAllocateVector(0);
    if (!Vector) {
        ExFreePoolWithTag(Int, 0);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Int->ServiceRoutine = Routine;
    Int->ServiceContext = Context;
    Int->Vector = Vector;
    Int->Gsi = Gsi;
    NTSTATUS Status = KeConnectInterrupt(Int);
    if (!NT_SUCCESS(Status)) {
        HalFreeVector(Vector);
        ExFreePoolWithTag(Int, 0);
        return Status;
    }
    *Out = Int;
    return STATUS_SUCCESS;
}

NTSTATUS HalConnectGsiInterrupt(uint32_t Gsi, bool LevelTriggered, bool ActiveLow,
                                KSERVICE_ROUTINE Routine, void *Context, KINTERRUPT **OutInterrupt)
{
    if (!IoApicForGsi(Gsi) || !Routine || !OutInterrupt)
        return STATUS_INVALID_PARAMETER;
    KINTERRUPT *Int;
    NTSTATUS Status = Connect(Gsi, Routine, Context, &Int);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = HalRouteGsi(Gsi, (uint8_t)Int->Vector, LevelTriggered, ActiveLow);
    if (!NT_SUCCESS(Status)) {
        HalDisconnectInterrupt(Int);
        return Status;
    }
    KdPrint("hal: GSI %u -> vector 0x%02X (IRQL %u, %s, active %s)\n", Gsi, Int->Vector, Int->Irql,
            LevelTriggered ? "level" : "edge", ActiveLow ? "low" : "high");
    *OutInterrupt = Int;
    return STATUS_SUCCESS;
}

NTSTATUS HalConnectIsaInterrupt(uint8_t IsaIrq, KSERVICE_ROUTINE Routine, void *Context,
                                KINTERRUPT **OutInterrupt)
{
    if (IsaIrq > 15)
        return STATUS_INVALID_PARAMETER;
    bool Level, Low;
    uint32_t Gsi = HalIsaIrqToGsi(IsaIrq, &Level, &Low);
    return HalConnectGsiInterrupt(Gsi, Level, Low, Routine, Context, OutInterrupt);
}

NTSTATUS HalConnectMsiInterrupt(KSERVICE_ROUTINE Routine, void *Context, KINTERRUPT **OutInterrupt,
                                uint64_t *MsiAddress, uint32_t *MsiData)
{
    if (!Routine || !OutInterrupt || !MsiAddress || !MsiData)
        return STATUS_INVALID_PARAMETER;
    KINTERRUPT *Int;
    NTSTATUS Status = Connect(0xFFFFFFFFu, Routine, Context, &Int);
    if (!NT_SUCCESS(Status))
        return Status;
    // Address: 0xFEE, destination APIC id in bits 19:12, physical mode.
    *MsiAddress = 0xFEE00000ULL | ((uint64_t)(KiProcessorBlock[0]->ApicId & 0xFF) << 12);
    *MsiData = Int->Vector;               // fixed delivery, edge
    *OutInterrupt = Int;
    return STATUS_SUCCESS;
}

void HalDisconnectInterrupt(KINTERRUPT *Interrupt)
{
    if (!Interrupt)
        return;
    if (Interrupt->Gsi != 0xFFFFFFFFu)
        HalMaskGsi(Interrupt->Gsi, true);
    KeDisconnectInterrupt(Interrupt);
    HalFreeVector((uint8_t)Interrupt->Vector);
    ExFreePoolWithTag(Interrupt, 0);
}
