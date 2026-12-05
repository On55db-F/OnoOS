// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Measured boot in the kernel (docs/MEASURED-BOOT.md): takes over the log
// the shim and the loader filled, prints it, and extends it with every
// driver image the kernel loads.

#include <onoos/kernel.h>
#include <onoos/ke.h>
#include <onoos/mm.h>
#include <onoos/cr.h>
#include <onoos/measure.h>
#include <onoos/loaderblock.h>

#define MEASURE_TAG POOL_TAG('M', 'e', 'a', 's')

static ONO_MEASUREMENT_LOG *KiMeasurementLog;
static KSPIN_LOCK KiMeasurementLock;
static uint32_t KiMinDriverSvn;

static const char *TypeName(uint32_t Type)
{
    switch (Type) {
    case ONO_MEASURE_LOADER: return "loader";
    case ONO_MEASURE_KERNEL: return "kernel";
    case ONO_MEASURE_BOOT_FILE: return "boot file";
    case ONO_MEASURE_DRIVER: return "driver";
    case ONO_MEASURE_COMMAND_LINE: return "cmdline";
    case ONO_MEASURE_SECURE_BOOT: return "secure boot";
    case ONO_MEASURE_ROLLBACK: return "rollback";
    case ONO_MEASURE_SYSTEM_VOLUME: return "system volume";
    default: return "?";
    }
}

static void PrintEvent(const ONO_MEASUREMENT *E)
{
    KdPrint("measure:   %-13s %02x%02x%02x%02x%02x%02x%02x%02x  svn %u  %s\n", TypeName(E->Type), E->Digest[0],
            E->Digest[1], E->Digest[2], E->Digest[3], E->Digest[4], E->Digest[5], E->Digest[6], E->Digest[7],
            E->SecurityVersion, E->Description);
}

void KeInitializeMeasurements(const LOADER_BLOCK *Lb)
{
    KeInitializeSpinLock(&KiMeasurementLock);
    KiMinDriverSvn = Lb->MinDriverSvn;
    KiMeasurementLog = ExAllocatePoolWithTag(sizeof(ONO_MEASUREMENT_LOG), MEASURE_TAG);
    if (!KiMeasurementLog)
        return;
    const ONO_MEASUREMENT_LOG *Boot =
        (Lb->BootFlags & LB_BOOT_MEASURED) && Lb->MeasurementLog ? MmPhysToVirt(Lb->MeasurementLog) : NULL;
    if (Boot && CrMeasureValid(Boot)) {
        memcpy(KiMeasurementLog, Boot, sizeof(*KiMeasurementLog));
    } else {
        CrMeasureInitialize(KiMeasurementLog);
        KdPrint("measure: the loader passed no measurement log; starting an empty one\n");
    }
    char Fp[20];
    CrMeasureFingerprint(KiMeasurementLog, Fp);
    KdPrint("measure: boot chain measured: %u events, fingerprint %s, kernel SVN %u, driver SVN minimum %u%s\n",
            KiMeasurementLog->Count, Fp, Lb->KernelSvn, KiMinDriverSvn,
            (Lb->BootFlags & LB_BOOT_SYSTEM_VOLUME) ? ", system on an encrypted volume" : "");
    for (uint32_t i = 0; i < KiMeasurementLog->Count; i++)
        PrintEvent(&KiMeasurementLog->Events[i]);
}

uint32_t KeMinimumDriverSecurityVersion(void)
{
    return KiMinDriverSvn;
}

void KeMeasure(uint32_t Type, uint32_t SecurityVersion, const uint8_t Digest[64], const char *Description)
{
    if (!KiMeasurementLog)
        return;
    KIRQL Old;
    KeAcquireSpinLock(&KiMeasurementLock, &Old);
    CrMeasureExtendDigest(KiMeasurementLog, Type, SecurityVersion, Digest, Description);
    KeReleaseSpinLock(&KiMeasurementLock, Old);
    PrintEvent(&KiMeasurementLog->Events[KiMeasurementLog->Count - 1]);
}

// Copy of the current log (for a future query service and the self-test).
bool KeQueryMeasurements(ONO_MEASUREMENT_LOG *Out)
{
    if (!KiMeasurementLog)
        return false;
    KIRQL Old;
    KeAcquireSpinLock(&KiMeasurementLock, &Old);
    memcpy(Out, KiMeasurementLog, sizeof(*Out));
    KeReleaseSpinLock(&KiMeasurementLock, Old);
    return true;
}
