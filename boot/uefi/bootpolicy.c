// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Measured boot and anti-rollback state shared by the boot shim and the
// loader (docs/MEASURED-BOOT.md).
//
//   - The measurement log lives in loader-data pages and is published as a
//     UEFI configuration table, so that the loader (started by the shim)
//     finds and extends the log the shim began.
//   - The anti-rollback minimums live in the UEFI variable OnoOSRollback,
//     non-volatile and BOOT-SERVICES-ONLY: after ExitBootServices nothing,
//     not even the OnoOS kernel, can read or write it, so malware running in
//     the OS cannot lower it. Only code that runs before the OS (the signed
//     shim and loader) changes it, and only upwards.

#include "efi.h"
#include "bootpolicy.h"

static const EFI_GUID LogGuid = ONOOS_MEASUREMENT_LOG_GUID_INIT;

static bool GuidEqual(const EFI_GUID *A, const EFI_GUID *B)
{
    const uint8_t *X = (const uint8_t *)A, *Y = (const uint8_t *)B;
    for (unsigned i = 0; i < sizeof(EFI_GUID); i++)
        if (X[i] != Y[i])
            return false;
    return true;
}

ONO_MEASUREMENT_LOG *OnoBootMeasurementLog(EFI_SYSTEM_TABLE *St)
{
    for (UINTN i = 0; i < St->NumberOfTableEntries; i++) {
        EFI_CONFIGURATION_TABLE *T = &St->ConfigurationTable[i];
        if (GuidEqual(&T->VendorGuid, &LogGuid) && T->VendorTable && CrMeasureValid(T->VendorTable))
            return T->VendorTable;
    }
    EFI_PHYSICAL_ADDRESS Pa;
    UINTN Pages = (sizeof(ONO_MEASUREMENT_LOG) + 4095) / 4096;
    if (EFI_ERROR(St->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderData, Pages, &Pa)))
        return NULL;
    ONO_MEASUREMENT_LOG *Log = (ONO_MEASUREMENT_LOG *)(UINTN)Pa;
    CrMeasureInitialize(Log);
    St->BootServices->InstallConfigurationTable(&LogGuid, Log);
    return Log;
}

void OnoReadRollbackPolicy(EFI_SYSTEM_TABLE *St, ONO_ROLLBACK_POLICY *Policy)
{
    ONO_ROLLBACK_POLICY P = { 0 };
    uint32_t Attributes = 0;
    UINTN Size = sizeof(P);
    *Policy = (ONO_ROLLBACK_POLICY){ 1, 0, 0, 0 };
    if (!St->RuntimeServices ||
        EFI_ERROR(St->RuntimeServices->GetVariable(ONO_ROLLBACK_VARIABLE, &LogGuid, &Attributes, &Size, &P)))
        return;
    // A copy the OS could reach (runtime access) was not written by us: drop it.
    if ((Attributes & EFI_VARIABLE_RUNTIME_ACCESS) || Size != sizeof(P) || P.Version != 1) {
        St->RuntimeServices->SetVariable(ONO_ROLLBACK_VARIABLE, &LogGuid, Attributes, 0, NULL);
        return;
    }
    *Policy = P;
}

bool OnoRaiseRollbackPolicy(EFI_SYSTEM_TABLE *St, const ONO_ROLLBACK_POLICY *Want)
{
    ONO_ROLLBACK_POLICY Cur, New;
    OnoReadRollbackPolicy(St, &Cur);
    New = Cur;
    if (Want->MinLoaderSvn > New.MinLoaderSvn) New.MinLoaderSvn = Want->MinLoaderSvn;
    if (Want->MinKernelSvn > New.MinKernelSvn) New.MinKernelSvn = Want->MinKernelSvn;
    if (Want->MinDriverSvn > New.MinDriverSvn) New.MinDriverSvn = Want->MinDriverSvn;
    if (New.MinLoaderSvn == Cur.MinLoaderSvn && New.MinKernelSvn == Cur.MinKernelSvn &&
        New.MinDriverSvn == Cur.MinDriverSvn)
        return true;
    return !EFI_ERROR(St->RuntimeServices->SetVariable(
        ONO_ROLLBACK_VARIABLE, &LogGuid, EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS, sizeof(New),
        &New));
}
