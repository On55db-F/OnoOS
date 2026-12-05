// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Measured boot and anti-rollback helpers of the shim and the loader.

#ifndef ONOOS_BOOTPOLICY_H
#define ONOOS_BOOTPOLICY_H

#include <onoos/cr.h>
#include <onoos/measure.h>

ONO_MEASUREMENT_LOG *OnoBootMeasurementLog(EFI_SYSTEM_TABLE *St);   // NULL only if out of memory
void OnoReadRollbackPolicy(EFI_SYSTEM_TABLE *St, ONO_ROLLBACK_POLICY *Policy);
bool OnoRaiseRollbackPolicy(EFI_SYSTEM_TABLE *St, const ONO_ROLLBACK_POLICY *Want);

#endif
