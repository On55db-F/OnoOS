// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Unlocking of encrypted volumes by the loader, and the encrypted system
// volume (docs/DISK-ENCRYPTION.md, docs/MEASURED-BOOT.md).

#ifndef ONOOS_VOLUNLOCK_H
#define ONOOS_VOLUNLOCK_H

#include <onoos/crvol.h>
#include <onoos/loaderblock.h>
#include <onoos/measure.h>

typedef struct {
    bool Found;                     // an unlocked volume holds \ONOOS\SYSTEM\ONOKRNL.EXE
    EFI_HANDLE FsHandle;            // its decrypted file system (firmware FAT driver)
    EFI_BLOCK_IO_PROTOCOL *Lower;   // the encrypted partition
    int Copy;                       // header copy that unlocked it
    uint8_t VolumeId[16];
    uint8_t Master[64];             // for re-sealing the header; wiped by OnoForgetSystemVolume
    ONO_ROLLBACK_POLICY Policy;     // minimums from its authenticated header
} ONO_SYSTEM_VOLUME;

// Log whose fingerprint is shown before a passphrase is asked (may be NULL).
extern const ONO_MEASUREMENT_LOG *OnoPromptMeasurementLog;

void OnoUnlockVolumes(EFI_SYSTEM_TABLE *SystemTable, LOADER_BLOCK *Lb, ONO_SYSTEM_VOLUME *Sys);
bool OnoRaiseVolumeRollback(ONO_SYSTEM_VOLUME *Sys, const ONO_ROLLBACK_POLICY *Want);
void OnoForgetSystemVolume(ONO_SYSTEM_VOLUME *Sys);

#endif
