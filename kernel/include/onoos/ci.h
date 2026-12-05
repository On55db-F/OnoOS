// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Code integrity (Ci): every kernel-mode image must carry a valid OnoOS
// signature from a trusted key before a single byte of it is mapped as
// code. There is no switch to turn this off at run time. See
// docs/CODE-INTEGRITY.md.

#ifndef ONOOS_CI_H
#define ONOOS_CI_H

#include <onoos/kernel.h>
#include <onoos/imgverify.h>

typedef struct {
    IMGSIG_STATUS Status;
    uint8_t Digest[SHA256_DIGEST_SIZE];
    const char *Signer;          // trusted key name (valid signatures only)
    bool TestSigned;
    uint32_t RecordCount;        // signature records of the OnoOS entry examined
    uint16_t RecordAlgorithm[ONOSIG_MAX_RECORDS];
    uint64_t RecordOffset[ONOSIG_MAX_RECORDS];   // file offsets of the signature bytes
} CI_VALIDATION;

void CiInitialize(void);
bool CiIsTestSigning(void);

// Checks a whole image file (as read from disk) for Usage (ONOSIG_USAGE_*).
// Returns STATUS_SUCCESS, STATUS_INVALID_IMAGE_HASH (unsigned, untrusted,
// tampered), STATUS_DRIVER_BLOCKED (block list) or
// STATUS_INVALID_IMAGE_FORMAT. Info may be NULL.
NTSTATUS CiValidateImage(const char *Name, const void *File, uint64_t Size, uint32_t Usage,
                         CI_VALIDATION *Info);

// Boot self-tests (crypto known answers, tampering, block list, unsigned
// driver refused, W^X of loaded drivers). Run after the boot drivers load.
void CiRunSelfTests(void);

#endif
