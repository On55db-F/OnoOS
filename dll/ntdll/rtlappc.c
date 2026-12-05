// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Package and capability SIDs derived from names, for AppContainers.
//
// The shapes (S-1-15-2 followed by seven values for a package, S-1-15-3-1024
// followed by eight values for a named capability, both from a SHA-256
// digest of the name) follow the Microsoft Learn description of
// DeriveAppContainerSidFromAppContainerName and
// DeriveCapabilitySidsFromName. The exact input to the hash is OnoOS's own
// definition (documented in ntapi.h and docs/SECURITY.md), shared with the
// kernel's sandbox launcher: the name as UTF-16LE, ASCII letters lowered
// for packages and raised for capabilities.

#include "ntdllp.h"
#include <onoos/crypto.h>

#define MAX_NAME 256u

static NTSTATUS Derive(const WCHAR *Name, bool Upper, uint8_t Digest[SHA256_DIGEST_SIZE])
{
    if (!Name)
        return STATUS_INVALID_PARAMETER;
    SHA256_CONTEXT Ctx;
    RtlSha256Init(&Ctx);
    uint32_t n = 0;
    for (; Name[n]; n++) {
        if (n == MAX_NAME)
            return STATUS_NAME_TOO_LONG;
        WCHAR C = Name[n];
        if (Upper && C >= 'a' && C <= 'z')
            C -= 'a' - 'A';
        else if (!Upper && C >= 'A' && C <= 'Z')
            C += 'a' - 'A';
        uint8_t Bytes[2] = { (uint8_t)C, (uint8_t)(C >> 8) };
        RtlSha256Update(&Ctx, Bytes, 2);
    }
    if (!n)
        return STATUS_INVALID_PARAMETER;
    RtlSha256Final(&Ctx, Digest);
    return STATUS_SUCCESS;
}

static uint32_t Le32(const uint8_t *P)
{
    return (uint32_t)P[0] | ((uint32_t)P[1] << 8) | ((uint32_t)P[2] << 16) | ((uint32_t)P[3] << 24);
}

NTSTATUS RtlDeriveAppContainerSidFromName(const WCHAR *Name, PSID Sid)
{
    uint8_t Digest[SHA256_DIGEST_SIZE];
    NTSTATUS Status = Derive(Name, false, Digest);
    if (!NT_SUCCESS(Status))
        return Status;
    static const SID_IDENTIFIER_AUTHORITY Authority = SECURITY_APP_PACKAGE_AUTHORITY;
    RtlInitializeSid(Sid, &Authority, SECURITY_APP_PACKAGE_RID_COUNT);
    *RtlSubAuthoritySid(Sid, 0) = SECURITY_APP_PACKAGE_BASE_RID;
    for (uint32_t i = 0; i < SECURITY_APP_PACKAGE_RID_COUNT - 1; i++)
        *RtlSubAuthoritySid(Sid, 1 + i) = Le32(Digest + 4 * i);
    return STATUS_SUCCESS;
}

NTSTATUS RtlDeriveCapabilitySidFromName(const WCHAR *Name, PSID Sid)
{
    uint8_t Digest[SHA256_DIGEST_SIZE];
    NTSTATUS Status = Derive(Name, true, Digest);
    if (!NT_SUCCESS(Status))
        return Status;
    static const SID_IDENTIFIER_AUTHORITY Authority = SECURITY_APP_PACKAGE_AUTHORITY;
    RtlInitializeSid(Sid, &Authority, SECURITY_CAPABILITY_RID_COUNT + 1);
    *RtlSubAuthoritySid(Sid, 0) = SECURITY_CAPABILITY_BASE_RID;
    *RtlSubAuthoritySid(Sid, 1) = SECURITY_CAPABILITY_APP_RID;
    for (uint32_t i = 0; i < 8; i++)
        *RtlSubAuthoritySid(Sid, 2 + i) = Le32(Digest + 4 * i);
    return STATUS_SUCCESS;
}
