// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// AppContainer (lowbox) tokens and capability SIDs.
//
// From the Microsoft Learn documentation of AppContainer isolation
// ("AppContainer isolation", "Implementing an AppContainer",
// CreateAppContainerToken, "Well-known SIDs", "App capability declarations",
// TOKEN_INFORMATION_CLASS TokenIsAppContainer / TokenCapabilities /
// TokenAppContainerSid / TokenAppContainerNumber) and the book Windows
// Internals for the general design:
//
//   - An AppContainer token carries a package SID (S-1-15-2-*) and a list of
//     capability SIDs (S-1-15-3-*). The access check makes a second pass
//     with only the package SID, ALL APPLICATION PACKAGES (S-1-15-2-1) and
//     the capabilities: an object is reachable only if its DACL grants the
//     right both to the user (first pass) and to the container (second pass).
//   - It runs at low integrity at most, and keeps only the privileges of a
//     standard user's sandbox.
//
// OnoOS choices:
//   - A NULL DACL (or no DACL) grants nothing in the AppContainer pass: an
//     AppContainer only reaches what was explicitly opened to it. (Objects
//     without any security descriptor are only reachable through handles
//     the container was given.)
//   - ALL RESTRICTED APPLICATION PACKAGES (S-1-15-2-2) matches every
//     AppContainer token too (there are no "less privileged" containers yet).
//   - An AppContainer token can only make lowbox tokens for its own package,
//     with a subset of its own capabilities: a sandboxed program never makes
//     itself a wider sandbox.
//   - The new token's default DACL also grants the package SID full
//     control, so that what the application creates stays reachable to it
//     in the AppContainer pass (and to nothing else of the sandbox).
//   - Each package gets a per-boot number (TokenAppContainerNumber), the
//     same for all its tokens, never reused before the next boot.

#include "sep.h"

#define LOWBOX_TAG POOL_TAG('S', 'e', 'L', 'b')
#define MAX_PACKAGES 4096u

NTSTATUS SepCopyLowBoxToken(TOKEN *Source, PSID Package, uint32_t Number, uint32_t CapabilityCount,
                            const SID_AND_ATTRIBUTES *Capabilities, TOKEN **NewToken);
NTSTATUS SepSetTokenDefaultDacl(TOKEN *Token, const ACL *Dacl);

static bool HasPrefix(PSID Sid, uint32_t Base, uint8_t MinCount)
{
    static const SID_IDENTIFIER_AUTHORITY Package = SECURITY_APP_PACKAGE_AUTHORITY;
    SID *S = Sid;
    return RtlValidSid(Sid) && S->SubAuthorityCount >= MinCount &&
           memcmp(&S->IdentifierAuthority, &Package, sizeof(Package)) == 0 && S->SubAuthority[0] == Base;
}

bool SeIsAppContainerSid(PSID Sid)
{
    return HasPrefix(Sid, SECURITY_APP_PACKAGE_BASE_RID, 2) && !RtlEqualSid(Sid, SeAllAppPackagesSid) &&
           !RtlEqualSid(Sid, SeAllRestrictedAppPackagesSid);
}

bool SeIsCapabilitySid(PSID Sid)
{
    return HasPrefix(Sid, SECURITY_CAPABILITY_BASE_RID, 2);
}

bool SeTokenIsAppContainer(TOKEN *Token)
{
    return Token->AppContainerSid != NULL;      // fixed at creation
}

bool SeQueryAppContainerSid(TOKEN *Token, uint8_t Sid[SECURITY_MAX_SID_SIZE])
{
    if (!Token->AppContainerSid)
        return false;
    RtlCopySid(SECURITY_MAX_SID_SIZE, Sid, Token->AppContainerSid);
    return true;
}

uint32_t SeQueryAppContainerNumber(TOKEN *Token)
{
    return Token->AppContainerNumber;
}

// --- Package numbers ---------------------------------------------------------------

typedef struct {
    uint8_t Sid[SECURITY_MAX_SID_SIZE];
} SEP_PACKAGE;

static KSPIN_LOCK SepPackageLock;
static SEP_PACKAGE *SepPackages;                // MAX_PACKAGES entries
static uint32_t SepPackageCount;

void SepInitializeAppContainers(void)
{
    KeInitializeSpinLock(&SepPackageLock);
    SepPackages = ExAllocatePoolZero(MAX_PACKAGES * sizeof(SEP_PACKAGE), LOWBOX_TAG);
    if (!SepPackages)
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, 0, 14, 0, 0);
}

static NTSTATUS PackageNumber(PSID Package, uint32_t *Number)
{
    KIRQL Old;
    KeAcquireSpinLock(&SepPackageLock, &Old);
    NTSTATUS Status = STATUS_SUCCESS;
    uint32_t i;
    for (i = 0; i < SepPackageCount; i++)
        if (RtlEqualSid(SepPackages[i].Sid, Package))
            break;
    if (i == SepPackageCount) {
        if (SepPackageCount == MAX_PACKAGES)
            Status = STATUS_QUOTA_EXCEEDED;
        else
            RtlCopySid(SECURITY_MAX_SID_SIZE, SepPackages[SepPackageCount++].Sid, Package);
    }
    KeReleaseSpinLock(&SepPackageLock, Old);
    *Number = i + 1;
    return Status;
}

// --- Lowbox tokens ---------------------------------------------------------------------

// The token's default DACL plus "package SID: full control" (pool, LOWBOX_TAG).
static NTSTATUS DefaultDaclWithPackage(TOKEN *Token, PSID Package, ACL **Result)
{
    KIRQL Old;
    ACL *Dacl = NULL;
    uint32_t Capacity = 0;
    for (;;) {
        KeAcquireSpinLock(&Token->Lock, &Old);
        uint32_t Needed = (Token->DefaultDacl ? Token->DefaultDacl->AclSize : sizeof(ACL)) + 8 +
                          SECURITY_MAX_SID_SIZE;
        if (Needed <= Capacity)
            break;
        KeReleaseSpinLock(&Token->Lock, Old);
        if (Dacl)
            ExFreePoolWithTag(Dacl, LOWBOX_TAG);
        if (!(Dacl = ExAllocatePoolZero(Needed, LOWBOX_TAG)))
            return STATUS_INSUFFICIENT_RESOURCES;
        Capacity = Needed;
    }
    if (Token->DefaultDacl) {
        memcpy(Dacl, Token->DefaultDacl, Token->DefaultDacl->AclSize);
        Dacl->AclSize = (uint16_t)((Capacity + 3) & ~3u);
    } else {
        RtlCreateAcl(Dacl, (Capacity + 3) & ~3u, ACL_REVISION);
    }
    KeReleaseSpinLock(&Token->Lock, Old);
    NTSTATUS Status = RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, Package);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(Dacl, LOWBOX_TAG);
        return Status;
    }
    *Result = Dacl;
    return STATUS_SUCCESS;
}

NTSTATUS SeCreateLowBoxToken(TOKEN *Existing, PSID Package, uint32_t CapabilityCount,
                             const SID_AND_ATTRIBUTES *Capabilities, TOKEN **NewToken)
{
    if (!SeIsAppContainerSid(Package) || CapabilityCount > SE_MAX_CAPABILITIES)
        return STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0; i < CapabilityCount; i++) {
        if (!SeIsCapabilitySid(Capabilities[i].Sid))
            return STATUS_INVALID_SID;
        for (uint32_t j = 0; j < i; j++)
            if (RtlEqualSid(Capabilities[i].Sid, Capabilities[j].Sid))
                return STATUS_INVALID_PARAMETER;
    }
    if (Existing->AppContainerSid) {
        // Same package, no new capability (fixed fields: no lock needed).
        if (!RtlEqualSid(Existing->AppContainerSid, Package))
            return STATUS_ACCESS_DENIED;
        for (uint32_t i = 0; i < CapabilityCount; i++) {
            bool Held = false;
            for (uint32_t j = 0; j < Existing->CapabilityCount && !Held; j++)
                Held = RtlEqualSid(Existing->Capabilities[j].Sid, Capabilities[i].Sid);
            if (!Held)
                return STATUS_ACCESS_DENIED;
        }
    }
    uint32_t Number;
    NTSTATUS Status = PackageNumber(Package, &Number);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN *Token;
    if (!NT_SUCCESS(Status = SepCopyLowBoxToken(Existing, Package, Number, CapabilityCount, Capabilities, &Token)))
        return Status;
    ACL *Dacl;
    if (NT_SUCCESS(Status = DefaultDaclWithPackage(Token, Package, &Dacl))) {
        Status = SepSetTokenDefaultDacl(Token, Dacl);
        ExFreePoolWithTag(Dacl, LOWBOX_TAG);
    }
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(Token);
        return Status;
    }
    *NewToken = Token;
    return STATUS_SUCCESS;
}

// --- NtCreateLowBoxToken ------------------------------------------------------------------

NTSTATUS NtCreateLowBoxToken(HANDLE *TokenHandle, HANDLE ExistingTokenHandle, ACCESS_MASK DesiredAccess,
                             const OBJECT_ATTRIBUTES *UserAttributes, PSID PackageSid, ULONG CapabilityCount,
                             SID_AND_ATTRIBUTES *Capabilities, ULONG HandleCount, HANDLE *Handles)
{
    (void)Handles;
    NTSTATUS Status = MmProbeForWrite(TokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (HandleCount)
        return STATUS_NOT_SUPPORTED;            // saved handles: not yet
    if (!PackageSid || CapabilityCount > SE_MAX_CAPABILITIES || (CapabilityCount && !Capabilities))
        return STATUS_INVALID_PARAMETER;

    uint8_t Package[SECURITY_MAX_SID_SIZE];
    SID_AND_ATTRIBUTES *Caps = NULL;
    uint8_t (*CapSids)[SECURITY_MAX_SID_SIZE] = NULL;
    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes = NULL;
    TOKEN *Source = NULL, *Token = NULL;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        return Status;
    if (Attributes && Attributes->ObjectName && Attributes->ObjectName->Length) {
        Status = STATUS_INVALID_PARAMETER;      // tokens have no names
        goto Out;
    }
    if (!NT_SUCCESS(Status = SepCaptureSid(PackageSid, Package)))
        goto Out;
    if (CapabilityCount) {
        Caps = ExAllocatePoolZero(CapabilityCount * (sizeof(SID_AND_ATTRIBUTES) + SECURITY_MAX_SID_SIZE),
                                  LOWBOX_TAG);
        if (!Caps) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto Out;
        }
        CapSids = (void *)(Caps + CapabilityCount);
        if (!NT_SUCCESS(Status = MmCopyFromUser(Caps, Capabilities, CapabilityCount * sizeof(SID_AND_ATTRIBUTES))))
            goto Out;
        for (uint32_t i = 0; i < CapabilityCount; i++) {
            if (!NT_SUCCESS(Status = SepCaptureSid(Caps[i].Sid, CapSids[i])))
                goto Out;
            Caps[i].Sid = CapSids[i];
            // Only enabled capabilities mean anything; the attributes given
            // are not kept.
            Caps[i].Attributes = SE_GROUP_ENABLED;
        }
    }
    if (!NT_SUCCESS(Status = SepReferenceToken(ExistingTokenHandle, TOKEN_DUPLICATE, &Source)))
        goto Out;
    if (Source->TokenType == TokenImpersonation && Source->ImpersonationLevel < SecurityImpersonation) {
        Status = STATUS_BAD_IMPERSONATION_LEVEL;
        goto Out;
    }
    if (!NT_SUCCESS(Status = SeCreateLowBoxToken(Source, Package, CapabilityCount, Caps, &Token)))
        goto Out;
    if (Attributes) {
        ObpHeader(Token)->Attributes = Attributes->Attributes & OBJ_INHERIT;
        if (Attributes->SecurityDescriptor &&
            !NT_SUCCESS(Status = ObpCaptureCreationSecurity(Token, Attributes->SecurityDescriptor))) {
            ObDereferenceObject(Token);
            goto Out;
        }
    }
    HANDLE Handle;
    Status = ObInsertObject(Token, DesiredAccess, UserMode, &Handle);   // consumes the reference
    if (NT_SUCCESS(Status))
        Status = SepReturnHandle(TokenHandle, Handle);
Out:
    if (Source)
        ObDereferenceObject(Source);
    if (Caps)
        ExFreePoolWithTag(Caps, LOWBOX_TAG);
    ExReleaseObjectAttributes(&Captured);
    return Status;
}
