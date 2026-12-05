// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Host stand-ins for the few kernel services that the security code calls,
// so that kernel/se/{access,sd}.c and dll/ntdll/rtlsec.c run unchanged as
// ordinary host code under libFuzzer, AddressSanitizer and UBSan.
//
// The pool maps to malloc (ASan then sees every overflow and leak). "User
// memory" is one region registered by the fuzz target: MmCopyFromUser
// refuses anything outside it, as the real routine refuses unmapped or
// kernel addresses, so a capture that reads past the caller's buffer fails
// cleanly instead of reading host memory.
//
// Built with the kernel headers in freestanding mode; host libc is reached
// through the few prototypes below only.

#include <onoos/se.h>

void *malloc(size_t Size);
void free(void *Block);
void abort(void);
int fflush(void *Stream);
int printf(const char *Format, ...);

static const uint8_t *FuzzUserBase;
static size_t FuzzUserLength;
TOKEN *FuzzCurrentToken;

void FuzzSetUserRegion(const void *Base, size_t Length)
{
    FuzzUserBase = Base;
    FuzzUserLength = Length;
}

NTSTATUS MmCopyFromUser(void *KernelDest, const void *UserSource, size_t Length)
{
    uintptr_t S = (uintptr_t)UserSource, B = (uintptr_t)FuzzUserBase;
    if (!Length)
        return STATUS_SUCCESS;
    if (S < B || S - B > FuzzUserLength || Length > FuzzUserLength - (S - B))
        return STATUS_ACCESS_VIOLATION;
    memcpy(KernelDest, UserSource, Length);
    return STATUS_SUCCESS;
}

void *ExAllocatePoolWithTag(size_t Size, uint32_t Tag)
{
    (void)Tag;
    return malloc(Size ? Size : 1);
}

void *ExAllocatePoolZero(size_t Size, uint32_t Tag)
{
    uint8_t *P = ExAllocatePoolWithTag(Size, Tag);
    if (P)
        memset(P, 0, Size);
    return P;
}

void ExFreePoolWithTag(void *Block, uint32_t Tag)
{
    (void)Tag;
    free(Block);
}

// The fuzzers are single-threaded; the lock only has to be balanced.
LUID SeAllocateLuid(void)
{
    static uint64_t Next = 0x1000;
    Next++;
    LUID L = { (uint32_t)Next, (int32_t)(Next >> 32) };
    return L;
}

void KeAcquireSpinLock(KSPIN_LOCK *Lock, KIRQL *OldIrql)
{
    if (*(volatile uint64_t *)Lock) {
        printf("host_stubs: spin lock %p acquired twice (deadlock in the kernel)\n", (void *)Lock);
        fflush(NULL);
        abort();
    }
    *(volatile uint64_t *)Lock = 1;
    *OldIrql = 0;
}

void KeReleaseSpinLock(KSPIN_LOCK *Lock, KIRQL OldIrql)
{
    (void)OldIrql;
    if (!*(volatile uint64_t *)Lock) {
        printf("host_stubs: spin lock %p released but not held\n", (void *)Lock);
        fflush(NULL);
        abort();
    }
    *(volatile uint64_t *)Lock = 0;
}

NORETURN void KeBugCheck(uint32_t Code, uint64_t P1, uint64_t P2, uint64_t P3, uint64_t P4)
{
    printf("host_stubs: KeBugCheck(0x%x, %llx, %llx, %llx, %llx)\n", Code, (unsigned long long)P1,
           (unsigned long long)P2, (unsigned long long)P3, (unsigned long long)P4);
    fflush(NULL);
    abort();
    for (;;) {}
}

// Tokens of the fuzzers are not objects: referencing is a no-op.
TOKEN *SeReferenceEffectiveToken(void)
{
    return FuzzCurrentToken;
}

TOKEN *SeReferencePrimaryToken(void)
{
    return FuzzCurrentToken;
}

void ObDereferenceObject(void *Object)
{
    (void)Object;
}

// Well-known SIDs used by access.c and sd.c (token.c is not linked).
static SID WellKnown[8];
PSID SeCreatorOwnerSid = &WellKnown[0], SeCreatorGroupSid = &WellKnown[1], SeOwnerRightsSid = &WellKnown[2];
PSID SeWorldSid = &WellKnown[3], SeLocalSystemSid = &WellKnown[4], SeAliasAdminsSid = &WellKnown[5];
PSID SePrincipalSelfSid = &WellKnown[6], SeRestrictedCodeSid = &WellKnown[7];
static uint8_t Packages[2][16];
PSID SeAllAppPackagesSid = Packages[0], SeAllRestrictedAppPackagesSid = Packages[1];

void FuzzInitWellKnownSids(void)
{
    static const SID_IDENTIFIER_AUTHORITY World = SECURITY_WORLD_SID_AUTHORITY;
    static const SID_IDENTIFIER_AUTHORITY Creator = SECURITY_CREATOR_SID_AUTHORITY;
    static const SID_IDENTIFIER_AUTHORITY Nt = SECURITY_NT_AUTHORITY;
    RtlInitializeSid(SeCreatorOwnerSid, &Creator, 1);
    *RtlSubAuthoritySid(SeCreatorOwnerSid, 0) = 0;
    RtlInitializeSid(SeCreatorGroupSid, &Creator, 1);
    *RtlSubAuthoritySid(SeCreatorGroupSid, 0) = 1;
    RtlInitializeSid(SeOwnerRightsSid, &Creator, 1);
    *RtlSubAuthoritySid(SeOwnerRightsSid, 0) = 4;
    RtlInitializeSid(SeWorldSid, &World, 1);
    *RtlSubAuthoritySid(SeWorldSid, 0) = 0;
    RtlInitializeSid(SeLocalSystemSid, &Nt, 1);
    *RtlSubAuthoritySid(SeLocalSystemSid, 0) = 18;
    RtlInitializeSid(SeAliasAdminsSid, &Nt, 1);   // simplified: one sub-authority is enough here
    *RtlSubAuthoritySid(SeAliasAdminsSid, 0) = 32;
    RtlInitializeSid(SePrincipalSelfSid, &Nt, 1);
    *RtlSubAuthoritySid(SePrincipalSelfSid, 0) = 10;
    RtlInitializeSid(SeRestrictedCodeSid, &Nt, 1);
    *RtlSubAuthoritySid(SeRestrictedCodeSid, 0) = 12;
    static const SID_IDENTIFIER_AUTHORITY Package = SECURITY_APP_PACKAGE_AUTHORITY;
    for (int i = 0; i < 2; i++) {
        RtlInitializeSid(Packages[i], &Package, 2);
        *RtlSubAuthoritySid(Packages[i], 0) = SECURITY_APP_PACKAGE_BASE_RID;
        *RtlSubAuthoritySid(Packages[i], 1) = 1 + i;
    }
}

