// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// libFuzzer target for the Rtl SID / ACL / security descriptor routines of
// dll/ntdll/rtlsec.c (shared by ntdll and the kernel). The input is used as
// raw SIDs, ACLs and self-relative descriptors in exactly sized heap
// blocks, so that AddressSanitizer reports any read or write outside them.
//
// Properties checked for every input:
//   - a buffer the validators accept can be walked (RtlGetAce for every
//     index, RtlLengthSid / RtlLengthSecurityDescriptor) without leaving it;
//   - converting the parts to a self-relative descriptor gives a valid one
//     of exactly the announced length;
//   - adding ACEs to a valid ACL never writes past AclSize and keeps it
//     valid.

#include <onoos/rtlsec.h>

void abort(void);
int fflush(void *Stream);
int printf(const char *Format, ...);
void *malloc(size_t Size);
void free(void *Block);
void FuzzInitWellKnownSids(void);
void FuzzSetUserRegion(const void *Base, size_t Length);
void *memcpy(void *D, const void *S, size_t N);
void *memset(void *D, int V, size_t N);
int memcmp(const void *A, const void *B, size_t N);

#define CHECK(Cond)                                                            \
    do {                                                                       \
        if (!(Cond)) {                                                         \
            printf("fuzz_rtlsec: check failed: %s (line %d)\n", #Cond, __LINE__); \
            fflush(NULL); abort();                                                         \
        }                                                                      \
    } while (0)

static uint8_t *Copy(const uint8_t *Data, size_t Size)
{
    uint8_t *B = malloc(Size ? Size : 1);
    memcpy(B, Data, Size);
    return B;
}

static void WalkAcl(ACL *Acl)
{
    for (ULONG i = 0; i < Acl->AceCount; i++) {
        void *Ace = NULL;
        CHECK(NT_SUCCESS(RtlGetAce(Acl, i, &Ace)));
        CHECK((uint8_t *)Ace >= (uint8_t *)Acl + sizeof(ACL));
        CHECK((uint8_t *)Ace + ((ACE_HEADER *)Ace)->AceSize <= (uint8_t *)Acl + Acl->AclSize);
    }
    void *None;
    CHECK(!NT_SUCCESS(RtlGetAce(Acl, Acl->AceCount, &None)));
}

static void FuzzSid(const uint8_t *Data, size_t Size)
{
    if (Size < 2)
        return;
    uint8_t *B = Copy(Data, Size);
    // RtlValidSid only reads the header: callers check the length.
    if (RtlValidSid(B) && RtlLengthSid(B) <= Size) {
        uint8_t Out[SECURITY_MAX_SID_SIZE];
        CHECK(NT_SUCCESS(RtlCopySid(sizeof(Out), Out, B)));
        CHECK(RtlEqualSid(Out, B));
    }
    free(B);
}

static void FuzzAcl(const uint8_t *Data, size_t Size)
{
    if (Size < sizeof(ACL))
        return;
    uint8_t *B = Copy(Data, Size);
    ACL *Acl = (ACL *)B;
    if (Acl->AclSize <= Size && RtlValidAcl(Acl)) {
        WalkAcl(Acl);
        // Grow it: a copy with room for more ACEs, then add some.
        size_t Room = Acl->AclSize + 3 * (8 + SECURITY_MAX_SID_SIZE);
        if (Room <= 0xFFFC) {
            uint8_t *G = malloc(Room);
            memset(G, 0xCC, Room);
            memcpy(G, Acl, Acl->AclSize);
            ACL *Grown = (ACL *)G;
            Grown->AclSize = (uint16_t)(Room & ~3u);
            uint8_t Sid[SECURITY_MAX_SID_SIZE];
            static const SID_IDENTIFIER_AUTHORITY Label = SECURITY_MANDATORY_LABEL_AUTHORITY;
            RtlInitializeSid(Sid, &Label, 1);
            *RtlSubAuthoritySid(Sid, 0) = 0x2000;
            uint8_t Flags = Size > 8 ? Data[8] : 0;
            RtlAddAccessAllowedAceEx(Grown, ACL_REVISION, Flags & 0x1F, 0x1234, Sid);
            RtlAddAccessDeniedAceEx(Grown, ACL_REVISION, Flags & 0x1F, 0x4321, Sid);
            RtlAddMandatoryAce(Grown, ACL_REVISION, Flags & 0x0F, Sid, SYSTEM_MANDATORY_LABEL_ACE_TYPE, 1);
            CHECK(RtlValidAcl(Grown));
            WalkAcl(Grown);
            free(G);
        }
    }
    // RtlGetAce must stay inside AclSize even on invalid ACLs (when the
    // header itself fits).
    if (Acl->AclSize <= Size) {
        for (ULONG i = 0; i < Acl->AceCount && i < 64; i++) {
            void *Ace;
            if (!NT_SUCCESS(RtlGetAce(Acl, i, &Ace)))
                break;
            CHECK((uint8_t *)Ace + sizeof(ACE_HEADER) <= B + Acl->AclSize);
        }
    }
    free(B);
}

static void FuzzRelativeSd(const uint8_t *Data, size_t Size, SECURITY_INFORMATION Required)
{
    uint8_t *B = Copy(Data, Size);
    if (RtlValidRelativeSecurityDescriptor(B, (ULONG)Size, Required)) {
        CHECK(RtlValidSecurityDescriptor(B));
        RtlLengthSecurityDescriptor(B);   // reads the parts: must stay in bounds

        // Through the absolute form and back.
        SECURITY_DESCRIPTOR Abs;
        CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Abs, SECURITY_DESCRIPTOR_REVISION)));
        PSID Owner, Group;
        BOOLEAN Present, Defaulted;
        ACL *Dacl = NULL, *Sacl = NULL;
        RtlGetOwnerSecurityDescriptor(B, &Owner, &Defaulted);
        RtlGetGroupSecurityDescriptor(B, &Group, &Defaulted);
        RtlSetOwnerSecurityDescriptor(&Abs, Owner, Defaulted);
        RtlSetGroupSecurityDescriptor(&Abs, Group, Defaulted);
        RtlGetDaclSecurityDescriptor(B, &Present, &Dacl, &Defaulted);
        if (Present)
            RtlSetDaclSecurityDescriptor(&Abs, true, Dacl, Defaulted);
        RtlGetSaclSecurityDescriptor(B, &Present, &Sacl, &Defaulted);
        if (Present)
            RtlSetSaclSecurityDescriptor(&Abs, true, Sacl, Defaulted);
        if (Dacl && (((SECURITY_DESCRIPTOR_RELATIVE *)B)->Control & SE_DACL_PRESENT))
            WalkAcl(Dacl);

        ULONG Length = 0;
        CHECK(RtlAbsoluteToSelfRelativeSD(&Abs, NULL, &Length) == STATUS_BUFFER_TOO_SMALL);
        // RtlLengthSecurityDescriptor of an absolute descriptor counts the larger
        // absolute header, so it may only be bigger.
        CHECK(Length <= RtlLengthSecurityDescriptor(&Abs));
        uint8_t *Rel = malloc(Length);
        ULONG Length2 = Length;
        CHECK(NT_SUCCESS(RtlAbsoluteToSelfRelativeSD(&Abs, Rel, &Length2)));
        CHECK(Length2 == Length);
        CHECK(RtlValidRelativeSecurityDescriptor(Rel, Length, Required));
        CHECK(RtlLengthSecurityDescriptor(Rel) == Length);
        free(Rel);
    }
    free(B);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static bool Ready;
    if (!Ready) {
        FuzzInitWellKnownSids();
        Ready = true;
    }
    if (Size < 1)
        return 0;
    uint8_t Selector = Data[0];
    Data++;
    Size--;
    switch (Selector % 3) {
    case 0: FuzzSid(Data, Size); break;
    case 1: FuzzAcl(Data, Size); break;
    case 2: FuzzRelativeSd(Data, Size, (Selector >> 2) & 0x0F); break;
    }
    return 0;
}
