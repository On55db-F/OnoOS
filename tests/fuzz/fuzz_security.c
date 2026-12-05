// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// libFuzzer target for the security reference monitor: security descriptor
// capture (SeCaptureSecurityDescriptor, user and kernel mode), the access
// check (SeAccessCheck), inheritance (SeAssignSecurity) and the query / set
// paths (SeQuerySecurityDescriptorInfo, SeSetSecurityDescriptorInfo), on
// arbitrary descriptors and arbitrary tokens.
//
// Input layout (everything the fuzzer does not provide reads as zero):
//   [0]      flags: bit0 user mode, bit1 container, bit2 MAXIMUM_ALLOWED,
//            bit3 parent from blob 2, bit4 absolute layout for blob 1
//   [1..4]   desired access, [5..8] previously granted access
//   [9]      token: user SID choice, [10] group count, [11..] group choices
//            and attributes, then 5 bytes of enabled privileges, the
//            integrity RID choice and the mandatory policy
//   then     two length-prefixed descriptor blobs (u16 length each), the
//            object type tree, the SECURITY_INFORMATION byte, and last one
//            AppContainer byte (bit0 confine the token, bit1 package, bits
//            2-3 capability count, bits 4-6 capabilities, bit7 disabled)
//
// Besides memory errors (ASan) and undefined behaviour (UBSan), the target
// checks properties that must hold for every input:
//   - a refused access grants nothing; a granted one never holds generic
//     bits or MAXIMUM_ALLOWED, and holds every right that was asked for;
//   - kernel mode is always granted what it asks;
//   - a descriptor that capture accepted is a valid self-relative one, and
//     capturing it again gives the same bytes;
//   - everything the kernel builds (assign, query, set) is valid too;
//   - confining the token to an AppContainer never grants more.

#include <onoos/se.h>

void abort(void);
int fflush(void *Stream);
int printf(const char *Format, ...);
void FuzzSetUserRegion(const void *Base, size_t Length);
void FuzzInitWellKnownSids(void);
extern TOKEN *FuzzCurrentToken;
void *malloc(size_t Size);
void free(void *Block);

#define CHECK(Cond)                                                             \
    do {                                                                        \
        if (!(Cond)) {                                                          \
            printf("fuzz_security: check failed: %s (line %d)\n", #Cond, __LINE__); \
            fflush(NULL); abort();                                                          \
        }                                                                       \
    } while (0)

typedef struct {
    const uint8_t *Data;
    size_t Size, Pos;
} READER;

static uint8_t U8(READER *R)
{
    return R->Pos < R->Size ? R->Data[R->Pos++] : 0;
}

static uint32_t U32(READER *R)
{
    uint32_t V = 0;
    for (int i = 0; i < 4; i++)
        V |= (uint32_t)U8(R) << (8 * i);
    return V;
}

// Copies the next N input bytes into a fresh, exactly sized heap block so
// that ASan reports any read past the end.
static uint8_t *Blob(READER *R, size_t *Length)
{
    size_t N = U8(R) | (size_t)U8(R) << 8;
    if (N > R->Size - R->Pos)
        N = R->Size - R->Pos;
    uint8_t *B = malloc(N ? N : 1);
    memcpy(B, R->Data + R->Pos, N);
    R->Pos += N;
    *Length = N;
    return B;
}

static const GENERIC_MAPPING Mapping = {
    STANDARD_RIGHTS_READ | 0x0001,
    STANDARD_RIGHTS_WRITE | 0x0002,
    STANDARD_RIGHTS_EXECUTE | 0x0004,
    STANDARD_RIGHTS_REQUIRED | 0x000F,
};

// SID pool for tokens: well-known SIDs, integrity SIDs and a few users.
static uint8_t SidPool[16][SECURITY_MAX_SID_SIZE];

static void InitSidPool(void)
{
    static const SID_IDENTIFIER_AUTHORITY Nt = SECURITY_NT_AUTHORITY;
    static const SID_IDENTIFIER_AUTHORITY Label = SECURITY_MANDATORY_LABEL_AUTHORITY;
    static const uint32_t Rids[5] = { SECURITY_MANDATORY_UNTRUSTED_RID, SECURITY_MANDATORY_LOW_RID,
                                      SECURITY_MANDATORY_MEDIUM_RID, SECURITY_MANDATORY_HIGH_RID,
                                      SECURITY_MANDATORY_SYSTEM_RID };
    PSID Fixed[6] = { SeCreatorOwnerSid, SeCreatorGroupSid, SeOwnerRightsSid, SeWorldSid, SeLocalSystemSid,
                      SeAliasAdminsSid };
    for (int i = 0; i < 6; i++)
        RtlCopySid(SECURITY_MAX_SID_SIZE, SidPool[i], Fixed[i]);
    for (int i = 0; i < 5; i++) {
        RtlInitializeSid(SidPool[6 + i], &Label, 1);
        *RtlSubAuthoritySid(SidPool[6 + i], 0) = Rids[i];
    }
    for (int i = 0; i < 5; i++) {   // S-1-5-21-1-2-3-(1000+i)
        RtlInitializeSid(SidPool[11 + i], &Nt, 5);
        *RtlSubAuthoritySid(SidPool[11 + i], 0) = 21;
        *RtlSubAuthoritySid(SidPool[11 + i], 1) = 1;
        *RtlSubAuthoritySid(SidPool[11 + i], 2) = 2;
        *RtlSubAuthoritySid(SidPool[11 + i], 3) = 3;
        *RtlSubAuthoritySid(SidPool[11 + i], 4) = 1000 + i;
    }
}

// Two packages and two capabilities for AppContainer tokens.
static uint8_t BoxSids[4][SECURITY_MAX_SID_SIZE];
static SID_AND_ATTRIBUTES BoxCaps[3];

static void InitBoxSids(void)
{
    static const SID_IDENTIFIER_AUTHORITY Package = SECURITY_APP_PACKAGE_AUTHORITY;
    for (int i = 0; i < 4; i++) {
        RtlInitializeSid(BoxSids[i], &Package, 2);
        *RtlSubAuthoritySid(BoxSids[i], 0) = i < 2 ? SECURITY_APP_PACKAGE_BASE_RID : SECURITY_CAPABILITY_BASE_RID;
        *RtlSubAuthoritySid(BoxSids[i], 1) = 100 + i;
    }
}

static bool IsIntegrity(int Index)
{
    return Index >= 6 && Index < 11;
}

typedef struct {
    TOKEN Token;
    SID_AND_ATTRIBUTES Groups[9];
    SID_AND_ATTRIBUTES Restricted[4];
    LUID_AND_ATTRIBUTES Privileges[40];
    uint8_t DefaultDacl[64];
} FUZZ_TOKEN;

static void BuildToken(READER *R, FUZZ_TOKEN *T)
{
    memset(T, 0, sizeof(*T));
    TOKEN *K = &T->Token;
    K->TokenType = TokenPrimary;
    K->IntegrityLevelIndex = UINT32_MAX;
    K->MandatoryPolicy = U8(R) & 3;
    T->Groups[0].Sid = SidPool[11 + U8(R) % 5];
    T->Groups[0].Attributes = U8(R) & SE_GROUP_USE_FOR_DENY_ONLY;
    uint32_t Count = 1 + U8(R) % 9;
    for (uint32_t i = 1; i < Count; i++) {
        int Which = U8(R) % 16;
        T->Groups[i].Sid = SidPool[Which];
        T->Groups[i].Attributes = U32(R);
        if (IsIntegrity(Which)) {
            T->Groups[i].Attributes = SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED;
            if (K->IntegrityLevelIndex == UINT32_MAX)
                K->IntegrityLevelIndex = i;
        }
    }
    K->UserAndGroupCount = Count;
    K->UserAndGroups = T->Groups;
    K->DefaultOwnerIndex = U8(R) % Count;
    K->PrimaryGroupIndex = U8(R) % Count;
    if (IsIntegrity((int)(((uint8_t *)T->Groups[K->DefaultOwnerIndex].Sid - SidPool[0]) / SECURITY_MAX_SID_SIZE)))
        K->DefaultOwnerIndex = 0;

    uint64_t Enabled = U32(R) | (uint64_t)U8(R) << 32;
    for (uint32_t p = SE_MIN_WELL_KNOWN_PRIVILEGE; p <= SE_MAX_WELL_KNOWN_PRIVILEGE; p++) {
        LUID_AND_ATTRIBUTES *L = &T->Privileges[K->PrivilegeCount++];
        L->Luid.LowPart = p;
        L->Attributes = (Enabled >> p) & 1 ? SE_PRIVILEGE_ENABLED : 0;
    }
    K->Privileges = T->Privileges;

    uint8_t RestrictedCount = U8(R) % 8;     // 0..3: restricted token, else none
    if (RestrictedCount && RestrictedCount < 4) {
        for (uint32_t i = 0; i < RestrictedCount; i++) {
            T->Restricted[i].Sid = SidPool[U8(R) % 16];
            T->Restricted[i].Attributes = SE_GROUP_ENABLED | SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT;
        }
        K->RestrictedSidCount = RestrictedCount;
        K->RestrictedSids = T->Restricted;
    }

    if (U8(R) & 1) {
        ACL *Acl = (ACL *)T->DefaultDacl;
        RtlCreateAcl(Acl, sizeof(T->DefaultDacl), ACL_REVISION);
        RtlAddAccessAllowedAce(Acl, ACL_REVISION, GENERIC_ALL, T->Groups[0].Sid);
        K->DefaultDacl = Acl;
    }
}

static void CheckBuilt(PSECURITY_DESCRIPTOR Sd)
{
    ULONG Length = RtlLengthSecurityDescriptor(Sd);
    CHECK(RtlValidRelativeSecurityDescriptor(Sd, Length, 0));
    CHECK(RtlValidSecurityDescriptor(Sd));
}

static void CheckAccess(PSECURITY_DESCRIPTOR Sd, TOKEN *Token, ACCESS_MASK Desired, ACCESS_MASK Previous,
                        KPROCESSOR_MODE Mode)
{
    ACCESS_MASK Granted = 0xDEADBEEF;
    NTSTATUS Status = 0x12345678;
    uint32_t Used = 0;
    bool Ok = SeAccessCheck(Sd, Token, Desired, Previous, &Mapping, Mode, &Granted, &Status, &Used);
    CHECK(Ok == NT_SUCCESS(Status));
    if (!Ok) {
        CHECK(Granted == 0);
        CHECK(Status == STATUS_ACCESS_DENIED || Status == STATUS_PRIVILEGE_NOT_HELD);
        CHECK(Mode == UserMode);
        return;
    }
    ACCESS_MASK Wanted = Desired;
    RtlMapGenericMask(&Wanted, &Mapping);
    Wanted &= ~MAXIMUM_ALLOWED;
    CHECK((Granted & Wanted) == Wanted);
    CHECK((Granted & ~Previous & (GENERIC_ALL | GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | MAXIMUM_ALLOWED)) == 0);
    // ACCESS_SYSTEM_SECURITY only through SeSecurityPrivilege (or when asked
    // for in kernel mode / previously granted).
    if (Mode == UserMode && Sd && (Granted & ~Previous & ACCESS_SYSTEM_SECURITY))
        CHECK((Wanted & ACCESS_SYSTEM_SECURITY) && (Used & SE_USED_SECURITY_PRIVILEGE));
    CHECK(Token->Lock == 0);

    // Asking again for only what was granted (no MAXIMUM_ALLOWED) succeeds.
    if (Mode == UserMode && Sd && !(Previous & ~Granted)) {
        ACCESS_MASK Again = 0;
        NTSTATUS S2;
        bool Ok2 = SeAccessCheck(Sd, Token, Granted & ~Previous, Previous, &Mapping, Mode, &Again, &S2, NULL);
        CHECK(Ok2);
    }
}

// SeAccessCheckByType over a fuzzed object type tree.
static void CheckByType(READER *R, PSECURITY_DESCRIPTOR Sd, TOKEN *Token, ACCESS_MASK Desired,
                        ACCESS_MASK Previous, KPROCESSOR_MODE Mode)
{
    static SE_OBJECT_TYPE_NODE Nodes[8];
    uint32_t Count = U8(R) % 9;
    for (uint32_t i = 0; i < Count; i++) {
        Nodes[i].Level = U8(R) % 6;
        memset(&Nodes[i].Guid, 0, sizeof(Nodes[i].Guid));
        ((uint8_t *)&Nodes[i].Guid)[0] = U8(R) % 4;   // few GUIDs, so ACEs can name them
    }
    bool ResultList = U8(R) & 1;
    ACCESS_MASK Granted[8];
    NTSTATUS Status[8];
    for (int i = 0; i < 8; i++) {
        Granted[i] = 0xDEADBEEF;
        Status[i] = 0x12345678;
    }
    bool ValidTree = !Count || SepValidObjectTypeList(Nodes, Count);
    NTSTATUS S = SeAccessCheckByType(Sd, SePrincipalSelfSid, Token, Desired, Previous, Count ? Nodes : NULL, Count,
                                     &Mapping, Mode, ResultList, Granted, Status, NULL);
    if (!ValidTree) {
        CHECK(S == STATUS_INVALID_PARAMETER);
        return;
    }
    CHECK(NT_SUCCESS(S));
    uint32_t Results = ResultList && Count ? Count : 1;
    for (uint32_t i = 0; i < Results; i++) {
        if (!NT_SUCCESS(Status[i])) {
            CHECK(Granted[i] == 0);
            CHECK(Mode == UserMode);
            continue;
        }
        CHECK((Granted[i] & ~Previous & (GENERIC_ALL | GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | MAXIMUM_ALLOWED)) == 0);
    }
    CHECK(Token->Lock == 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static bool Ready;
    if (!Ready) {
        FuzzInitWellKnownSids();
        InitSidPool();
        InitBoxSids();
        Ready = true;
    }
    READER R = { Data, Size, 0 };
    uint8_t Flags = U8(&R);
    KPROCESSOR_MODE Mode = (Flags & 1) ? UserMode : KernelMode;
    bool Container = Flags & 2;
    ACCESS_MASK Desired = U32(&R) | ((Flags & 4) ? MAXIMUM_ALLOWED : 0);
    ACCESS_MASK Previous = U32(&R) & ~(GENERIC_ALL | GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | MAXIMUM_ALLOWED);

    static FUZZ_TOKEN Ft;
    BuildToken(&R, &Ft);
    TOKEN *Token = &Ft.Token;
    FuzzCurrentToken = Token;

    size_t L1, L2;
    uint8_t *B1 = Blob(&R, &L1);
    uint8_t *B2 = Blob(&R, &L2);

    // 1. Capture blob 1 as user memory. Kernel-mode capture is only for
    // descriptors the kernel already trusts: use it on what the Rtl
    // validator accepted.
    PSECURITY_DESCRIPTOR Sd1 = NULL, Sd2 = NULL;
    FuzzSetUserRegion(B1, L1);
    NTSTATUS S1 = SeCaptureSecurityDescriptor(B1, UserMode, &Sd1);
    if (NT_SUCCESS(S1)) {
        CheckBuilt(Sd1);
        PSECURITY_DESCRIPTOR Again = NULL;
        CHECK(NT_SUCCESS(SeCaptureSecurityDescriptor(Sd1, KernelMode, &Again)));
        ULONG La = RtlLengthSecurityDescriptor(Again), Lb = RtlLengthSecurityDescriptor(Sd1);
        CHECK(La == Lb && memcmp(Again, Sd1, La) == 0);
        SeReleaseSecurityDescriptor(Again);
    }
    if (L1 >= sizeof(SECURITY_DESCRIPTOR_RELATIVE) && RtlValidRelativeSecurityDescriptor(B1, (ULONG)L1, 0)) {
        PSECURITY_DESCRIPTOR K = NULL;
        if (NT_SUCCESS(SeCaptureSecurityDescriptor(B1, KernelMode, &K))) {
            CheckBuilt(K);
            SeReleaseSecurityDescriptor(K);
        }
    }

    FuzzSetUserRegion(B2, L2);
    if (!NT_SUCCESS(SeCaptureSecurityDescriptor(B2, UserMode, &Sd2)))
        Sd2 = NULL;
    else
        CheckBuilt(Sd2);

    // 2. Access checks on what was captured (and on no descriptor at all).
    CheckAccess(Sd1, Token, Desired, Previous, Mode);
    CheckAccess(Sd2, Token, Desired, Previous, Mode);
    CheckAccess(Sd1, Token, Desired, Previous, KernelMode);
    CheckByType(&R, Sd1, Token, Desired, Previous, Mode);

    // 3. Inheritance: a new object under Sd2 (parent) with Sd1 explicit.
    PSECURITY_DESCRIPTOR New = NULL;
    if (NT_SUCCESS(SeAssignSecurity((Flags & 8) ? Sd2 : NULL, Sd1, &New, Container, Token, &Mapping, Mode))) {
        CheckBuilt(New);
        CheckAccess(New, Token, Desired, Previous, Mode);
    }

    // 4. Query and set.
    SECURITY_INFORMATION Info = U8(&R) & 0x0F;
    if (New) {
        PSECURITY_DESCRIPTOR Q = NULL;
        if (NT_SUCCESS(SeQuerySecurityDescriptorInfo(New, Info, &Q))) {
            CheckBuilt(Q);
            SeReleaseSecurityDescriptor(Q);
        }
        if (Sd2) {
            PSECURITY_DESCRIPTOR S = NULL;
            if (NT_SUCCESS(SeSetSecurityDescriptorInfo(New, Info, Sd2, Token, &Mapping, Mode, &S))) {
                CheckBuilt(S);
                CheckAccess(S, Token, Desired, Previous, Mode);
                SeReleaseSecurityDescriptor(S);
            }
            // Auto-inheritance: the parent Sd2 changed. The result is
            // well formed and recomputing it again changes nothing.
            PSECURITY_DESCRIPTOR A = NULL, B = NULL;
            if (NT_SUCCESS(SeComputeInheritedSecurity(Sd2, New, Container, Info & 1, &Mapping, &A)) && A) {
                CheckBuilt(A);
                if (NT_SUCCESS(SeComputeInheritedSecurity(Sd2, A, Container, Info & 1, &Mapping, &B)) && B)
                    CHECK(SeSameSecurityDescriptor(A, B));
                SeReleaseSecurityDescriptor(B);
                SeReleaseSecurityDescriptor(A);
            }
        }
        SeReleaseSecurityDescriptor(New);
    }

    // 5. AppContainer (read last, so older seeds keep their meaning): the
    // same token confined to a package never gets more than without it.
    uint8_t Box = U8(&R);
    if (Box & 1) {
        Token->AppContainerSid = BoxSids[(Box >> 1) & 1];
        Token->CapabilityCount = (Box >> 2) & 3;
        Token->Capabilities = BoxCaps;
        for (int i = 0; i < 3; i++) {
            BoxCaps[i].Sid = BoxSids[2 + ((Box >> (4 + i)) & 1)];
            BoxCaps[i].Attributes = (Box & 0x80) ? 0 : SE_GROUP_ENABLED;
        }
        PSECURITY_DESCRIPTOR Sds[2] = { Sd1, Sd2 };
        for (int i = 0; i < 2; i++) {
            ACCESS_MASK InBox = 0, Outside = 0;
            NTSTATUS S1b, S2b;
            CheckAccess(Sds[i], Token, Desired, Previous, Mode);
            bool OkBox = SeAccessCheck(Sds[i], Token, Desired, Previous, &Mapping, Mode, &InBox, &S1b, NULL);
            Token->AppContainerSid = NULL;
            bool OkOut = SeAccessCheck(Sds[i], Token, Desired, Previous, &Mapping, Mode, &Outside, &S2b, NULL);
            Token->AppContainerSid = BoxSids[(Box >> 1) & 1];
            CHECK(!OkBox || OkOut);
            CHECK(!(InBox & ~Outside));
        }
        Token->AppContainerSid = NULL;
        Token->CapabilityCount = 0;
    }

    SeReleaseSecurityDescriptor(Sd1);
    SeReleaseSecurityDescriptor(Sd2);
    free(B1);
    free(B2);
    CHECK(Token->Lock == 0);
    return 0;
}
