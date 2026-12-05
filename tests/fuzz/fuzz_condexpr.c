// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// libFuzzer target for conditional ACEs: the expression evaluator
// (kernel/se/condexpr.c) on arbitrary expressions, with token security
// attributes captured by kernel/se/claims.c from a fuzzed description and
// a fuzzed SYSTEM_RESOURCE_ATTRIBUTE_ACE in the SACL; then the whole access
// check on a DACL holding the expression as an allow and as a deny ACE.
//
// Input layout: [0] flags (bit0 deny, bit1 claims, bit2 resource ACE,
// bits 3-4 pass), [1] claim choice, [2..3] resource data length N, N bytes
// of resource attribute data, then the expression (the "artx" signature is
// added when bit5 of the flags is set).
//
// Checked for every input: no memory error or undefined behaviour, the
// result is TRUE, FALSE or UNKNOWN, evaluating twice gives the same result,
// and through SeAccessCheck an allow ACE never grants when its expression
// is not TRUE while a deny ACE never lets through when it is not FALSE.

#include "../../kernel/se/sep.h"

void abort(void);
int fflush(void *Stream);
int printf(const char *Format, ...);
void *malloc(size_t Size);
void free(void *Block);
void FuzzInitWellKnownSids(void);

#define CHECK(Cond)                                                                   \
    do {                                                                              \
        if (!(Cond)) {                                                                \
            printf("fuzz_condexpr: check failed: %s (line %d)\n", #Cond, __LINE__); \
            fflush(NULL);                                                             \
            abort();                                                                  \
        }                                                                             \
    } while (0)

static const GENERIC_MAPPING Mapping = { 0x20001, 0x20002, 0x20004, 0xF000F };

static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[5]; } User = {
    SID_REVISION, 5, SECURITY_NT_AUTHORITY, { 21, 1, 2, 3, 1001 }
};
static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[2]; } Users = {
    SID_REVISION, 2, SECURITY_NT_AUTHORITY, { 32, 545 }
};
static struct { uint8_t R, C; SID_IDENTIFIER_AUTHORITY A; uint32_t S[1]; } Medium = {
    SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_MEDIUM_RID }
};

static SEP_CLAIMS *MakeClaims(uint8_t Choice)
{
    static const WCHAR N0[] = u"Clearance", N1[] = u"Project", N2[] = u"Sid", N3[] = u"Blob", N4[] = u"Flag";
    static const WCHAR S0[] = u"Alpha", S1[] = u"beta";
    static int64_t Ints[3] = { 3, -7, 0x7FFFFFFFFFFFFFFF };
    static uint64_t Bool = 1;
    static WCHAR *Strings[2] = { (WCHAR *)S0, (WCHAR *)S1 };
    static uint8_t Bytes[3] = { 1, 2, 3 };
    static CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE Sids[2], Octets[1];
    Sids[0] = (CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE){ &User, RtlLengthSid(&User) };
    Sids[1] = (CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE){ &Users, RtlLengthSid(&Users) };
    Octets[0] = (CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE){ Bytes, 3 };
    CLAIM_SECURITY_ATTRIBUTE_V1 A[5] = { 0 };
    A[0] = (CLAIM_SECURITY_ATTRIBUTE_V1){ (WCHAR *)N0, CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64, 0, 0, 1 + (Choice & 1) * 2,
                                          { .pInt64 = Ints } };
    A[1] = (CLAIM_SECURITY_ATTRIBUTE_V1){ (WCHAR *)N1, CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING, 0,
                                          (Choice & 2) ? CLAIM_SECURITY_ATTRIBUTE_VALUE_CASE_SENSITIVE : 0, 2,
                                          { .ppString = Strings } };
    A[2] = (CLAIM_SECURITY_ATTRIBUTE_V1){ (WCHAR *)N2, CLAIM_SECURITY_ATTRIBUTE_TYPE_SID, 0,
                                          (Choice & 4) ? CLAIM_SECURITY_ATTRIBUTE_USE_FOR_DENY_ONLY : 0, 2,
                                          { .pOctetString = Sids } };
    A[3] = (CLAIM_SECURITY_ATTRIBUTE_V1){ (WCHAR *)N3, CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING, 0,
                                          (Choice & 8) ? CLAIM_SECURITY_ATTRIBUTE_DISABLED : 0, 1,
                                          { .pOctetString = Octets } };
    A[4] = (CLAIM_SECURITY_ATTRIBUTE_V1){ (WCHAR *)N4, CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN, 0, 0, 1,
                                          { .pUint64 = &Bool } };
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION Info = { CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1, 0,
                                                   1 + (Choice >> 4) % 5, A };
    SEP_CLAIMS *Claims = NULL;
    CHECK(NT_SUCCESS(SepCaptureClaims(&Info, KernelMode, &Claims)) && Claims);
    return Claims;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static bool Ready;
    if (!Ready) {
        FuzzInitWellKnownSids();
        Ready = true;
    }
    if (Size < 4)
        return 0;
    uint8_t Flags = Data[0], Choice = Data[1];
    size_t ResourceLength = Data[2] | (size_t)Data[3] << 8;
    Data += 4, Size -= 4;
    if (ResourceLength > Size)
        ResourceLength = Size;
    const uint8_t *Resource = Data;
    Data += ResourceLength, Size -= ResourceLength;

    // The expression in its own exact-size block (ASan sees overreads).
    size_t Length = Size + ((Flags & 0x20) ? 4 : 0);
    uint8_t *Expr = malloc(Length ? Length : 1);
    if (Flags & 0x20) {
        uint32_t Sig = CONDITIONAL_ACE_SIGNATURE;
        memcpy(Expr, &Sig, 4);
        memcpy(Expr + 4, Data, Size);
    } else {
        memcpy(Expr, Data, Size);
    }

    // Token: user, Users (enabled), Everyone deny-only, medium.
    SID_AND_ATTRIBUTES Groups[4] = {
        { &User, 0 },
        { &Users, SE_GROUP_ENABLED },
        { SeWorldSid, SE_GROUP_USE_FOR_DENY_ONLY },
        { &Medium, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED },
    };
    static TOKEN Token;
    memset(&Token, 0, sizeof(Token));
    Token.UserAndGroups = Groups;
    Token.UserAndGroupCount = 4;
    Token.IntegrityLevelIndex = 3;
    Token.MandatoryPolicy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
    Token.TokenType = TokenPrimary;
    Token.RestrictedSids = &Groups[1];
    Token.RestrictedSidCount = ((Flags >> 3) & 3) == 1 ? 1 : 0;
    if (Flags & 2)
        Token.Claims = MakeClaims(Choice);

    // SACL with one resource attribute ACE carrying the fuzzed data.
    uint8_t *Sacl = NULL;
    if (Flags & 4) {
        uint32_t AceSize = (uint32_t)((8 + RtlLengthSid(SeWorldSid) + ResourceLength + 3) & ~3u);
        if (AceSize + sizeof(ACL) <= 0xFFFC) {
            Sacl = malloc(sizeof(ACL) + AceSize);
            RtlCreateAcl((ACL *)Sacl, sizeof(ACL) + AceSize, ACL_REVISION);
            ACCESS_ALLOWED_ACE *Ace = (ACCESS_ALLOWED_ACE *)(Sacl + sizeof(ACL));
            memset(Ace, 0, AceSize);
            Ace->Header.AceType = SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE;
            Ace->Header.AceSize = (uint16_t)AceSize;
            memcpy(&Ace->SidStart, SeWorldSid, RtlLengthSid(SeWorldSid));
            memcpy((uint8_t *)&Ace->SidStart + RtlLengthSid(SeWorldSid), Resource, ResourceLength);
            ((ACL *)Sacl)->AceCount = 1;
            CHECK(RtlValidAcl((ACL *)Sacl));
        }
    }

    bool Deny = Flags & 1;
    SEP_COND_ENV Env = { &Token, Token.Claims, (ACL *)Sacl, 0, Deny };
    SEP_COND R1 = SepEvaluateCondition(Expr, (uint32_t)Length, &Env);
    SEP_COND R2 = SepEvaluateCondition(Expr, (uint32_t)Length, &Env);
    CHECK(R1 == SEP_COND_TRUE || R1 == SEP_COND_FALSE || R1 == SEP_COND_UNKNOWN);
    CHECK(R1 == R2);

    // Through the access check: Everyone (deny-only in the token, so the
    // allow ACE names Users).
    if (Length <= 0x8000 && !Token.RestrictedSidCount) {
        uint32_t AceSize = (uint32_t)((8 + RtlLengthSid(&Users) + Length + 3) & ~3u);
        uint8_t *Dacl = malloc(sizeof(ACL) + AceSize + 32);
        RtlCreateAcl((ACL *)Dacl, sizeof(ACL) + AceSize + 32, ACL_REVISION);
        ACCESS_ALLOWED_ACE *Ace = (ACCESS_ALLOWED_ACE *)(Dacl + sizeof(ACL));
        memset(Ace, 0, AceSize);
        Ace->Header.AceType = Deny ? ACCESS_DENIED_CALLBACK_ACE_TYPE : ACCESS_ALLOWED_CALLBACK_ACE_TYPE;
        Ace->Header.AceSize = (uint16_t)AceSize;
        Ace->Mask = 0x1;
        memcpy(&Ace->SidStart, &Users, RtlLengthSid(&Users));
        memcpy((uint8_t *)&Ace->SidStart + RtlLengthSid(&Users), Expr, Length);
        ((ACL *)Dacl)->AceCount = 1;
        if (Deny)
            RtlAddAccessAllowedAce((ACL *)Dacl, ACL_REVISION, 0x1, &Users);
        if (RtlValidAcl((ACL *)Dacl)) {
            SECURITY_DESCRIPTOR Abs;
            RtlCreateSecurityDescriptor(&Abs, SECURITY_DESCRIPTOR_REVISION);
            RtlSetOwnerSecurityDescriptor(&Abs, SeLocalSystemSid, false);
            RtlSetDaclSecurityDescriptor(&Abs, true, (ACL *)Dacl, false);
            if (Sacl)
                RtlSetSaclSecurityDescriptor(&Abs, true, (ACL *)Sacl, false);
            PSECURITY_DESCRIPTOR Sd = NULL;
            if (NT_SUCCESS(SepMakeCountedDescriptor(&Abs, &Sd))) {
                ACCESS_MASK Granted;
                NTSTATUS Status;
                bool Ok = SeAccessCheck(Sd, &Token, 0x1, 0, &Mapping, UserMode, &Granted, &Status, NULL);
                // The DACL evaluation sees the expression in the same state.
                SEP_COND_ENV E2 = { &Token, Token.Claims, (ACL *)Sacl, 0, Deny };
                SEP_COND R = SepEvaluateCondition(Expr, (uint32_t)Length, &E2);
                if (Deny)
                    CHECK(Ok == (R == SEP_COND_FALSE));
                else
                    CHECK(Ok == (R == SEP_COND_TRUE));
                SeReleaseSecurityDescriptor(Sd);
            }
        }
        free(Dacl);
    }

    SepReleaseClaims(Token.Claims);
    free(Sacl);
    free(Expr);
    CHECK(Token.Lock == 0);
    return 0;
}
