// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Conditional ACEs: the evaluation of the conditional expressions carried
// by callback ACEs.
//
// Written from the [MS-DTYP] specification, section 2.4.4.17 ("Conditional
// ACEs": binary format, tokens, literal and attribute operands, operator
// semantics and three-valued logic) and the Microsoft Learn pages on
// conditional ACEs and claims (CLAIM_SECURITY_ATTRIBUTE_V1 /
// CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1).
//
// The expression is postfix: operands are pushed, operators pop theirs and
// push a result. The result is TRUE, FALSE or UNKNOWN. An allow ACE applies
// only when its expression is TRUE; a deny ACE applies unless its
// expression is FALSE (UNKNOWN denies), so that a missing attribute or a
// malformed expression never opens anything. Any malformed expression
// evaluates to UNKNOWN.
//
// Attributes:
//   - local (0xF8) and user (0xF9) attributes are the token's security
//     attributes (NtSetInformationToken(TokenSecurityAttributes)); OnoOS has
//     no domain claims, so both name the same set;
//   - resource attributes (0xFA) come from the SYSTEM_RESOURCE_ATTRIBUTE_ACEs
//     of the object's SACL;
//   - device attributes (0xFB) and device groups do not exist on OnoOS:
//     they are always unknown.
//   A disabled token attribute is absent; a deny-only one is seen by deny
//   ACEs only (OnoOS's reading of CLAIM_SECURITY_ATTRIBUTE_USE_FOR_DENY_ONLY).
//
// Bounds: no allocation and no recursion. The operand stack has
// SEP_COND_MAX_DEPTH entries; composites hold at most SEP_COND_MAX_ELEMENTS
// literals and cannot nest; every read is checked against the ACE's end.
// Comparisons are O(n * m) over at most 64-value sets.
//
// OnoOS choices where the specification leaves room: string comparisons
// fold ASCII letters only (unless the attribute is case sensitive); SIDs
// and octet strings support == and != only; ordering a multi-valued
// operand is UNKNOWN; integers of either signedness compare exactly.

#include <onoos/se.h>
#include "sep.h"

#define SEP_COND_MAX_DEPTH    16
#define SEP_COND_MAX_ELEMENTS 64

// --- Values ---------------------------------------------------------------------------

enum { VT_INT = 1, VT_STRING, VT_SID, VT_OCTET };

typedef struct {
    uint8_t Type;
    bool Unsigned;
    bool CaseSensitive;
    int64_t Int;
    const uint8_t *Ptr;                 // VT_STRING (UTF-16LE, maybe unaligned), VT_SID, VT_OCTET
    uint32_t Length;                    // bytes
} SEP_VALUE;

enum { OP_BOOL = 1, OP_LITERAL, OP_COMPOSITE, OP_CLAIM, OP_RESOURCE, OP_ABSENT };
enum { R_FALSE = SEP_COND_FALSE, R_TRUE = SEP_COND_TRUE, R_UNKNOWN = SEP_COND_UNKNOWN };

typedef struct {
    uint8_t Kind;
    uint8_t Result;                     // OP_BOOL
    bool Attribute;                     // came from an attribute name (OP_CLAIM, OP_RESOURCE, OP_ABSENT)
    const uint8_t *Ptr;                 // OP_LITERAL: the literal token; OP_COMPOSITE: its elements;
                                        // OP_RESOURCE: the relative attribute
    uint32_t Length;                    // bytes available at Ptr
    const SEP_CLAIM *Claim;             // OP_CLAIM
} OPERAND;

static uint32_t Le32(const uint8_t *P)
{
    return (uint32_t)P[0] | ((uint32_t)P[1] << 8) | ((uint32_t)P[2] << 16) | ((uint32_t)P[3] << 24);
}

static uint64_t Le64(const uint8_t *P)
{
    return (uint64_t)Le32(P) | ((uint64_t)Le32(P + 4) << 32);
}

static uint16_t Le16(const uint8_t *P)
{
    return (uint16_t)(P[0] | (P[1] << 8));
}

// Size of the literal token at P (Avail bytes), 0 if malformed.
static uint32_t LiteralSize(const uint8_t *P, uint32_t Avail)
{
    if (!Avail)
        return 0;
    switch (P[0]) {
    case CONDITIONAL_TOKEN_INT8:
    case CONDITIONAL_TOKEN_INT16:
    case CONDITIONAL_TOKEN_INT32:
    case CONDITIONAL_TOKEN_INT64:
        return Avail >= 11 ? 11 : 0;
    case CONDITIONAL_TOKEN_UNICODE_STRING:
    case CONDITIONAL_TOKEN_OCTET_STRING:
    case CONDITIONAL_TOKEN_SID:
    case CONDITIONAL_TOKEN_COMPOSITE: {
        if (Avail < 5)
            return 0;
        uint32_t L = Le32(P + 1);
        return L <= Avail - 5 ? 5 + L : 0;
    }
    default:
        return 0;
    }
}

// Decodes a literal token (not a composite). False if malformed.
static bool DecodeLiteral(const uint8_t *P, uint32_t Size, SEP_VALUE *V)
{
    memset(V, 0, sizeof(*V));
    switch (P[0]) {
    case CONDITIONAL_TOKEN_INT8:
    case CONDITIONAL_TOKEN_INT16:
    case CONDITIONAL_TOKEN_INT32:
    case CONDITIONAL_TOKEN_INT64: {
        V->Type = VT_INT;
        V->Int = (int64_t)Le64(P + 1);
        uint8_t Sign = P[9];
        if (Sign == 2 && V->Int > 0)
            V->Int = -V->Int;           // "negative" with a positive magnitude
        return Sign >= 1 && Sign <= 3 && P[10] >= 1 && P[10] <= 3;
    }
    case CONDITIONAL_TOKEN_UNICODE_STRING:
        V->Type = VT_STRING;
        V->Ptr = P + 5;
        V->Length = Size - 5;
        return !(V->Length & 1);
    case CONDITIONAL_TOKEN_OCTET_STRING:
        V->Type = VT_OCTET;
        V->Ptr = P + 5;
        V->Length = Size - 5;
        return true;
    case CONDITIONAL_TOKEN_SID:
        V->Type = VT_SID;
        V->Ptr = P + 5;
        V->Length = Size - 5;
        return V->Length >= 8 && V->Length <= SECURITY_MAX_SID_SIZE && P[5] == SID_REVISION &&
               V->Length == 8u + 4u * P[6];
    default:
        return false;
    }
}

// A claim value of the token's attribute set.
static bool ClaimValue(const SEP_CLAIMS *Claims, const SEP_CLAIM *C, uint32_t i, SEP_VALUE *V)
{
    memset(V, 0, sizeof(*V));
    const uint8_t *Base = (const uint8_t *)Claims;
    const uint8_t *Slot = Base + C->ValuesOffset + 8u * i;
    V->CaseSensitive = C->Flags & CLAIM_SECURITY_ATTRIBUTE_VALUE_CASE_SENSITIVE;
    switch (C->Type) {
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64:
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_UINT64:
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN:
        V->Type = VT_INT;
        V->Int = (int64_t)Le64(Slot);
        V->Unsigned = C->Type != CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64;
        return true;
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING:
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_SID:
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING:
        V->Type = C->Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING ? VT_STRING
                  : C->Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_SID  ? VT_SID
                                                                  : VT_OCTET;
        V->Ptr = Base + Le32(Slot);
        V->Length = Le32(Slot + 4);
        return true;                    // the block was built and checked by claims.c
    default:
        return false;
    }
}

// A value of a resource attribute (relative form, Avail bytes at A).
static bool ResourceValue(const uint8_t *A, uint32_t Avail, uint32_t i, SEP_VALUE *V)
{
    memset(V, 0, sizeof(*V));
    uint16_t Type = Le16(A + 4);
    uint32_t Flags = Le32(A + 8);
    if (20 + 4 * (uint64_t)i + 4 > Avail)
        return false;
    uint32_t Off = Le32(A + 16 + 4 * i);
    V->CaseSensitive = Flags & CLAIM_SECURITY_ATTRIBUTE_VALUE_CASE_SENSITIVE;
    switch (Type) {
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64:
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_UINT64:
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN:
        if (Off > Avail || Avail - Off < 8)
            return false;
        V->Type = VT_INT;
        V->Int = (int64_t)Le64(A + Off);
        V->Unsigned = Type != CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64;
        return true;
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING: {
        if (Off > Avail)
            return false;
        uint32_t n = 0;
        while (Off + n + 2 <= Avail && Le16(A + Off + n))
            n += 2;
        if (Off + n + 2 > Avail)
            return false;               // no terminator inside the ACE
        V->Type = VT_STRING;
        V->Ptr = A + Off;
        V->Length = n;
        return true;
    }
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_SID:
    case CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING: {
        if (Off > Avail || Avail - Off < 4)
            return false;
        uint32_t L = Le32(A + Off);
        if (L > Avail - Off - 4)
            return false;
        V->Type = Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_SID ? VT_SID : VT_OCTET;
        V->Ptr = A + Off + 4;
        V->Length = L;
        if (V->Type == VT_SID && (L < 8 || L != 8u + 4u * V->Ptr[1]))
            return false;
        return true;
    }
    default:
        return false;
    }
}

// --- Iterating over an operand's values -------------------------------------------------

typedef struct {
    const SEP_COND_ENV *Env;
    const OPERAND *Op;
    uint32_t Index;
    uint32_t Pos;
    bool Bad;
} ITER;

static uint32_t ValueCount(const SEP_COND_ENV *Env, const OPERAND *Op)
{
    switch (Op->Kind) {
    case OP_LITERAL:
        return 1;
    case OP_CLAIM:
        return Op->Claim->ValueCount;
    case OP_RESOURCE:
        return Le32(Op->Ptr + 12);
    case OP_COMPOSITE: {
        uint32_t n = 0;
        for (uint32_t Pos = 0; Pos < Op->Length && n <= SEP_COND_MAX_ELEMENTS; n++) {
            uint32_t S = LiteralSize(Op->Ptr + Pos, Op->Length - Pos);
            if (!S)
                return UINT32_MAX;
            Pos += S;
        }
        return n;
    }
    default:
        (void)Env;
        return 0;
    }
}

static bool Next(ITER *It, SEP_VALUE *V)
{
    const OPERAND *Op = It->Op;
    switch (Op->Kind) {
    case OP_LITERAL:
        if (It->Index++)
            return false;
        if (!DecodeLiteral(Op->Ptr, Op->Length, V))
            return It->Bad = true, false;
        return true;
    case OP_COMPOSITE: {
        if (It->Pos >= Op->Length)
            return false;
        uint32_t S = LiteralSize(Op->Ptr + It->Pos, Op->Length - It->Pos);
        if (!S || Op->Ptr[It->Pos] == CONDITIONAL_TOKEN_COMPOSITE || !DecodeLiteral(Op->Ptr + It->Pos, S, V))
            return It->Bad = true, false;
        It->Pos += S;
        return true;
    }
    case OP_CLAIM:
        if (It->Index >= Op->Claim->ValueCount)
            return false;
        if (!ClaimValue(It->Env->Claims, Op->Claim, It->Index++, V))
            return It->Bad = true, false;
        return true;
    case OP_RESOURCE:
        if (It->Index >= Le32(Op->Ptr + 12))
            return false;
        if (!ResourceValue(Op->Ptr, Op->Length, It->Index++, V))
            return It->Bad = true, false;
        return true;
    default:
        return false;
    }
}

static void Begin(ITER *It, const SEP_COND_ENV *Env, const OPERAND *Op)
{
    memset(It, 0, sizeof(*It));
    It->Env = Env;
    It->Op = Op;
}

// --- Comparing values ----------------------------------------------------------------------

#define CMP_INCOMPARABLE 2

static uint16_t Fold(uint16_t C, bool CaseSensitive)
{
    return (!CaseSensitive && C >= 'a' && C <= 'z') ? (uint16_t)(C - ('a' - 'A')) : C;
}

// -1, 0, 1, or CMP_INCOMPARABLE. Ordered: whether < and > are wanted (SIDs
// and octet strings are then incomparable).
static int Compare(const SEP_VALUE *A, const SEP_VALUE *B, bool Ordered)
{
    if (A->Type != B->Type)
        return CMP_INCOMPARABLE;
    switch (A->Type) {
    case VT_INT: {
        __int128 X = A->Unsigned ? (__int128)(uint64_t)A->Int : (__int128)A->Int;
        __int128 Y = B->Unsigned ? (__int128)(uint64_t)B->Int : (__int128)B->Int;
        return X < Y ? -1 : X > Y ? 1 : 0;
    }
    case VT_STRING: {
        bool Sensitive = A->CaseSensitive || B->CaseSensitive;
        uint32_t n = A->Length < B->Length ? A->Length : B->Length;
        for (uint32_t i = 0; i + 1 < n + 1 && i < n; i += 2) {
            uint16_t X = Fold(Le16(A->Ptr + i), Sensitive), Y = Fold(Le16(B->Ptr + i), Sensitive);
            if (X != Y)
                return X < Y ? -1 : 1;
        }
        return A->Length < B->Length ? -1 : A->Length > B->Length ? 1 : 0;
    }
    case VT_SID:
    case VT_OCTET:
        if (Ordered)
            return CMP_INCOMPARABLE;
        return A->Length == B->Length && memcmp(A->Ptr, B->Ptr, A->Length) == 0 ? 0 : 1;
    default:
        return CMP_INCOMPARABLE;
    }
}

static uint8_t Not(uint8_t R)
{
    return R == R_TRUE ? R_FALSE : R == R_FALSE ? R_TRUE : R_UNKNOWN;
}

// True when Op has values to compare (a literal, a composite or a present
// attribute); an absent attribute or a boolean result has none.
static bool HasValues(const OPERAND *Op)
{
    return Op->Kind == OP_LITERAL || Op->Kind == OP_COMPOSITE || Op->Kind == OP_CLAIM || Op->Kind == OP_RESOURCE;
}

// Is V (one value) equal to some value of Set? R_UNKNOWN if a comparison
// was impossible and nothing matched, or Set is malformed.
static uint8_t InSet(const SEP_COND_ENV *Env, const SEP_VALUE *V, const OPERAND *Set)
{
    ITER It;
    SEP_VALUE W;
    bool Unknown = false;
    Begin(&It, Env, Set);
    while (Next(&It, &W)) {
        int C = Compare(V, &W, false);
        if (C == 0)
            return R_TRUE;
        if (C == CMP_INCOMPARABLE)
            Unknown = true;
    }
    return (It.Bad || Unknown) ? R_UNKNOWN : R_FALSE;
}

// Every value of Small is in Large (Contains); or some value of Small is in
// Large (Any_of).
static uint8_t SetTest(const SEP_COND_ENV *Env, const OPERAND *Small, const OPERAND *Large, bool All)
{
    if (!HasValues(Small) || !HasValues(Large))
        return R_UNKNOWN;
    ITER It;
    SEP_VALUE V;
    bool Unknown = false, Any = false;
    Begin(&It, Env, Small);
    while (Next(&It, &V)) {
        Any = true;
        uint8_t R = InSet(Env, &V, Large);
        if (All && R == R_FALSE)
            return R_FALSE;
        if (!All && R == R_TRUE)
            return R_TRUE;
        if (R == R_UNKNOWN)
            Unknown = true;
    }
    if (It.Bad || Unknown || !Any)
        return R_UNKNOWN;
    return All ? R_TRUE : R_FALSE;
}

static uint8_t Relational(const SEP_COND_ENV *Env, uint8_t Op, const OPERAND *L, const OPERAND *R)
{
    if (!HasValues(L) || !HasValues(R))
        return R_UNKNOWN;
    uint32_t Nl = ValueCount(Env, L), Nr = ValueCount(Env, R);
    if (!Nl || !Nr || Nl == UINT32_MAX || Nr == UINT32_MAX || Nl > SEP_COND_MAX_ELEMENTS ||
        Nr > SEP_COND_MAX_ELEMENTS)
        return R_UNKNOWN;
    if (Op == CONDITIONAL_TOKEN_EQUALS || Op == CONDITIONAL_TOKEN_NOT_EQUALS) {
        uint8_t Eq;
        if (Nl == 1 && Nr == 1) {
            ITER A, B;
            SEP_VALUE X, Y;
            Begin(&A, Env, L);
            Begin(&B, Env, R);
            if (!Next(&A, &X) || !Next(&B, &Y))
                return R_UNKNOWN;
            int C = Compare(&X, &Y, false);
            Eq = C == CMP_INCOMPARABLE ? R_UNKNOWN : C == 0 ? R_TRUE : R_FALSE;
        } else {
            // Sets: equal when each holds every value of the other.
            uint8_t A = SetTest(Env, L, R, true), B = SetTest(Env, R, L, true);
            Eq = (A == R_TRUE && B == R_TRUE) ? R_TRUE : (A == R_FALSE || B == R_FALSE) ? R_FALSE : R_UNKNOWN;
        }
        return Op == CONDITIONAL_TOKEN_EQUALS ? Eq : Not(Eq);
    }
    if (Nl != 1 || Nr != 1)
        return R_UNKNOWN;               // ordering a set means nothing
    ITER A, B;
    SEP_VALUE X, Y;
    Begin(&A, Env, L);
    Begin(&B, Env, R);
    if (!Next(&A, &X) || !Next(&B, &Y))
        return R_UNKNOWN;
    int C = Compare(&X, &Y, true);
    if (C == CMP_INCOMPARABLE)
        return R_UNKNOWN;
    bool T;
    switch (Op) {
    case CONDITIONAL_TOKEN_LESS:          T = C < 0; break;
    case CONDITIONAL_TOKEN_LESS_EQUAL:    T = C <= 0; break;
    case CONDITIONAL_TOKEN_GREATER:       T = C > 0; break;
    default:                              T = C >= 0; break;
    }
    return T ? R_TRUE : R_FALSE;
}

// Member_of (All) / Member_of_Any: SIDs of Set held by the token in this
// pass (deny-only groups count for deny ACEs).
static uint8_t Membership(const SEP_COND_ENV *Env, const OPERAND *Set, bool All)
{
    if (!HasValues(Set))
        return R_UNKNOWN;
    ITER It;
    SEP_VALUE V;
    bool Any = false;
    Begin(&It, Env, Set);
    while (Next(&It, &V)) {
        if (V.Type != VT_SID)
            return R_UNKNOWN;
        uint8_t Sid[SECURITY_MAX_SID_SIZE];
        memcpy(Sid, V.Ptr, V.Length);
        bool Held = SepSidInTokenPass(Env->Token, Sid, Env->Deny, Env->Pass);
        if (All && !Held)
            return R_FALSE;
        if (!All && Held)
            return R_TRUE;
        Any = true;
    }
    if (It.Bad || !Any)
        return R_UNKNOWN;
    return All ? R_TRUE : R_FALSE;
}

// The truth of an operand used by a logical operator.
static uint8_t Truth(const SEP_COND_ENV *Env, const OPERAND *Op)
{
    if (Op->Kind == OP_BOOL)
        return Op->Result;
    if (!HasValues(Op) || ValueCount(Env, Op) != 1)
        return R_UNKNOWN;
    ITER It;
    SEP_VALUE V;
    Begin(&It, Env, Op);
    if (!Next(&It, &V) || V.Type != VT_INT)
        return R_UNKNOWN;
    return V.Int ? R_TRUE : R_FALSE;
}

// --- Attribute lookup ---------------------------------------------------------------------

static bool SameName(const uint8_t *A, uint32_t ABytes, const uint8_t *B, uint32_t BBytes)
{
    if (ABytes != BBytes)
        return false;
    for (uint32_t i = 0; i + 1 < ABytes; i += 2)
        if (Fold(Le16(A + i), false) != Fold(Le16(B + i), false))
            return false;
    return true;
}

static void LookupToken(const SEP_COND_ENV *Env, const uint8_t *Name, uint32_t Bytes, OPERAND *Op)
{
    Op->Kind = OP_ABSENT;
    const SEP_CLAIMS *Claims = Env->Claims;
    if (!Claims)
        return;
    for (uint32_t i = 0; i < Claims->Count; i++) {
        const SEP_CLAIM *C = &Claims->Claims[i];
        if (!SameName((const uint8_t *)Claims + C->NameOffset, C->NameBytes, Name, Bytes))
            continue;
        if ((C->Flags & CLAIM_SECURITY_ATTRIBUTE_DISABLED) ||
            ((C->Flags & CLAIM_SECURITY_ATTRIBUTE_USE_FOR_DENY_ONLY) && !Env->Deny))
            return;
        Op->Kind = OP_CLAIM;
        Op->Claim = C;
        return;
    }
}

#define ACE_AT(Acl, Off) ((const ACE_HEADER *)((const uint8_t *)(Acl) + (Off)))

static void LookupResource(const SEP_COND_ENV *Env, const uint8_t *Name, uint32_t Bytes, OPERAND *Op)
{
    Op->Kind = OP_ABSENT;
    const ACL *Sacl = Env->Sacl;
    if (!Sacl)
        return;
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Sacl->AceCount; i++, Off += ACE_AT(Sacl, Off)->AceSize) {
        const ACE_HEADER *H = ACE_AT(Sacl, Off);
        if (H->AceType != SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE || (H->AceFlags & INHERIT_ONLY_ACE))
            continue;
        uint32_t Avail;
        const uint8_t *A = RtlAceApplicationData(H, &Avail);
        if (Avail < 20)
            continue;
        uint32_t NameOff = Le32(A), Count = Le32(A + 12);
        if (Count > SEP_COND_MAX_ELEMENTS || 16 + 4 * Count > Avail || NameOff > Avail)
            continue;
        uint32_t n = 0;
        while (NameOff + n + 2 <= Avail && Le16(A + NameOff + n))
            n += 2;
        if (NameOff + n + 2 > Avail || !SameName(A + NameOff, n, Name, Bytes))
            continue;
        if (Le32(A + 8) & CLAIM_SECURITY_ATTRIBUTE_DISABLED)
            return;
        Op->Kind = OP_RESOURCE;
        Op->Ptr = A;
        Op->Length = Avail;
        return;
    }
}

// --- The evaluation ---------------------------------------------------------------------------

SEP_COND SepEvaluateCondition(const uint8_t *Data, uint32_t Length, const SEP_COND_ENV *Env)
{
    if (Length < 4 || Le32(Data) != CONDITIONAL_ACE_SIGNATURE)
        return SEP_COND_UNKNOWN;
    OPERAND Stack[SEP_COND_MAX_DEPTH];
    uint32_t Depth = 0;
    uint32_t Pos = 4;
    while (Pos < Length) {
        const uint8_t *P = Data + Pos;
        uint8_t T = *P;
        uint32_t Avail = Length - Pos;
        if (T == CONDITIONAL_TOKEN_PADDING) {
            // Padding only at the end.
            for (uint32_t i = Pos; i < Length; i++)
                if (Data[i])
                    return SEP_COND_UNKNOWN;
            break;
        }
        uint32_t Size = LiteralSize(P, Avail);
        if (Size) {
            // A literal (or composite) operand.
            if (Depth == SEP_COND_MAX_DEPTH)
                return SEP_COND_UNKNOWN;
            OPERAND *Op = &Stack[Depth++];
            memset(Op, 0, sizeof(*Op));
            if (T == CONDITIONAL_TOKEN_COMPOSITE) {
                Op->Kind = OP_COMPOSITE;
                Op->Ptr = P + 5;
                Op->Length = Size - 5;
                uint32_t n = ValueCount(Env, Op);
                if (n == UINT32_MAX || n > SEP_COND_MAX_ELEMENTS)
                    return SEP_COND_UNKNOWN;
            } else {
                SEP_VALUE Check;
                Op->Kind = OP_LITERAL;
                Op->Ptr = P;
                Op->Length = Size;
                if (!DecodeLiteral(P, Size, &Check))
                    return SEP_COND_UNKNOWN;
            }
            Pos += Size;
            continue;
        }
        if (T >= CONDITIONAL_TOKEN_LOCAL_ATTRIBUTE && T <= CONDITIONAL_TOKEN_DEVICE_ATTRIBUTE) {
            if (Avail < 5 || Le32(P + 1) > Avail - 5 || (Le32(P + 1) & 1) || Depth == SEP_COND_MAX_DEPTH)
                return SEP_COND_UNKNOWN;
            uint32_t Bytes = Le32(P + 1);
            OPERAND *Op = &Stack[Depth++];
            memset(Op, 0, sizeof(*Op));
            Op->Attribute = true;
            if (T == CONDITIONAL_TOKEN_RESOURCE_ATTRIBUTE)
                LookupResource(Env, P + 5, Bytes, Op);
            else if (T == CONDITIONAL_TOKEN_DEVICE_ATTRIBUTE)
                Op->Kind = OP_ABSENT;   // no device claims on OnoOS
            else
                LookupToken(Env, P + 5, Bytes, Op);
            Pos += 5 + Bytes;
            continue;
        }

        // Operators.
        uint8_t R;
        switch (T) {
        case CONDITIONAL_TOKEN_EQUALS:
        case CONDITIONAL_TOKEN_NOT_EQUALS:
        case CONDITIONAL_TOKEN_LESS:
        case CONDITIONAL_TOKEN_LESS_EQUAL:
        case CONDITIONAL_TOKEN_GREATER:
        case CONDITIONAL_TOKEN_GREATER_EQUAL:
        case CONDITIONAL_TOKEN_CONTAINS:
        case CONDITIONAL_TOKEN_NOT_CONTAINS:
        case CONDITIONAL_TOKEN_ANY_OF:
        case CONDITIONAL_TOKEN_NOT_ANY_OF:
        case CONDITIONAL_TOKEN_AND:
        case CONDITIONAL_TOKEN_OR: {
            if (Depth < 2)
                return SEP_COND_UNKNOWN;
            const OPERAND *L = &Stack[Depth - 2], *Rt = &Stack[Depth - 1];
            if (T == CONDITIONAL_TOKEN_AND || T == CONDITIONAL_TOKEN_OR) {
                uint8_t A = Truth(Env, L), B = Truth(Env, Rt);
                if (T == CONDITIONAL_TOKEN_AND)
                    R = (A == R_FALSE || B == R_FALSE) ? R_FALSE : (A == R_TRUE && B == R_TRUE) ? R_TRUE : R_UNKNOWN;
                else
                    R = (A == R_TRUE || B == R_TRUE) ? R_TRUE : (A == R_FALSE && B == R_FALSE) ? R_FALSE : R_UNKNOWN;
            } else if (L->Kind == OP_BOOL || Rt->Kind == OP_BOOL) {
                return SEP_COND_UNKNOWN;        // a comparison takes values, not results
            } else if (T == CONDITIONAL_TOKEN_CONTAINS || T == CONDITIONAL_TOKEN_NOT_CONTAINS) {
                R = SetTest(Env, Rt, L, true);
                if (T == CONDITIONAL_TOKEN_NOT_CONTAINS)
                    R = Not(R);
            } else if (T == CONDITIONAL_TOKEN_ANY_OF || T == CONDITIONAL_TOKEN_NOT_ANY_OF) {
                R = SetTest(Env, L, Rt, false);
                if (T == CONDITIONAL_TOKEN_NOT_ANY_OF)
                    R = Not(R);
            } else {
                R = Relational(Env, T, L, Rt);
            }
            Depth -= 2;
            break;
        }
        case CONDITIONAL_TOKEN_NOT:
        case CONDITIONAL_TOKEN_EXISTS:
        case CONDITIONAL_TOKEN_NOT_EXISTS:
        case CONDITIONAL_TOKEN_MEMBER_OF:
        case CONDITIONAL_TOKEN_MEMBER_OF_ANY:
        case CONDITIONAL_TOKEN_NOT_MEMBER_OF:
        case CONDITIONAL_TOKEN_NOT_MEMBER_OF_ANY:
        case CONDITIONAL_TOKEN_DEVICE_MEMBER_OF:
        case CONDITIONAL_TOKEN_DEVICE_MEMBER_OF_ANY:
        case CONDITIONAL_TOKEN_NOT_DEVICE_MEMBER_OF:
        case CONDITIONAL_TOKEN_NOT_DEVICE_MEMBER_OF_ANY: {
            if (Depth < 1)
                return SEP_COND_UNKNOWN;
            const OPERAND *Op = &Stack[Depth - 1];
            if (T == CONDITIONAL_TOKEN_NOT) {
                R = Not(Truth(Env, Op));
            } else if (T == CONDITIONAL_TOKEN_EXISTS || T == CONDITIONAL_TOKEN_NOT_EXISTS) {
                if (!Op->Attribute)
                    return SEP_COND_UNKNOWN;
                R = Op->Kind == OP_ABSENT ? R_FALSE : R_TRUE;
                if (T == CONDITIONAL_TOKEN_NOT_EXISTS)
                    R = Not(R);
            } else if (T >= CONDITIONAL_TOKEN_DEVICE_MEMBER_OF && T <= CONDITIONAL_TOKEN_DEVICE_MEMBER_OF_ANY &&
                       T != CONDITIONAL_TOKEN_MEMBER_OF_ANY) {
                R = R_UNKNOWN;              // no device groups
            } else if (T == CONDITIONAL_TOKEN_NOT_DEVICE_MEMBER_OF ||
                       T == CONDITIONAL_TOKEN_NOT_DEVICE_MEMBER_OF_ANY) {
                R = R_UNKNOWN;
            } else {
                bool All = T == CONDITIONAL_TOKEN_MEMBER_OF || T == CONDITIONAL_TOKEN_NOT_MEMBER_OF;
                R = Membership(Env, Op, All);
                if (T == CONDITIONAL_TOKEN_NOT_MEMBER_OF || T == CONDITIONAL_TOKEN_NOT_MEMBER_OF_ANY)
                    R = Not(R);
            }
            Depth -= 1;
            break;
        }
        default:
            return SEP_COND_UNKNOWN;    // unknown token
        }
        OPERAND *Out = &Stack[Depth++];
        memset(Out, 0, sizeof(*Out));
        Out->Kind = OP_BOOL;
        Out->Result = R;
        Pos += 1;
    }
    if (Depth != 1)
        return SEP_COND_UNKNOWN;
    return (SEP_COND)Truth(Env, &Stack[0]);
}
