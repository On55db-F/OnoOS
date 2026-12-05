// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The access check.
//
// Order of evaluation, as documented on Microsoft Learn ("How DACLs Control
// Access to an Object", "Mandatory Integrity Control", "Privileges",
// "Restricted Tokens", "Object-specific ACEs", "AccessCheckByType",
// "OBJECT_TYPE_LIST"):
//
//   1. Generic rights are mapped to specific rights with the type's mapping.
//   2. ACCESS_SYSTEM_SECURITY needs SeSecurityPrivilege.
//   3. Mandatory integrity: a token below the object's integrity level (from
//      its label ACE, medium when there is none) loses the rights the
//      label's policy forbids (no-write-up by default, no-read-up and
//      no-execute-up on request). The DACL cannot give them back.
//   4. The owner is implicitly granted READ_CONTROL and WRITE_DAC, unless
//      the DACL has an OWNER RIGHTS (S-1-3-4) entry, which then decides.
//      SeTakeOwnershipPrivilege grants WRITE_OWNER.
//   5. No DACL (or a NULL DACL): everything is granted. Otherwise the ACEs
//      are read in order. An allow ACE grants the bits it lists that are
//      still wanted; a deny ACE that names a still wanted bit denies the
//      whole request. Enabled groups match allow and deny ACEs; deny-only
//      groups match deny ACEs only. Inherit-only ACEs are skipped. A
//      PRINCIPAL SELF (S-1-5-10) entry stands for the SID the caller passes
//      as PrincipalSelfSid (NtAccessCheckByType), and matches nothing
//      otherwise.
//   6. MAXIMUM_ALLOWED: every ACE is read; the result is what was allowed
//      before being denied, plus the rights granted above.
//   7. Restricted tokens: the check is made a second time with the
//      restricting SIDs in place of the user and groups; only what both
//      checks grant is granted. A write-restricted token makes the second
//      check for the write rights only.
//   8. AppContainer tokens: one more pass with only the package SID, ALL
//      APPLICATION PACKAGES (S-1-15-2-1, and S-1-15-2-2) and the enabled
//      capabilities (se/appcontainer.c); a NULL DACL grants nothing there.
//   9. Callback ACEs ([MS-DTYP] 2.4.4.17): a conditional ACE whose SID
//      matches applies when its expression (se/condexpr.c) is TRUE for an
//      allow ACE, not FALSE for a deny ACE. Expressions see the token's
//      security attributes and the object's resource attributes.
//
// Object types (NtAccessCheckByType): the caller describes the object as a
// tree of GUIDs (the object, its property sets, their properties). An
// object ACE whose object type is in the tree applies to that node: an
// allow ACE to the node and everything below it, a deny ACE to the node,
// everything below it and every node above it. A node whose children are
// all granted a right is granted it too. Plain ACEs, and object ACEs
// without an object type, apply to the whole tree. Object ACEs whose type
// is not in the tree, or any object ACE with an object type when no tree
// is given, are skipped.
//
// OnoOS choices (documented in docs/SECURITY.md): no-write-up removes the
// type's generic-write rights plus DELETE, WRITE_DAC and WRITE_OWNER, but
// never READ_CONTROL or SYNCHRONIZE; no-read-up and no-execute-up remove the
// generic read / execute rights except READ_CONTROL and SYNCHRONIZE. The
// "write rights" of a write-restricted token are the same set as
// no-write-up's.

#include <onoos/se.h>
#include "sep.h"

#define ACE_AT(Acl, Off) ((ACE_HEADER *)((uint8_t *)(Acl) + (Off)))
#define ACCESS_TAG POOL_TAG('S', 'e', 'A', 'c')

// The passes of the check: the user and groups, then (restricted tokens)
// the restricting SIDs, then (AppContainer tokens) the container.
typedef enum { PASS_NORMAL, PASS_RESTRICTED, PASS_APPCONTAINER } SEP_PASS;

// Token lock held. Deny: the SID may also match a deny-only group.
static bool SidInToken(TOKEN *Token, PSID Sid, bool Deny, SEP_PASS Pass)
{
    if (Pass == PASS_APPCONTAINER) {
        // The package SID, every package (S-1-15-2-1, S-1-15-2-2) and the
        // enabled capabilities; never the user or its groups.
        if (RtlEqualSid(Token->AppContainerSid, Sid) || RtlEqualSid(Sid, SeAllAppPackagesSid) ||
            RtlEqualSid(Sid, SeAllRestrictedAppPackagesSid))
            return true;
        for (uint32_t i = 0; i < Token->CapabilityCount; i++)
            if ((Token->Capabilities[i].Attributes & SE_GROUP_ENABLED) && RtlEqualSid(Token->Capabilities[i].Sid, Sid))
                return true;
        return false;
    }
    if (Pass == PASS_RESTRICTED) {
        for (uint32_t i = 0; i < Token->RestrictedSidCount; i++)
            if (RtlEqualSid(Token->RestrictedSids[i].Sid, Sid))
                return true;
        return false;
    }
    for (uint32_t i = 0; i < Token->UserAndGroupCount; i++) {
        uint32_t A = Token->UserAndGroups[i].Attributes;
        if (A & SE_GROUP_INTEGRITY)
            continue;                               // labels never match DACL entries
        bool DenyOnly = A & SE_GROUP_USE_FOR_DENY_ONLY;
        bool Enabled = i == 0 ? !DenyOnly : (A & SE_GROUP_ENABLED) && !DenyOnly;
        if (!Enabled && !(Deny && DenyOnly))
            continue;
        if (RtlEqualSid(Token->UserAndGroups[i].Sid, Sid))
            return true;
    }
    return false;
}

bool SepSidInTokenPass(TOKEN *Token, PSID Sid, bool Deny, int Pass)
{
    return SidInToken(Token, Sid, Deny, (SEP_PASS)Pass);
}

// Token lock held.
static bool PrivilegeEnabledLocked(TOKEN *Token, uint32_t Value)
{
    for (uint32_t i = 0; i < Token->PrivilegeCount; i++) {
        LUID_AND_ATTRIBUTES *P = &Token->Privileges[i];
        if (P->Luid.LowPart == Value && P->Luid.HighPart == 0)
            return (P->Attributes & SE_PRIVILEGE_ENABLED) && !(P->Attributes & SE_PRIVILEGE_REMOVED);
    }
    return false;
}

static uint32_t IntegrityLocked(TOKEN *Token)
{
    if (Token->IntegrityLevelIndex == UINT32_MAX)
        return SECURITY_MANDATORY_UNTRUSTED_RID;
    SID *Sid = Token->UserAndGroups[Token->IntegrityLevelIndex].Sid;
    return Sid->SubAuthority[Sid->SubAuthorityCount - 1];
}

uint32_t SeTokenIntegrityLevel(TOKEN *Token)
{
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    uint32_t Rid = IntegrityLocked(Token);
    KeReleaseSpinLock(&Token->Lock, Old);
    return Rid;
}

bool SePrivilegeEnabled(TOKEN *Token, LUID Privilege, KPROCESSOR_MODE Mode)
{
    if (Mode == KernelMode)
        return true;
    if (Privilege.HighPart)
        return false;
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    bool Enabled = PrivilegeEnabledLocked(Token, Privilege.LowPart);
    KeReleaseSpinLock(&Token->Lock, Old);
    return Enabled;
}

bool SeSinglePrivilegeCheck(LUID Privilege, KPROCESSOR_MODE Mode)
{
    if (Mode == KernelMode)
        return true;
    TOKEN *Token = SeReferenceEffectiveToken();
    bool Enabled = SePrivilegeEnabled(Token, Privilege, Mode);
    ObDereferenceObject(Token);
    return Enabled;
}

bool SePrivilegeCheck(PRIVILEGE_SET *Set, TOKEN *Token, KPROCESSOR_MODE Mode)
{
    uint32_t Held = 0;
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    for (uint32_t i = 0; i < Set->PrivilegeCount; i++) {
        LUID_AND_ATTRIBUTES *P = &Set->Privilege[i];
        bool On = Mode == KernelMode || (P->Luid.HighPart == 0 && PrivilegeEnabledLocked(Token, P->Luid.LowPart));
        if (On) {
            P->Attributes |= SE_PRIVILEGE_USED_FOR_ACCESS;
            Held++;
        } else {
            P->Attributes &= ~SE_PRIVILEGE_USED_FOR_ACCESS;
        }
    }
    KeReleaseSpinLock(&Token->Lock, Old);
    if (Set->Control & PRIVILEGE_SET_ALL_NECESSARY)
        return Held == Set->PrivilegeCount;
    return Held > 0 || Set->PrivilegeCount == 0;
}

bool SepFindMandatoryLabel(PSECURITY_DESCRIPTOR Sd, uint32_t *Rid, ACCESS_MASK *Policy);

// The rights no-write-up removes, and that a write-restricted token checks
// against its restricting SIDs.
static ACCESS_MASK WriteRights(const GENERIC_MAPPING *Mapping)
{
    return (Mapping->GenericWrite | DELETE | WRITE_DAC | WRITE_OWNER) & ~(READ_CONTROL | SYNCHRONIZE);
}

// Rights the integrity policy removes for this token on this object.
static ACCESS_MASK IntegrityDenied(PSECURITY_DESCRIPTOR Sd, TOKEN *Token, const GENERIC_MAPPING *Mapping)
{
    uint32_t ObjectRid = SECURITY_MANDATORY_MEDIUM_RID;
    ACCESS_MASK Policy = SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;
    SepFindMandatoryLabel(Sd, &ObjectRid, &Policy);
    if (IntegrityLocked(Token) >= ObjectRid)
        return 0;
    const ACCESS_MASK Keep = READ_CONTROL | SYNCHRONIZE;
    ACCESS_MASK Denied = 0;
    if ((Policy & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP) && (Token->MandatoryPolicy & TOKEN_MANDATORY_POLICY_NO_WRITE_UP))
        Denied |= WriteRights(Mapping);
    if (Policy & SYSTEM_MANDATORY_LABEL_NO_READ_UP)
        Denied |= Mapping->GenericRead & ~Keep;
    if (Policy & SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP)
        Denied |= Mapping->GenericExecute & ~Keep;
    return Denied;
}

static bool IsAllowType(uint8_t Type)
{
    return Type == ACCESS_ALLOWED_ACE_TYPE || Type == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
           Type == ACCESS_ALLOWED_CALLBACK_ACE_TYPE || Type == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE;
}

static bool IsDenyType(uint8_t Type)
{
    return Type == ACCESS_DENIED_ACE_TYPE || Type == ACCESS_DENIED_OBJECT_ACE_TYPE ||
           Type == ACCESS_DENIED_CALLBACK_ACE_TYPE || Type == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE;
}

static bool DaclHasOwnerRights(ACL *Dacl)
{
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Dacl->AceCount; i++, Off += ACE_AT(Dacl, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Dacl, Off);
        if ((IsAllowType(H->AceType) || IsDenyType(H->AceType)) && !(H->AceFlags & INHERIT_ONLY_ACE) &&
            RtlEqualSid(RtlAceSid(H), SeOwnerRightsSid))
            return true;
    }
    return false;
}

// --- The evaluation over a tree of object types ----------------------------------

typedef struct {
    // Inputs.
    TOKEN *Token;                       // lock held during the evaluation
    PSID Owner;
    PSID PrincipalSelf;                 // may be NULL
    ACL *Dacl;                          // NULL: no DACL or NULL DACL
    ACL *Sacl;                          // resource attributes for conditional ACEs, or NULL
    const SE_OBJECT_TYPE_NODE *Nodes;   // NULL: a single node without a GUID
    uint32_t Count;
    const GENERIC_MAPPING *Mapping;
    bool Maximum;
    ACCESS_MASK Forbidden;              // removed by the integrity policy
    // Work arrays, Count entries each, allocated once before the lock is
    // taken: the evaluation itself never allocates and never recurses.
    ACCESS_MASK *Remaining, *Have, *Allowed, *Denied;
    bool *Failed;
    int16_t *ParentOf;                  // -1 for the root
    uint16_t *EndOf;                    // one past the node's subtree
} SEP_CHECK;

static int32_t FindNode(const SEP_CHECK *C, const SE_GUID *Guid)
{
    if (!C->Nodes)
        return -1;
    for (uint32_t i = 0; i < C->Count; i++)
        if (memcmp(&C->Nodes[i].Guid, Guid, sizeof(SE_GUID)) == 0)
            return (int32_t)i;
    return -1;
}

static uint32_t Level(const SEP_CHECK *C, uint32_t i)
{
    return C->Nodes ? C->Nodes[i].Level : 0;
}

// Fills ParentOf and EndOf in one pass over a valid tree (levels start at
// 0 and grow by at most one): a stack of the open ancestors, at most
// ACCESS_MAX_LEVEL + 1 deep.
static void IndexTree(SEP_CHECK *C)
{
    int16_t Open[ACCESS_MAX_LEVEL + 1];
    int Depth = 0;
    for (uint32_t i = 0; i < C->Count; i++) {
        uint32_t L = Level(C, i);
        while (Depth > (int)L) {
            Depth--;
            C->EndOf[Open[Depth]] = (uint16_t)i;    // the subtree closes before i
        }
        C->ParentOf[i] = Depth ? Open[Depth - 1] : -1;
        Open[Depth++] = (int16_t)i;
    }
    while (Depth > 0) {
        Depth--;
        C->EndOf[Open[Depth]] = (uint16_t)C->Count;
    }
}

// One past the last node of the subtree rooted at Node.
static uint32_t SubtreeEnd(const SEP_CHECK *C, uint32_t Node)
{
    return C->EndOf[Node];
}

// Parent of Node, or -1 for a root.
static int32_t Parent(const SEP_CHECK *C, uint32_t Node)
{
    return C->ParentOf[Node];
}

static void ApplyAllow(SEP_CHECK *C, uint32_t i, ACCESS_MASK Mask)
{
    if (C->Maximum) {
        C->Allowed[i] |= Mask & ~C->Denied[i];
    } else {
        C->Have[i] |= C->Remaining[i] & Mask;
        C->Remaining[i] &= ~Mask;
    }
}

static void ApplyDeny(SEP_CHECK *C, uint32_t i, ACCESS_MASK Mask)
{
    if (C->Maximum)
        C->Denied[i] |= Mask & ~C->Allowed[i];
    else if (C->Remaining[i] & Mask)
        C->Failed[i] = true;
}

// A node whose children all hold a right holds it too: walk up from Node.
static void PropagateUp(SEP_CHECK *C, uint32_t Node)
{
    for (int32_t P = Parent(C, Node); P >= 0; P = Parent(C, (uint32_t)P)) {
        ACCESS_MASK Common = ~(ACCESS_MASK)0;
        uint32_t End = SubtreeEnd(C, (uint32_t)P);
        bool Any = false;
        for (uint32_t c = (uint32_t)P + 1; c < End; c++) {
            if (Level(C, c) != Level(C, (uint32_t)P) + 1)
                continue;                           // grandchildren count through their parent
            Common &= C->Maximum ? C->Allowed[c] : C->Have[c];
            Any = true;
        }
        if (!Any)
            break;
        ApplyAllow(C, (uint32_t)P, Common);
    }
}

static bool AllDecided(const SEP_CHECK *C)
{
    for (uint32_t i = 0; i < C->Count; i++)
        if (!C->Failed[i] && C->Remaining[i])
            return false;
    return true;
}

// One pass over the DACL with the user and groups, the restricting SIDs or
// the AppContainer (Pass). Wanted: mapped rights still to be decided, without
// MAXIMUM_ALLOWED and ACCESS_SYSTEM_SECURITY. Leaves in C->Have what the pass
// grants and in C->Failed whether it denies the request, per node.
static void EvaluatePass(SEP_CHECK *C, ACCESS_MASK Wanted, SEP_PASS Pass, uint32_t *PrivilegesUsed)
{
    TOKEN *Token = C->Token;
    ACCESS_MASK Implicit = 0;
    bool IsOwner = C->Owner && SidInToken(Token, C->Owner, false, Pass);
    if (IsOwner && !(C->Dacl && DaclHasOwnerRights(C->Dacl)))
        Implicit |= READ_CONTROL | WRITE_DAC;
    if (Pass == PASS_NORMAL && ((Wanted & WRITE_OWNER) || C->Maximum) &&
        PrivilegeEnabledLocked(Token, SE_TAKE_OWNERSHIP_PRIVILEGE)) {
        Implicit |= WRITE_OWNER;
        if (PrivilegesUsed && (Wanted & WRITE_OWNER))
            *PrivilegesUsed |= SE_USED_TAKE_OWNERSHIP_PRIVILEGE;
    }

    for (uint32_t i = 0; i < C->Count; i++) {
        C->Have[i] = Wanted & Implicit;
        C->Remaining[i] = Wanted & ~Implicit;
        C->Allowed[i] = Implicit;
        C->Denied[i] = 0;
        C->Failed[i] = false;
    }

    if (!C->Dacl && Pass == PASS_APPCONTAINER)
        goto Finish;                            // OnoOS: a NULL DACL opens nothing to a container
    if (!C->Dacl) {
        for (uint32_t i = 0; i < C->Count; i++) {
            C->Have[i] = (C->Maximum ? C->Mapping->GenericAll | Wanted : Wanted) & ~C->Forbidden;
            C->Remaining[i] = 0;
        }
        return;
    }

    ACL *Dacl = C->Dacl;
    uint32_t Off = sizeof(ACL);
    for (uint16_t a = 0; Dacl && a < Dacl->AceCount; a++, Off += ACE_AT(Dacl, Off)->AceSize) {
        if (!C->Maximum && AllDecided(C))
            break;
        ACE_HEADER *H = ACE_AT(Dacl, Off);
        if (H->AceFlags & INHERIT_ONLY_ACE)
            continue;
        bool Deny = IsDenyType(H->AceType);
        if (!Deny && !IsAllowType(H->AceType))
            continue;                               // audit, label and other ACEs

        // Which nodes the ACE is about.
        int32_t Node = -1;
        const SE_GUID *Type = RtlAceObjectType(H);
        if (Type && (Node = FindNode(C, Type)) < 0)
            continue;

        PSID Sid = RtlAceSid(H);
        bool Match;
        if (RtlEqualSid(Sid, SeOwnerRightsSid))
            Match = IsOwner;
        else if (RtlEqualSid(Sid, SePrincipalSelfSid))
            Match = C->PrincipalSelf && SidInToken(Token, C->PrincipalSelf, Deny, Pass);
        else
            Match = SidInToken(Token, Sid, Deny, Pass);
        if (!Match)
            continue;
        if (RtlIsCallbackAceType(H->AceType)) {
            // A conditional ACE applies when its expression is TRUE (allow)
            // or not FALSE (deny). Opaque callback data is UNKNOWN: such an
            // allow ACE never applies, such a deny ACE always does.
            uint32_t Length;
            const uint8_t *Data = RtlAceApplicationData(H, &Length);
            SEP_COND_ENV Env = { Token, Token->Claims, C->Sacl, (int)Pass, Deny };
            SEP_COND R = SepEvaluateCondition(Data, Length, &Env);
            if (Deny ? R == SEP_COND_FALSE : R != SEP_COND_TRUE)
                continue;
        }
        // MAXIMUM_ALLOWED and ACCESS_SYSTEM_SECURITY are never granted by
        // an ACE (the latter needs SeSecurityPrivilege, checked earlier).
        // Found by tests/fuzz/fuzz_security: a DACL ACE listing them gave
        // both to MAXIMUM_ALLOWED requests.
        ACCESS_MASK Mask = ((ACCESS_ALLOWED_ACE *)H)->Mask;
        RtlMapGenericMask(&Mask, C->Mapping);
        Mask &= ~(MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY);

        uint32_t First = Node < 0 ? 0 : (uint32_t)Node;
        uint32_t End = Node < 0 ? C->Count : SubtreeEnd(C, (uint32_t)Node);
        for (uint32_t i = First; i < End; i++) {
            if (Deny)
                ApplyDeny(C, i, Mask);
            else
                ApplyAllow(C, i, Mask);
        }
        if (Node >= 0) {
            if (Deny) {
                for (int32_t P = Parent(C, (uint32_t)Node); P >= 0; P = Parent(C, (uint32_t)P))
                    ApplyDeny(C, (uint32_t)P, Mask);
            } else {
                PropagateUp(C, (uint32_t)Node);
            }
        }
    }

Finish:
    if (C->Maximum)
        for (uint32_t i = 0; i < C->Count; i++)
            C->Have[i] = C->Allowed[i] & ~C->Forbidden;
    else
        for (uint32_t i = 0; i < C->Count; i++)
            C->Failed[i] = C->Failed[i] || C->Remaining[i];
}

bool SepValidObjectTypeList(const SE_OBJECT_TYPE_NODE *Nodes, uint32_t Count)
{
    if (Count == 0 || Count > SE_MAX_OBJECT_TYPES || Nodes[0].Level != 0)
        return false;
    for (uint32_t i = 1; i < Count; i++) {
        if (Nodes[i].Level == 0 || Nodes[i].Level > ACCESS_MAX_LEVEL || Nodes[i].Level > Nodes[i - 1].Level + 1)
            return false;
        for (uint32_t j = 0; j < i; j++)
            if (memcmp(&Nodes[i].Guid, &Nodes[j].Guid, sizeof(SE_GUID)) == 0)
                return false;
    }
    return true;
}

NTSTATUS SeAccessCheckByType(PSECURITY_DESCRIPTOR Sd, PSID PrincipalSelf, TOKEN *Token, ACCESS_MASK DesiredAccess,
                             ACCESS_MASK PreviouslyGrantedAccess, const SE_OBJECT_TYPE_NODE *Nodes,
                             uint32_t NodeCount, const GENERIC_MAPPING *Mapping, KPROCESSOR_MODE Mode,
                             bool ResultList, ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus,
                             uint32_t *PrivilegesUsed)
{
    if (Nodes && !SepValidObjectTypeList(Nodes, NodeCount))
        return STATUS_INVALID_PARAMETER;
    uint32_t Count = Nodes ? NodeCount : 1;
    uint32_t Results = ResultList ? Count : 1;

    ACCESS_MASK Wanted = DesiredAccess;
    RtlMapGenericMask(&Wanted, Mapping);
    bool Maximum = Wanted & MAXIMUM_ALLOWED;
    Wanted &= ~(MAXIMUM_ALLOWED | PreviouslyGrantedAccess);
    if (PrivilegesUsed)
        *PrivilegesUsed = 0;

    if (Mode == KernelMode || !Sd) {
        for (uint32_t i = 0; i < Results; i++) {
            GrantedAccess[i] = Wanted | PreviouslyGrantedAccess | (Maximum ? Mapping->GenericAll : 0);
            AccessStatus[i] = STATUS_SUCCESS;
        }
        return STATUS_SUCCESS;
    }

    // Work arrays: on the stack for the usual single node.
    // Count is at most SE_MAX_OBJECT_TYPES (checked above), so the block
    // size cannot overflow.
    ACCESS_MASK SmallMasks[6];
    bool SmallFlags[2];
    int16_t SmallParent[1];
    uint16_t SmallEnd[1];
    ACCESS_MASK *Masks = SmallMasks;
    bool *Flags = SmallFlags;
    int16_t *ParentOf = SmallParent;
    uint16_t *EndOf = SmallEnd;
    void *Pool = NULL;
    if (Count > 1) {
        Pool = ExAllocatePoolZero(Count * (6 * sizeof(ACCESS_MASK) + 2 * sizeof(bool) + sizeof(int16_t) +
                                           sizeof(uint16_t)),
                                  ACCESS_TAG);
        if (!Pool)
            return STATUS_INSUFFICIENT_RESOURCES;
        Masks = Pool;
        ParentOf = (int16_t *)(Masks + 6 * Count);
        EndOf = (uint16_t *)(ParentOf + Count);
        Flags = (bool *)(EndOf + Count);
    }
    SEP_CHECK C = { 0 };
    C.Token = Token;
    C.PrincipalSelf = PrincipalSelf;
    C.Nodes = Nodes;
    C.Count = Count;
    C.Mapping = Mapping;
    C.Maximum = Maximum;
    C.Remaining = Masks;
    C.Have = Masks + Count;
    C.Allowed = Masks + 2 * Count;
    C.Denied = Masks + 3 * Count;
    C.Failed = Flags;
    C.ParentOf = ParentOf;
    C.EndOf = EndOf;
    IndexTree(&C);
    ACCESS_MASK *FirstHave = Masks + 4 * Count;
    bool *FirstFailed = Flags + Count;

    BOOLEAN Present, Defaulted;
    RtlGetDaclSecurityDescriptor(Sd, &Present, &C.Dacl, &Defaulted);
    if (!Present)
        C.Dacl = NULL;
    RtlGetOwnerSecurityDescriptor(Sd, &C.Owner, &Defaulted);
    RtlGetSaclSecurityDescriptor(Sd, &Present, &C.Sacl, &Defaulted);
    if (!Present)
        C.Sacl = NULL;

    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    ACCESS_MASK Extra = 0;
    NTSTATUS Denial = STATUS_ACCESS_DENIED;
    bool AllDenied = false;

    // ACCESS_SYSTEM_SECURITY: privilege only, never the DACL.
    if (Wanted & ACCESS_SYSTEM_SECURITY) {
        if (!PrivilegeEnabledLocked(Token, SE_SECURITY_PRIVILEGE)) {
            Denial = STATUS_PRIVILEGE_NOT_HELD;
            AllDenied = true;
        } else {
            Extra |= ACCESS_SYSTEM_SECURITY;
            Wanted &= ~ACCESS_SYSTEM_SECURITY;
            if (PrivilegesUsed)
                *PrivilegesUsed |= SE_USED_SECURITY_PRIVILEGE;
        }
    }
    C.Forbidden = IntegrityDenied(Sd, Token, Mapping);
    if (Wanted & C.Forbidden)
        AllDenied = true;

    if (!AllDenied) {
        EvaluatePass(&C, Wanted, PASS_NORMAL, PrivilegesUsed);
        // Further passes (restricting SIDs, then the AppContainer): each
        // may only take rights away. A write-restricted token only checks
        // its write rights against its restricting SIDs.
        bool Restricted = Token->RestrictedSidCount != 0, Container = Token->AppContainerSid != NULL;
        if (Restricted || Container) {
            memcpy(FirstHave, C.Have, Count * sizeof(ACCESS_MASK));
            memcpy(FirstFailed, C.Failed, Count * sizeof(bool));
            for (int p = 0; p < 2; p++) {
                SEP_PASS Pass = p == 0 ? PASS_RESTRICTED : PASS_APPCONTAINER;
                if ((Pass == PASS_RESTRICTED && !Restricted) || (Pass == PASS_APPCONTAINER && !Container))
                    continue;
                bool WriteOnly = Pass == PASS_RESTRICTED && (Token->TokenFlags & SEP_TOKEN_WRITE_RESTRICTED);
                ACCESS_MASK Checked = WriteOnly ? WriteRights(Mapping) : ~(ACCESS_MASK)0;
                if (!Maximum && !(Wanted & Checked))
                    continue;
                EvaluatePass(&C, Wanted & Checked, Pass, NULL);
                for (uint32_t i = 0; i < Count; i++) {
                    FirstHave[i] &= C.Have[i] | ~Checked;
                    FirstFailed[i] = FirstFailed[i] || C.Failed[i];
                }
            }
            memcpy(C.Have, FirstHave, Count * sizeof(ACCESS_MASK));
            memcpy(C.Failed, FirstFailed, Count * sizeof(bool));
        }
    }
    KeReleaseSpinLock(&Token->Lock, Old);

    for (uint32_t i = 0; i < Results; i++) {
        bool Ok;
        if (AllDenied)
            Ok = false;
        else if (Maximum)
            Ok = !(Wanted & ~C.Have[i]) && (C.Have[i] | Extra | PreviouslyGrantedAccess);
        else
            Ok = !C.Failed[i];
        AccessStatus[i] = Ok ? STATUS_SUCCESS : Denial;
        GrantedAccess[i] = Ok ? (Maximum ? C.Have[i] : Wanted) | Extra | PreviouslyGrantedAccess : 0;
    }
    if (Pool)
        ExFreePoolWithTag(Pool, ACCESS_TAG);
    return STATUS_SUCCESS;
}

bool SeAccessCheck(PSECURITY_DESCRIPTOR Sd, TOKEN *Token, ACCESS_MASK DesiredAccess,
                   ACCESS_MASK PreviouslyGrantedAccess, const GENERIC_MAPPING *Mapping, KPROCESSOR_MODE Mode,
                   ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus, uint32_t *PrivilegesUsed)
{
    SeAccessCheckByType(Sd, NULL, Token, DesiredAccess, PreviouslyGrantedAccess, NULL, 0, Mapping, Mode, false,
                        GrantedAccess, AccessStatus, PrivilegesUsed);
    return NT_SUCCESS(*AccessStatus);
}
