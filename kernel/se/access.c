// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The access check.
//
// Order of evaluation, as documented on Microsoft Learn ("How DACLs Control
// Access to an Object", "Mandatory Integrity Control", "Privileges"):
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
//      groups match deny ACEs only. Inherit-only ACEs are skipped.
//   6. MAXIMUM_ALLOWED: every ACE is read; the result is what was allowed
//      before being denied, plus the rights granted above.
//
// OnoOS choice (documented in docs/SECURITY.md): no-write-up removes the
// type's generic-write rights plus DELETE, WRITE_DAC and WRITE_OWNER, but
// never READ_CONTROL or SYNCHRONIZE; no-read-up and no-execute-up remove the
// generic read / execute rights except READ_CONTROL and SYNCHRONIZE.

#include <onoos/se.h>

#define ACE_AT(Acl, Off) ((ACE_HEADER *)((uint8_t *)(Acl) + (Off)))

// Token lock held. Deny: the SID may also match a deny-only group.
static bool SidInToken(TOKEN *Token, PSID Sid, bool Deny)
{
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
    return SePrivilegeEnabled(SeGetCurrentToken(), Privilege, Mode);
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
        Denied |= (Mapping->GenericWrite | DELETE | WRITE_DAC | WRITE_OWNER) & ~Keep;
    if (Policy & SYSTEM_MANDATORY_LABEL_NO_READ_UP)
        Denied |= Mapping->GenericRead & ~Keep;
    if (Policy & SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP)
        Denied |= Mapping->GenericExecute & ~Keep;
    return Denied;
}

static bool DaclHasOwnerRights(ACL *Dacl)
{
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Dacl->AceCount; i++, Off += ACE_AT(Dacl, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Dacl, Off);
        if ((H->AceType == ACCESS_ALLOWED_ACE_TYPE || H->AceType == ACCESS_DENIED_ACE_TYPE) &&
            !(H->AceFlags & INHERIT_ONLY_ACE) && RtlEqualSid(RtlAceSid(H), SeOwnerRightsSid))
            return true;
    }
    return false;
}

bool SeAccessCheck(PSECURITY_DESCRIPTOR Sd, TOKEN *Token, ACCESS_MASK DesiredAccess,
                   ACCESS_MASK PreviouslyGrantedAccess, const GENERIC_MAPPING *Mapping, KPROCESSOR_MODE Mode,
                   ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus, uint32_t *PrivilegesUsed)
{
    ACCESS_MASK Wanted = DesiredAccess;
    RtlMapGenericMask(&Wanted, Mapping);
    bool Maximum = Wanted & MAXIMUM_ALLOWED;
    Wanted &= ~(MAXIMUM_ALLOWED | PreviouslyGrantedAccess);
    if (PrivilegesUsed)
        *PrivilegesUsed = 0;

    if (Mode == KernelMode || !Sd) {
        *GrantedAccess = Wanted | PreviouslyGrantedAccess | (Maximum ? Mapping->GenericAll : 0);
        *AccessStatus = STATUS_SUCCESS;
        return true;
    }

    BOOLEAN Present, Defaulted;
    ACL *Dacl = NULL;
    PSID Owner = NULL;
    RtlGetDaclSecurityDescriptor(Sd, &Present, &Dacl, &Defaulted);
    if (!Present)
        Dacl = NULL;
    RtlGetOwnerSecurityDescriptor(Sd, &Owner, &Defaulted);

    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    ACCESS_MASK Granted = 0;
    NTSTATUS Status = STATUS_ACCESS_DENIED;

    // ACCESS_SYSTEM_SECURITY: privilege only, never the DACL.
    if (Wanted & ACCESS_SYSTEM_SECURITY) {
        if (!PrivilegeEnabledLocked(Token, SE_SECURITY_PRIVILEGE)) {
            Status = STATUS_PRIVILEGE_NOT_HELD;
            goto Done;
        }
        Granted |= ACCESS_SYSTEM_SECURITY;
        Wanted &= ~ACCESS_SYSTEM_SECURITY;
        if (PrivilegesUsed)
            *PrivilegesUsed |= SE_USED_SECURITY_PRIVILEGE;
    }

    ACCESS_MASK Forbidden = IntegrityDenied(Sd, Token, Mapping);
    if (Wanted & Forbidden)
        goto Done;

    // Rights that the DACL cannot take away.
    ACCESS_MASK Implicit = 0;
    bool IsOwner = Owner && SidInToken(Token, Owner, false);
    if (IsOwner && !(Dacl && DaclHasOwnerRights(Dacl)))
        Implicit |= READ_CONTROL | WRITE_DAC;
    if ((Wanted & WRITE_OWNER) || Maximum) {
        if (PrivilegeEnabledLocked(Token, SE_TAKE_OWNERSHIP_PRIVILEGE)) {
            Implicit |= WRITE_OWNER;
            if (PrivilegesUsed && (Wanted & WRITE_OWNER))
                *PrivilegesUsed |= SE_USED_TAKE_OWNERSHIP_PRIVILEGE;
        }
    }

    if (!Dacl) {
        Granted |= Wanted | (Maximum ? Mapping->GenericAll : 0);
        Granted &= ~Forbidden;
        Status = STATUS_SUCCESS;
        goto Done;
    }

    ACCESS_MASK Remaining = Wanted & ~Implicit;
    ACCESS_MASK Allowed = Implicit, Denied = 0;
    Granted |= Wanted & Implicit;
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Dacl->AceCount; i++, Off += ACE_AT(Dacl, Off)->AceSize) {
        if (!Maximum && !Remaining)
            break;
        ACE_HEADER *H = ACE_AT(Dacl, Off);
        if (H->AceFlags & INHERIT_ONLY_ACE)
            continue;
        if (H->AceType != ACCESS_ALLOWED_ACE_TYPE && H->AceType != ACCESS_DENIED_ACE_TYPE)
            continue;                               // object and callback ACEs: not supported
        bool Deny = H->AceType == ACCESS_DENIED_ACE_TYPE;
        PSID Sid = RtlAceSid(H);
        bool Match = RtlEqualSid(Sid, SeOwnerRightsSid) ? IsOwner : SidInToken(Token, Sid, Deny);
        if (!Match)
            continue;
        ACCESS_MASK Mask = ((ACCESS_ALLOWED_ACE *)H)->Mask;
        RtlMapGenericMask(&Mask, Mapping);
        if (Maximum) {
            if (Deny)
                Denied |= Mask & ~Allowed;
            else
                Allowed |= Mask & ~Denied;
        } else if (Deny) {
            if (Remaining & Mask)
                goto Done;
        } else {
            Granted |= Remaining & Mask;
            Remaining &= ~Mask;
        }
    }

    if (Maximum) {
        ACCESS_MASK All = Allowed & ~Forbidden;
        if (Wanted & ~All)
            goto Done;
        Granted |= All;
        if (!Granted)
            goto Done;                              // nothing at all is allowed
    } else if (Remaining) {
        goto Done;
    }
    Status = STATUS_SUCCESS;

Done:
    KeReleaseSpinLock(&Token->Lock, Old);
    *AccessStatus = Status;
    if (!NT_SUCCESS(Status)) {
        *GrantedAccess = 0;
        return false;
    }
    *GrantedAccess = Granted | PreviouslyGrantedAccess;
    return true;
}
