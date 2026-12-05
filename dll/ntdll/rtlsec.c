// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Run-time library routines for SIDs, ACLs and security descriptors.
//
// Exported by ntdll.dll and also compiled into the kernel (LGPL code may be
// used in the GPL kernel, docs/LICENSING.md rule 3), so the kernel and user
// mode agree on every format. This file must only include headers from
// include/ and must not allocate memory.
//
// Behaviour follows the Microsoft Learn documentation of the Rtl* routines
// and the [MS-DTYP] description of SID, ACL, ACE and SECURITY_DESCRIPTOR.

#include <onoos/rtlsec.h>

void *memcpy(void *Destination, const void *Source, size_t Count);
void *memset(void *Destination, int Value, size_t Count);
int memcmp(const void *A, const void *B, size_t Count);

// --- SIDs ---------------------------------------------------------------------

ULONG RtlLengthRequiredSid(ULONG SubAuthorityCount)
{
    return 8 + SubAuthorityCount * 4;
}

BOOLEAN RtlValidSid(PSID Sid)
{
    SID *S = Sid;
    return S && S->Revision == SID_REVISION && S->SubAuthorityCount <= SID_MAX_SUB_AUTHORITIES;
}

ULONG RtlLengthSid(PSID Sid)
{
    return RtlLengthRequiredSid(((SID *)Sid)->SubAuthorityCount);
}

BOOLEAN RtlEqualSid(PSID Sid1, PSID Sid2)
{
    SID *A = Sid1, *B = Sid2;
    if (A->Revision != B->Revision || A->SubAuthorityCount != B->SubAuthorityCount)
        return false;
    return memcmp(A, B, RtlLengthSid(A)) == 0;
}

NTSTATUS RtlInitializeSid(PSID Sid, const SID_IDENTIFIER_AUTHORITY *Authority, UCHAR SubAuthorityCount)
{
    SID *S = Sid;
    if (SubAuthorityCount > SID_MAX_SUB_AUTHORITIES)
        return STATUS_INVALID_PARAMETER;
    S->Revision = SID_REVISION;
    S->SubAuthorityCount = SubAuthorityCount;
    S->IdentifierAuthority = *Authority;
    return STATUS_SUCCESS;
}

ULONG *RtlSubAuthoritySid(PSID Sid, ULONG SubAuthority)
{
    return &((SID *)Sid)->SubAuthority[SubAuthority];
}

UCHAR *RtlSubAuthorityCountSid(PSID Sid)
{
    return &((SID *)Sid)->SubAuthorityCount;
}

SID_IDENTIFIER_AUTHORITY *RtlIdentifierAuthoritySid(PSID Sid)
{
    return &((SID *)Sid)->IdentifierAuthority;
}

NTSTATUS RtlCopySid(ULONG DestinationLength, PSID Destination, PSID Source)
{
    ULONG Length = RtlLengthSid(Source);
    if (DestinationLength < Length)
        return STATUS_BUFFER_TOO_SMALL;
    memcpy(Destination, Source, Length);
    return STATUS_SUCCESS;
}

// --- ACLs ---------------------------------------------------------------------

NTSTATUS RtlCreateAcl(ACL *Acl, ULONG AclLength, ULONG AclRevision)
{
    if (AclLength < sizeof(ACL) || AclLength > 0xFFFF)
        return STATUS_BUFFER_TOO_SMALL;
    if (AclRevision < MIN_ACL_REVISION || AclRevision > MAX_ACL_REVISION)
        return STATUS_INVALID_PARAMETER;
    memset(Acl, 0, sizeof(ACL));
    Acl->AclRevision = (uint8_t)AclRevision;
    Acl->AclSize = (uint16_t)(AclLength & ~3u);
    return STATUS_SUCCESS;
}

// Checks one ACE that fits in Room bytes.
static bool ValidAce(const ACE_HEADER *Ace, ULONG Room)
{
    if (Room < sizeof(ACE_HEADER) || Ace->AceSize < sizeof(ACE_HEADER) || Ace->AceSize > Room ||
        (Ace->AceSize & 3))
        return false;
    switch (Ace->AceType) {
    case ACCESS_ALLOWED_ACE_TYPE:
    case ACCESS_DENIED_ACE_TYPE:
    case SYSTEM_AUDIT_ACE_TYPE:
    case SYSTEM_ALARM_ACE_TYPE:
    case SYSTEM_MANDATORY_LABEL_ACE_TYPE:
    case ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
    case ACCESS_DENIED_CALLBACK_ACE_TYPE:
    case SYSTEM_AUDIT_CALLBACK_ACE_TYPE:
    case SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE: {
        // (Callback and resource attribute ACEs: application data follows.)
        // Fixed part, then a whole valid SID.
        if (Ace->AceSize < 8 + 8)
            return false;
        SID *Sid = RtlAceSid(Ace);
        if (Sid->Revision != SID_REVISION || Sid->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES)
            return false;
        return 8 + RtlLengthSid(Sid) <= Ace->AceSize;
    }
    case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
    case ACCESS_DENIED_OBJECT_ACE_TYPE:
    case SYSTEM_AUDIT_OBJECT_ACE_TYPE:
    case ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE:
    case ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE:
    case SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE: {
        // Header, mask, flags, the GUIDs the flags name, then a whole SID.
        if (Ace->AceSize < 12)
            return false;
        uint32_t Flags = ((const ACCESS_ALLOWED_OBJECT_ACE *)Ace)->Flags;
        if (Flags & ~(ACE_OBJECT_TYPE_PRESENT | ACE_INHERITED_OBJECT_TYPE_PRESENT))
            return false;
        uint32_t At = RtlAceSidOffset(Ace->AceType, Flags);
        if (At + 8 > Ace->AceSize)
            return false;
        SID *Sid = RtlAceSid(Ace);
        if (Sid->Revision != SID_REVISION || Sid->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES)
            return false;
        return At + RtlLengthSid(Sid) <= Ace->AceSize;
    }
    default:
        // Other types are kept but never match anything in OnoOS's access
        // check.
        return true;
    }
}

BOOLEAN RtlValidAcl(ACL *Acl)
{
    if (!Acl || Acl->AclRevision < MIN_ACL_REVISION || Acl->AclRevision > MAX_ACL_REVISION ||
        Acl->AclSize < sizeof(ACL) || (Acl->AclSize & 3))
        return false;
    ULONG Offset = sizeof(ACL);
    for (uint16_t i = 0; i < Acl->AceCount; i++) {
        const ACE_HEADER *Ace = (const ACE_HEADER *)((const uint8_t *)Acl + Offset);
        if (!ValidAce(Ace, Acl->AclSize - Offset))
            return false;
        if (RtlIsObjectAceType(Ace->AceType) && Acl->AclRevision < ACL_REVISION_DS)
            return false;                       // object ACEs need a DS revision ACL
        Offset += Ace->AceSize;
    }
    return true;
}

NTSTATUS RtlGetAce(ACL *Acl, ULONG AceIndex, void **Ace)
{
    if (!Acl || AceIndex >= Acl->AceCount)
        return STATUS_INVALID_PARAMETER;
    uint8_t *P = (uint8_t *)Acl + sizeof(ACL);
    uint8_t *End = (uint8_t *)Acl + Acl->AclSize;
    for (ULONG i = 0; i < AceIndex; i++) {
        if (P + sizeof(ACE_HEADER) > End || ((ACE_HEADER *)P)->AceSize < sizeof(ACE_HEADER))
            return STATUS_INVALID_PARAMETER;
        P += ((ACE_HEADER *)P)->AceSize;
    }
    if (P + sizeof(ACE_HEADER) > End)
        return STATUS_INVALID_PARAMETER;
    *Ace = P;
    return STATUS_SUCCESS;
}

// First free byte after the last ACE, or NULL if the ACL is malformed.
static uint8_t *AclEnd(ACL *Acl)
{
    uint8_t *P = (uint8_t *)Acl + sizeof(ACL);
    uint8_t *Limit = (uint8_t *)Acl + Acl->AclSize;
    for (uint16_t i = 0; i < Acl->AceCount; i++) {
        if (P + sizeof(ACE_HEADER) > Limit || ((ACE_HEADER *)P)->AceSize < sizeof(ACE_HEADER))
            return NULL;
        P += ((ACE_HEADER *)P)->AceSize;
    }
    return P <= Limit ? P : NULL;
}

static NTSTATUS AddAce(ACL *Acl, ULONG AceRevision, UCHAR Type, ULONG AceFlags, ACCESS_MASK Mask, PSID Sid)
{
    if (!RtlValidSid(Sid))
        return STATUS_INVALID_SID;
    if (!Acl || Acl->AclRevision < MIN_ACL_REVISION || Acl->AclRevision > MAX_ACL_REVISION ||
        AceRevision > MAX_ACL_REVISION)
        return STATUS_REVISION_MISMATCH;
    if (AceFlags & ~(VALID_INHERIT_FLAGS | SUCCESSFUL_ACCESS_ACE_FLAG | FAILED_ACCESS_ACE_FLAG))
        return STATUS_INVALID_PARAMETER;
    uint8_t *End = AclEnd(Acl);
    if (!End)
        return STATUS_INVALID_ACL;
    ULONG Size = 8 + RtlLengthSid(Sid);
    if ((ULONG)(End - (uint8_t *)Acl) + Size > Acl->AclSize)
        return STATUS_ALLOTTED_SPACE_EXCEEDED;
    ACCESS_ALLOWED_ACE *Ace = (ACCESS_ALLOWED_ACE *)End;
    Ace->Header.AceType = Type;
    Ace->Header.AceFlags = (uint8_t)AceFlags;
    Ace->Header.AceSize = (uint16_t)Size;
    Ace->Mask = Mask;
    memcpy(RtlAceSid(Ace), Sid, RtlLengthSid(Sid));
    Acl->AceCount++;
    return STATUS_SUCCESS;
}

NTSTATUS RtlAddAccessAllowedAce(ACL *Acl, ULONG AceRevision, ACCESS_MASK AccessMask, PSID Sid)
{
    return AddAce(Acl, AceRevision, ACCESS_ALLOWED_ACE_TYPE, 0, AccessMask, Sid);
}

NTSTATUS RtlAddAccessAllowedAceEx(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask, PSID Sid)
{
    return AddAce(Acl, AceRevision, ACCESS_ALLOWED_ACE_TYPE, AceFlags, AccessMask, Sid);
}

NTSTATUS RtlAddAccessDeniedAce(ACL *Acl, ULONG AceRevision, ACCESS_MASK AccessMask, PSID Sid)
{
    return AddAce(Acl, AceRevision, ACCESS_DENIED_ACE_TYPE, 0, AccessMask, Sid);
}

NTSTATUS RtlAddAccessDeniedAceEx(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask, PSID Sid)
{
    return AddAce(Acl, AceRevision, ACCESS_DENIED_ACE_TYPE, AceFlags, AccessMask, Sid);
}

static NTSTATUS AddObjectAce(ACL *Acl, ULONG AceRevision, UCHAR Type, ULONG AceFlags, ACCESS_MASK Mask,
                             const SE_GUID *ObjectType, const SE_GUID *InheritedObjectType, PSID Sid)
{
    if (!RtlValidSid(Sid))
        return STATUS_INVALID_SID;
    if (!Acl || Acl->AclRevision < MIN_ACL_REVISION || Acl->AclRevision > MAX_ACL_REVISION ||
        AceRevision != ACL_REVISION_DS)
        return STATUS_REVISION_MISMATCH;
    if (AceFlags & ~(VALID_INHERIT_FLAGS | SUCCESSFUL_ACCESS_ACE_FLAG | FAILED_ACCESS_ACE_FLAG))
        return STATUS_INVALID_PARAMETER;
    uint8_t *End = AclEnd(Acl);
    if (!End)
        return STATUS_INVALID_ACL;
    uint32_t Flags = (ObjectType ? ACE_OBJECT_TYPE_PRESENT : 0) |
                     (InheritedObjectType ? ACE_INHERITED_OBJECT_TYPE_PRESENT : 0);
    uint32_t At = RtlAceSidOffset(Type, Flags);
    ULONG Size = At + RtlLengthSid(Sid);
    if ((ULONG)(End - (uint8_t *)Acl) + Size > Acl->AclSize)
        return STATUS_ALLOTTED_SPACE_EXCEEDED;
    ACCESS_ALLOWED_OBJECT_ACE *Ace = (ACCESS_ALLOWED_OBJECT_ACE *)End;
    Ace->Header.AceType = Type;
    Ace->Header.AceFlags = (uint8_t)AceFlags;
    Ace->Header.AceSize = (uint16_t)Size;
    Ace->Mask = Mask;
    Ace->Flags = Flags;
    uint8_t *P = End + 12;
    if (ObjectType) {
        memcpy(P, ObjectType, sizeof(SE_GUID));
        P += sizeof(SE_GUID);
    }
    if (InheritedObjectType) {
        memcpy(P, InheritedObjectType, sizeof(SE_GUID));
        P += sizeof(SE_GUID);
    }
    memcpy(P, Sid, RtlLengthSid(Sid));
    Acl->AclRevision = ACL_REVISION_DS;         // object ACEs need the DS revision
    Acl->AceCount++;
    return STATUS_SUCCESS;
}

NTSTATUS RtlAddAccessAllowedObjectAce(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask,
                                      const SE_GUID *ObjectTypeGuid, const SE_GUID *InheritedObjectTypeGuid, PSID Sid)
{
    return AddObjectAce(Acl, AceRevision, ACCESS_ALLOWED_OBJECT_ACE_TYPE, AceFlags, AccessMask, ObjectTypeGuid,
                        InheritedObjectTypeGuid, Sid);
}

NTSTATUS RtlAddAccessDeniedObjectAce(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask,
                                     const SE_GUID *ObjectTypeGuid, const SE_GUID *InheritedObjectTypeGuid, PSID Sid)
{
    return AddObjectAce(Acl, AceRevision, ACCESS_DENIED_OBJECT_ACE_TYPE, AceFlags, AccessMask, ObjectTypeGuid,
                        InheritedObjectTypeGuid, Sid);
}

NTSTATUS RtlAddMandatoryAce(ACL *Acl, ULONG AceRevision, ULONG AceFlags, PSID LabelSid, UCHAR AceType,
                            ACCESS_MASK MandatoryPolicy)
{
    static const SID_IDENTIFIER_AUTHORITY Mandatory = SECURITY_MANDATORY_LABEL_AUTHORITY;
    if (AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE || (MandatoryPolicy & ~SYSTEM_MANDATORY_LABEL_VALID_MASK))
        return STATUS_INVALID_PARAMETER;
    if (!RtlValidSid(LabelSid) || ((SID *)LabelSid)->SubAuthorityCount != 1 ||
        memcmp(&((SID *)LabelSid)->IdentifierAuthority, &Mandatory, sizeof(Mandatory)) != 0)
        return STATUS_INVALID_SID;
    return AddAce(Acl, AceRevision, AceType, AceFlags, MandatoryPolicy, LabelSid);
}

// --- Security descriptors ----------------------------------------------------

static void *Component(PSECURITY_DESCRIPTOR Sd, int Which)
{
    SECURITY_DESCRIPTOR *A = Sd;
    if (A->Control & SE_SELF_RELATIVE) {
        SECURITY_DESCRIPTOR_RELATIVE *R = Sd;
        uint32_t Offsets[4] = { R->Owner, R->Group, R->Sacl, R->Dacl };
        return Offsets[Which] ? (uint8_t *)Sd + Offsets[Which] : NULL;
    }
    void *Pointers[4] = { A->Owner, A->Group, A->Sacl, A->Dacl };
    return Pointers[Which];
}

#define SD_OWNER 0
#define SD_GROUP 1
#define SD_SACL  2
#define SD_DACL  3

NTSTATUS RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Revision)
{
    if (Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    memset(SecurityDescriptor, 0, sizeof(SECURITY_DESCRIPTOR));
    ((SECURITY_DESCRIPTOR *)SecurityDescriptor)->Revision = SECURITY_DESCRIPTOR_REVISION;
    return STATUS_SUCCESS;
}

BOOLEAN RtlValidSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor)
{
    SECURITY_DESCRIPTOR *Sd = SecurityDescriptor;
    if (!Sd || Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
        return false;
    PSID Owner = Component(Sd, SD_OWNER), Group = Component(Sd, SD_GROUP);
    if ((Owner && !RtlValidSid(Owner)) || (Group && !RtlValidSid(Group)))
        return false;
    ACL *Dacl = Component(Sd, SD_DACL), *Sacl = Component(Sd, SD_SACL);
    if ((Sd->Control & SE_DACL_PRESENT) && Dacl && !RtlValidAcl(Dacl))
        return false;
    if ((Sd->Control & SE_SACL_PRESENT) && Sacl && !RtlValidAcl(Sacl))
        return false;
    return true;
}

// A SID at Offset, wholly inside [0, Length).
static bool RelativeSidOk(const uint8_t *Base, ULONG Length, uint32_t Offset)
{
    if (!Offset)
        return true;
    if (Offset < sizeof(SECURITY_DESCRIPTOR_RELATIVE) || Offset > Length || Length - Offset < 8)
        return false;
    SID *Sid = (SID *)(Base + Offset);
    return RtlValidSid(Sid) && RtlLengthSid(Sid) <= Length - Offset;
}

static bool RelativeAclOk(const uint8_t *Base, ULONG Length, uint32_t Offset)
{
    if (!Offset)
        return true;
    if (Offset < sizeof(SECURITY_DESCRIPTOR_RELATIVE) || Offset > Length || Length - Offset < sizeof(ACL))
        return false;
    ACL *Acl = (ACL *)(Base + Offset);
    return Acl->AclSize <= Length - Offset && RtlValidAcl(Acl);
}

BOOLEAN RtlValidRelativeSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Length,
                                           SECURITY_INFORMATION RequiredInformation)
{
    SECURITY_DESCRIPTOR_RELATIVE *R = SecurityDescriptor;
    if (!R || Length < sizeof(*R) || R->Revision != SECURITY_DESCRIPTOR_REVISION ||
        !(R->Control & SE_SELF_RELATIVE))
        return false;
    const uint8_t *B = SecurityDescriptor;
    if (!RelativeSidOk(B, Length, R->Owner) || !RelativeSidOk(B, Length, R->Group) ||
        !RelativeAclOk(B, Length, R->Dacl) || !RelativeAclOk(B, Length, R->Sacl))
        return false;
    if ((RequiredInformation & OWNER_SECURITY_INFORMATION) && !R->Owner)
        return false;
    if ((RequiredInformation & GROUP_SECURITY_INFORMATION) && !R->Group)
        return false;
    if ((RequiredInformation & DACL_SECURITY_INFORMATION) && !(R->Control & SE_DACL_PRESENT))
        return false;
    if ((RequiredInformation & SACL_SECURITY_INFORMATION) && !(R->Control & SE_SACL_PRESENT))
        return false;
    return true;
}

static ULONG Align4(ULONG Value)
{
    return (Value + 3) & ~3u;
}

ULONG RtlLengthSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor)
{
    SECURITY_DESCRIPTOR *Sd = SecurityDescriptor;
    ULONG Length = (Sd->Control & SE_SELF_RELATIVE) ? sizeof(SECURITY_DESCRIPTOR_RELATIVE)
                                                     : sizeof(SECURITY_DESCRIPTOR);
    PSID Owner = Component(Sd, SD_OWNER), Group = Component(Sd, SD_GROUP);
    ACL *Dacl = Component(Sd, SD_DACL), *Sacl = Component(Sd, SD_SACL);
    if (Owner)
        Length += Align4(RtlLengthSid(Owner));
    if (Group)
        Length += Align4(RtlLengthSid(Group));
    if ((Sd->Control & SE_DACL_PRESENT) && Dacl)
        Length += Align4(Dacl->AclSize);
    if ((Sd->Control & SE_SACL_PRESENT) && Sacl)
        Length += Align4(Sacl->AclSize);
    return Length;
}

NTSTATUS RtlGetControlSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor,
                                         SECURITY_DESCRIPTOR_CONTROL *Control, ULONG *Revision)
{
    SECURITY_DESCRIPTOR *Sd = SecurityDescriptor;
    *Revision = Sd->Revision;
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    *Control = Sd->Control;
    return STATUS_SUCCESS;
}

static NTSTATUS CheckAbsolute(SECURITY_DESCRIPTOR *Sd)
{
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    if (Sd->Control & SE_SELF_RELATIVE)
        return STATUS_INVALID_SECURITY_DESCR;
    return STATUS_SUCCESS;
}

NTSTATUS RtlSetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID Owner, BOOLEAN OwnerDefaulted)
{
    SECURITY_DESCRIPTOR *Sd = SecurityDescriptor;
    NTSTATUS Status = CheckAbsolute(Sd);
    if (!NT_SUCCESS(Status))
        return Status;
    Sd->Owner = Owner;
    Sd->Control = (Sd->Control & ~SE_OWNER_DEFAULTED) | (OwnerDefaulted ? SE_OWNER_DEFAULTED : 0);
    return STATUS_SUCCESS;
}

NTSTATUS RtlGetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID *Owner, BOOLEAN *OwnerDefaulted)
{
    SECURITY_DESCRIPTOR *Sd = SecurityDescriptor;
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    *Owner = Component(Sd, SD_OWNER);
    *OwnerDefaulted = (Sd->Control & SE_OWNER_DEFAULTED) != 0;
    return STATUS_SUCCESS;
}

NTSTATUS RtlSetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID Group, BOOLEAN GroupDefaulted)
{
    SECURITY_DESCRIPTOR *Sd = SecurityDescriptor;
    NTSTATUS Status = CheckAbsolute(Sd);
    if (!NT_SUCCESS(Status))
        return Status;
    Sd->Group = Group;
    Sd->Control = (Sd->Control & ~SE_GROUP_DEFAULTED) | (GroupDefaulted ? SE_GROUP_DEFAULTED : 0);
    return STATUS_SUCCESS;
}

NTSTATUS RtlGetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID *Group, BOOLEAN *GroupDefaulted)
{
    SECURITY_DESCRIPTOR *Sd = SecurityDescriptor;
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    *Group = Component(Sd, SD_GROUP);
    *GroupDefaulted = (Sd->Control & SE_GROUP_DEFAULTED) != 0;
    return STATUS_SUCCESS;
}

static NTSTATUS SetAcl(SECURITY_DESCRIPTOR *Sd, bool Dacl, BOOLEAN Present, ACL *Acl, BOOLEAN Defaulted)
{
    NTSTATUS Status = CheckAbsolute(Sd);
    if (!NT_SUCCESS(Status))
        return Status;
    SECURITY_DESCRIPTOR_CONTROL PresentBit = Dacl ? SE_DACL_PRESENT : SE_SACL_PRESENT;
    SECURITY_DESCRIPTOR_CONTROL DefaultedBit = Dacl ? SE_DACL_DEFAULTED : SE_SACL_DEFAULTED;
    Sd->Control &= ~(PresentBit | DefaultedBit);
    if (Present) {
        Sd->Control |= PresentBit | (Defaulted ? DefaultedBit : 0);
        if (Dacl)
            Sd->Dacl = Acl;
        else
            Sd->Sacl = Acl;
    } else if (Dacl) {
        Sd->Dacl = NULL;
    } else {
        Sd->Sacl = NULL;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS GetAcl(SECURITY_DESCRIPTOR *Sd, bool Dacl, BOOLEAN *Present, ACL **Acl, BOOLEAN *Defaulted)
{
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    SECURITY_DESCRIPTOR_CONTROL PresentBit = Dacl ? SE_DACL_PRESENT : SE_SACL_PRESENT;
    SECURITY_DESCRIPTOR_CONTROL DefaultedBit = Dacl ? SE_DACL_DEFAULTED : SE_SACL_DEFAULTED;
    *Present = (Sd->Control & PresentBit) != 0;
    // Not present: the documented outputs are undefined; give defined ones
    // so that no caller can act on stale stack contents.
    *Acl = NULL;
    *Defaulted = false;
    if (*Present) {
        *Acl = Component(Sd, Dacl ? SD_DACL : SD_SACL);
        *Defaulted = (Sd->Control & DefaultedBit) != 0;
    }
    return STATUS_SUCCESS;
}

NTSTATUS RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN DaclPresent, ACL *Dacl,
                                      BOOLEAN DaclDefaulted)
{
    return SetAcl(SecurityDescriptor, true, DaclPresent, Dacl, DaclDefaulted);
}

NTSTATUS RtlGetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN *DaclPresent, ACL **Dacl,
                                      BOOLEAN *DaclDefaulted)
{
    return GetAcl(SecurityDescriptor, true, DaclPresent, Dacl, DaclDefaulted);
}

NTSTATUS RtlSetSaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN SaclPresent, ACL *Sacl,
                                      BOOLEAN SaclDefaulted)
{
    return SetAcl(SecurityDescriptor, false, SaclPresent, Sacl, SaclDefaulted);
}

NTSTATUS RtlGetSaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN *SaclPresent, ACL **Sacl,
                                      BOOLEAN *SaclDefaulted)
{
    return GetAcl(SecurityDescriptor, false, SaclPresent, Sacl, SaclDefaulted);
}

NTSTATUS RtlAbsoluteToSelfRelativeSD(PSECURITY_DESCRIPTOR AbsoluteSecurityDescriptor,
                                     PSECURITY_DESCRIPTOR SelfRelativeSecurityDescriptor, ULONG *BufferLength)
{
    SECURITY_DESCRIPTOR *A = AbsoluteSecurityDescriptor;
    if (A->Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    if (A->Control & SE_SELF_RELATIVE)
        return STATUS_BAD_DESCRIPTOR_FORMAT;

    PSID Owner = A->Owner, Group = A->Group;
    ACL *Sacl = (A->Control & SE_SACL_PRESENT) ? A->Sacl : NULL;
    ACL *Dacl = (A->Control & SE_DACL_PRESENT) ? A->Dacl : NULL;
    ULONG Needed = sizeof(SECURITY_DESCRIPTOR_RELATIVE);
    if (Owner) Needed += Align4(RtlLengthSid(Owner));
    if (Group) Needed += Align4(RtlLengthSid(Group));
    if (Sacl) Needed += Align4(Sacl->AclSize);
    if (Dacl) Needed += Align4(Dacl->AclSize);
    if (*BufferLength < Needed) {
        *BufferLength = Needed;
        return STATUS_BUFFER_TOO_SMALL;
    }

    uint8_t *Out = SelfRelativeSecurityDescriptor;
    SECURITY_DESCRIPTOR_RELATIVE *R = SelfRelativeSecurityDescriptor;
    memset(Out, 0, Needed);
    R->Revision = A->Revision;
    R->Control = A->Control | SE_SELF_RELATIVE;
    ULONG Offset = sizeof(*R);
    // The documented order of the components: SACL, DACL, owner, group.
    if (Sacl) {
        memcpy(Out + Offset, Sacl, Sacl->AclSize);
        R->Sacl = Offset;
        Offset += Align4(Sacl->AclSize);
    }
    if (Dacl) {
        memcpy(Out + Offset, Dacl, Dacl->AclSize);
        R->Dacl = Offset;
        Offset += Align4(Dacl->AclSize);
    }
    if (Owner) {
        memcpy(Out + Offset, Owner, RtlLengthSid(Owner));
        R->Owner = Offset;
        Offset += Align4(RtlLengthSid(Owner));
    }
    if (Group) {
        memcpy(Out + Offset, Group, RtlLengthSid(Group));
        R->Group = Offset;
        Offset += Align4(RtlLengthSid(Group));
    }
    *BufferLength = Needed;
    return STATUS_SUCCESS;
}

// --- Access masks --------------------------------------------------------------

void RtlMapGenericMask(ACCESS_MASK *AccessMask, const GENERIC_MAPPING *GenericMapping)
{
    ACCESS_MASK A = *AccessMask;
    if (A & GENERIC_READ)
        A |= GenericMapping->GenericRead;
    if (A & GENERIC_WRITE)
        A |= GenericMapping->GenericWrite;
    if (A & GENERIC_EXECUTE)
        A |= GenericMapping->GenericExecute;
    if (A & GENERIC_ALL)
        A |= GenericMapping->GenericAll;
    *AccessMask = A & ~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
}

BOOLEAN RtlAreAllAccessesGranted(ACCESS_MASK GrantedAccess, ACCESS_MASK DesiredAccess)
{
    return (DesiredAccess & ~GrantedAccess) == 0;
}

BOOLEAN RtlAreAnyAccessesGranted(ACCESS_MASK GrantedAccess, ACCESS_MASK DesiredAccess)
{
    return (DesiredAccess & GrantedAccess) != 0;
}
