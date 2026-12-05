// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Run-time library routines for SIDs, ACLs and security descriptors.
// Prototypes follow the Microsoft Learn documentation of the matching Rtl*
// routines. One implementation (dll/ntdll/rtlsec.c, LGPL-2.1-or-later) is
// exported by ntdll.dll and also built into the kernel, which may use LGPL
// code (docs/LICENSING.md, rule 3).
//
// None of these routines allocates memory: callers provide the buffers.

#ifndef ONOOS_RTLSEC_H
#define ONOOS_RTLSEC_H

#include <onoos/ntseapi.h>

#ifndef NTSYSAPI
#define NTSYSAPI
#endif

// SIDs.
NTSYSAPI BOOLEAN RtlValidSid(PSID Sid);
NTSYSAPI ULONG RtlLengthSid(PSID Sid);
NTSYSAPI ULONG RtlLengthRequiredSid(ULONG SubAuthorityCount);
NTSYSAPI BOOLEAN RtlEqualSid(PSID Sid1, PSID Sid2);
NTSYSAPI NTSTATUS RtlInitializeSid(PSID Sid, const SID_IDENTIFIER_AUTHORITY *Authority, UCHAR SubAuthorityCount);
NTSYSAPI ULONG *RtlSubAuthoritySid(PSID Sid, ULONG SubAuthority);
NTSYSAPI UCHAR *RtlSubAuthorityCountSid(PSID Sid);
NTSYSAPI SID_IDENTIFIER_AUTHORITY *RtlIdentifierAuthoritySid(PSID Sid);
NTSYSAPI NTSTATUS RtlCopySid(ULONG DestinationLength, PSID Destination, PSID Source);

// ACLs.
NTSYSAPI NTSTATUS RtlCreateAcl(ACL *Acl, ULONG AclLength, ULONG AclRevision);
NTSYSAPI BOOLEAN RtlValidAcl(ACL *Acl);
NTSYSAPI NTSTATUS RtlGetAce(ACL *Acl, ULONG AceIndex, void **Ace);
NTSYSAPI NTSTATUS RtlAddAccessAllowedAce(ACL *Acl, ULONG AceRevision, ACCESS_MASK AccessMask, PSID Sid);
NTSYSAPI NTSTATUS RtlAddAccessAllowedAceEx(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask,
                                           PSID Sid);
NTSYSAPI NTSTATUS RtlAddAccessDeniedAce(ACL *Acl, ULONG AceRevision, ACCESS_MASK AccessMask, PSID Sid);
NTSYSAPI NTSTATUS RtlAddAccessDeniedAceEx(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask,
                                          PSID Sid);
NTSYSAPI NTSTATUS RtlAddMandatoryAce(ACL *Acl, ULONG AceRevision, ULONG AceFlags, PSID LabelSid, UCHAR AceType,
                                     ACCESS_MASK MandatoryPolicy);

// Security descriptors (absolute or self-relative, read; absolute, written).
NTSYSAPI NTSTATUS RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Revision);
NTSYSAPI BOOLEAN RtlValidSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor);
// Checks a self-relative descriptor of at most Length bytes, including
// every offset, SID and ACL inside it.
NTSYSAPI BOOLEAN RtlValidRelativeSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Length,
                                                    SECURITY_INFORMATION RequiredInformation);
NTSYSAPI ULONG RtlLengthSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor);
NTSYSAPI NTSTATUS RtlGetControlSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor,
                                                  SECURITY_DESCRIPTOR_CONTROL *Control, ULONG *Revision);
NTSYSAPI NTSTATUS RtlSetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID Owner,
                                                BOOLEAN OwnerDefaulted);
NTSYSAPI NTSTATUS RtlGetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID *Owner,
                                                BOOLEAN *OwnerDefaulted);
NTSYSAPI NTSTATUS RtlSetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID Group,
                                                BOOLEAN GroupDefaulted);
NTSYSAPI NTSTATUS RtlGetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID *Group,
                                                BOOLEAN *GroupDefaulted);
NTSYSAPI NTSTATUS RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN DaclPresent,
                                               ACL *Dacl, BOOLEAN DaclDefaulted);
NTSYSAPI NTSTATUS RtlGetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN *DaclPresent,
                                               ACL **Dacl, BOOLEAN *DaclDefaulted);
NTSYSAPI NTSTATUS RtlSetSaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN SaclPresent,
                                               ACL *Sacl, BOOLEAN SaclDefaulted);
NTSYSAPI NTSTATUS RtlGetSaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN *SaclPresent,
                                               ACL **Sacl, BOOLEAN *SaclDefaulted);
// Builds a self-relative copy. *BufferLength is in/out; STATUS_BUFFER_TOO_SMALL
// returns the size needed.
NTSYSAPI NTSTATUS RtlAbsoluteToSelfRelativeSD(PSECURITY_DESCRIPTOR AbsoluteSecurityDescriptor,
                                              PSECURITY_DESCRIPTOR SelfRelativeSecurityDescriptor,
                                              ULONG *BufferLength);

// Access masks.
NTSYSAPI void RtlMapGenericMask(ACCESS_MASK *AccessMask, const GENERIC_MAPPING *GenericMapping);
NTSYSAPI BOOLEAN RtlAreAllAccessesGranted(ACCESS_MASK GrantedAccess, ACCESS_MASK DesiredAccess);
NTSYSAPI BOOLEAN RtlAreAnyAccessesGranted(ACCESS_MASK GrantedAccess, ACCESS_MASK DesiredAccess);

// The SID of an ACE of the common layout (allowed, denied, audit, label).
NTSYSAPI NTSTATUS RtlAddAccessAllowedObjectAce(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask,
                                               const SE_GUID *ObjectTypeGuid, const SE_GUID *InheritedObjectTypeGuid,
                                               PSID Sid);
NTSYSAPI NTSTATUS RtlAddAccessDeniedObjectAce(ACL *Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask,
                                              const SE_GUID *ObjectTypeGuid, const SE_GUID *InheritedObjectTypeGuid,
                                              PSID Sid);

static inline bool RtlIsObjectAceType(uint8_t AceType)
{
    return AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE || AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
           AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE || AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE ||
           AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE || AceType == SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE;
}
// ACE types followed by application data (callback ACEs, and the resource
// attribute ACE whose data is a CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1).
static inline bool RtlIsCallbackAceType(uint8_t AceType)
{
    return AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE || AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE ||
           AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE || AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE ||
           AceType == SYSTEM_AUDIT_CALLBACK_ACE_TYPE || AceType == SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE ||
           AceType == SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE;
}

// Bytes before the SID in an ACE of this type and object flags.
static inline uint32_t RtlAceSidOffset(uint8_t AceType, uint32_t ObjectFlags)
{
    if (!RtlIsObjectAceType(AceType))
        return 8;
    return 12 + ((ObjectFlags & ACE_OBJECT_TYPE_PRESENT) ? 16 : 0) +
           ((ObjectFlags & ACE_INHERITED_OBJECT_TYPE_PRESENT) ? 16 : 0);
}

// The SID of an ACE of any supported type (plain or object ACE). The ACE
// must have been validated (RtlValidAcl).
static inline PSID RtlAceSid(const void *Ace)
{
    const ACE_HEADER *H = (const ACE_HEADER *)Ace;
    uint32_t Flags = RtlIsObjectAceType(H->AceType) ? ((const ACCESS_ALLOWED_OBJECT_ACE *)Ace)->Flags : 0;
    return (PSID)((uint8_t *)Ace + RtlAceSidOffset(H->AceType, Flags));
}

// The application data of a callback ACE (validated): what follows the SID.
static inline const uint8_t *RtlAceApplicationData(const void *Ace, uint32_t *Length)
{
    const ACE_HEADER *H = (const ACE_HEADER *)Ace;
    const SID *Sid = (const SID *)RtlAceSid(Ace);
    uint32_t At = (uint32_t)((const uint8_t *)Sid - (const uint8_t *)Ace) + 8 + 4u * Sid->SubAuthorityCount;
    *Length = H->AceSize > At ? H->AceSize - At : 0;
    return (const uint8_t *)Ace + At;
}
// The object type GUID of an object ACE, or NULL if it has none.
static inline const SE_GUID *RtlAceObjectType(const void *Ace)
{
    const ACCESS_ALLOWED_OBJECT_ACE *A = (const ACCESS_ALLOWED_OBJECT_ACE *)Ace;
    if (!RtlIsObjectAceType(A->Header.AceType) || !(A->Flags & ACE_OBJECT_TYPE_PRESENT))
        return NULL;
    return &A->ObjectType;
}

// The inherited object type GUID of an object ACE, or NULL.
static inline const SE_GUID *RtlAceInheritedObjectType(const void *Ace)
{
    const ACCESS_ALLOWED_OBJECT_ACE *A = (const ACCESS_ALLOWED_OBJECT_ACE *)Ace;
    if (!RtlIsObjectAceType(A->Header.AceType) || !(A->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT))
        return NULL;
    return (const SE_GUID *)((const uint8_t *)Ace + 12 + ((A->Flags & ACE_OBJECT_TYPE_PRESENT) ? 16 : 0));
}

#endif
