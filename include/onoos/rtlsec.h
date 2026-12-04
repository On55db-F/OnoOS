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
#define RtlAceSid(Ace) ((PSID)&((ACCESS_ALLOWED_ACE *)(Ace))->SidStart)

#endif
