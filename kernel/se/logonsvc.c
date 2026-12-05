// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Token creation services: NtCreateToken (for the logon process, with
// SeCreateTokenPrivilege), NtFilterToken (restricted and limited tokens),
// NtCompareTokens and NtAllocateLocallyUniqueId. Semantics follow the
// Microsoft Learn documentation of NtCreateToken / ZwCreateToken
// parameters, CreateRestrictedToken, NtCompareTokens and
// AllocateLocallyUniqueId.

#include "sep.h"

NTSTATUS NtAllocateLocallyUniqueId(LUID *Luid)
{
    LUID Value = SeAllocateLuid();
    return MmCopyToUser(Luid, &Value, sizeof(Value));
}

#define VALID_GROUP_ATTRIBUTES                                                                                   \
    (SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED | SE_GROUP_OWNER |                     \
     SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED | SE_GROUP_RESOURCE |          \
     SE_GROUP_LOGON_ID)

// Copies a pointer-to-SID structure (TOKEN_USER, TOKEN_OWNER, ...) whose
// first member is the SID pointer.
static NTSTATUS CaptureSidAt(const void *User, uint8_t Sid[SECURITY_MAX_SID_SIZE])
{
    void *Pointer;
    NTSTATUS Status = MmCopyFromUser(&Pointer, User, sizeof(Pointer));
    return NT_SUCCESS(Status) ? SepCaptureSid(Pointer, Sid) : Status;
}

NTSTATUS NtCreateToken(HANDLE *TokenHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *UserAttributes,
                       TOKEN_TYPE Type, LUID *UserAuthenticationId, LARGE_INTEGER *ExpirationTime,
                       TOKEN_USER *User, TOKEN_GROUPS *Groups, TOKEN_PRIVILEGES *Privileges, TOKEN_OWNER *Owner,
                       TOKEN_PRIMARY_GROUP *PrimaryGroup, TOKEN_DEFAULT_DACL *DefaultDacl, TOKEN_SOURCE *Source)
{
    NTSTATUS Status = MmProbeForWrite(TokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Type != TokenPrimary && Type != TokenImpersonation)
        return STATUS_BAD_TOKEN_TYPE;
    if (!SeSinglePrivilegeCheck(SeLuid(SE_CREATE_TOKEN_PRIVILEGE), UserMode))
        return STATUS_PRIVILEGE_NOT_HELD;
    if (!User || !Groups || !Privileges || !PrimaryGroup || !Source || !UserAuthenticationId || !ExpirationTime)
        return STATUS_INVALID_PARAMETER;

    // Capture everything before looking at any of it.
    uint8_t UserSid[SECURITY_MAX_SID_SIZE], OwnerSid[SECURITY_MAX_SID_SIZE], GroupSid[SECURITY_MAX_SID_SIZE];
    uint32_t UserSidAttributes;
    LUID AuthenticationId;
    LARGE_INTEGER Expiration;
    TOKEN_SOURCE CapturedSource;
    SEP_CAPTURED_GROUPS CapturedGroups = { 0 };
    uint32_t PrivilegeCount = 0;
    LUID_AND_ATTRIBUTES *CapturedPrivileges = NULL;
    ACL *Dacl = NULL;
    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes = NULL;
    TOKEN *Token = NULL;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        return Status;
    if (!NT_SUCCESS(Status = MmCopyFromUser(&AuthenticationId, UserAuthenticationId, sizeof(LUID))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&Expiration, ExpirationTime, sizeof(Expiration))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&CapturedSource, Source, sizeof(CapturedSource))) ||
        !NT_SUCCESS(Status = CaptureSidAt(User, UserSid)) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&UserSidAttributes, &User->User.Attributes, sizeof(uint32_t))) ||
        !NT_SUCCESS(Status = CaptureSidAt(PrimaryGroup, GroupSid)) ||
        (Owner && !NT_SUCCESS(Status = CaptureSidAt(Owner, OwnerSid))) ||
        !NT_SUCCESS(Status = SepCaptureGroups(Groups, false, &CapturedGroups)) ||
        !NT_SUCCESS(Status = SepCapturePrivileges(Privileges, 64, &PrivilegeCount, &CapturedPrivileges)))
        goto Out;
    if (DefaultDacl) {
        ACL *Pointer;
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Pointer, &DefaultDacl->DefaultDacl, sizeof(Pointer))) ||
            (Pointer && !NT_SUCCESS(Status = SepCaptureAcl(Pointer, &Dacl))))
            goto Out;
    }
    if (Attributes && Attributes->ObjectName && Attributes->ObjectName->Length) {
        Status = STATUS_INVALID_PARAMETER;          // tokens have no names
        goto Out;
    }

    // Check what was captured.
    if (UserSidAttributes & ~SE_GROUP_USE_FOR_DENY_ONLY) {
        Status = STATUS_INVALID_GROUP_ATTRIBUTES;
        goto Out;
    }
    for (uint32_t i = 0; i < CapturedGroups.Count; i++) {
        uint32_t A = CapturedGroups.Entries[i].Attributes;
        if ((A & ~VALID_GROUP_ATTRIBUTES) ||
            ((A & SE_GROUP_USE_FOR_DENY_ONLY) && (A & (SE_GROUP_ENABLED | SE_GROUP_OWNER))) ||
            ((A & SE_GROUP_MANDATORY) && !(A & (SE_GROUP_ENABLED | SE_GROUP_INTEGRITY)))) {
            Status = STATUS_INVALID_GROUP_ATTRIBUTES;
            goto Out;
        }
    }
    for (uint32_t i = 0; i < PrivilegeCount; i++) {
        LUID_AND_ATTRIBUTES *P = &CapturedPrivileges[i];
        if (P->Luid.HighPart || P->Luid.LowPart < SE_MIN_WELL_KNOWN_PRIVILEGE ||
            P->Luid.LowPart > SE_MAX_WELL_KNOWN_PRIVILEGE ||
            (P->Attributes & ~(SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT))) {
            Status = STATUS_NO_SUCH_PRIVILEGE;
            goto Out;
        }
    }
    SECURITY_IMPERSONATION_LEVEL Level = SecurityAnonymous;
    if (Type == TokenImpersonation) {
        if (!Attributes || !Attributes->SecurityQualityOfService) {
            Status = STATUS_BAD_IMPERSONATION_LEVEL;
            goto Out;
        }
        Level = ((SECURITY_QUALITY_OF_SERVICE *)Attributes->SecurityQualityOfService)->ImpersonationLevel;
    }

    SE_TOKEN_TEMPLATE T = { 0 };
    T.User = UserSid;
    T.UserAttributes = UserSidAttributes;
    T.GroupCount = CapturedGroups.Count;
    T.Groups = CapturedGroups.Entries;
    T.PrivilegeCount = PrivilegeCount;
    T.Privileges = CapturedPrivileges;
    T.Owner = Owner ? (PSID)OwnerSid : NULL;
    T.PrimaryGroup = GroupSid;
    T.DefaultDacl = Dacl;
    T.TokenType = Type;
    T.ImpersonationLevel = Level;
    T.AuthenticationId = AuthenticationId;       // must be an existing logon session
    T.HaveSource = true;
    T.Source = CapturedSource;
    TOKEN *Creator = SeReferenceEffectiveToken();
    T.OriginatingLogonSession = Creator->AuthenticationId;
    Status = SepCreateToken(&T, &Token);
    if (NT_SUCCESS(Status))
        Status = Attributes && Attributes->SecurityDescriptor
                     ? ObpCaptureCreationSecurity(Token, Attributes->SecurityDescriptor)
                     : STATUS_SUCCESS;
    ObDereferenceObject(Creator);
    if (!NT_SUCCESS(Status))
        goto Out;
    if (Attributes)
        ObpHeader(Token)->Attributes = Attributes->Attributes & OBJ_INHERIT;
    HANDLE Handle;
    Status = ObInsertObject(Token, DesiredAccess, UserMode, &Handle);   // consumes the reference
    Token = NULL;
    if (NT_SUCCESS(Status))
        Status = SepReturnHandle(TokenHandle, Handle);
Out:
    if (Token)
        ObDereferenceObject(Token);
    if (Dacl)
        ExFreePoolWithTag(Dacl, SVC_TAG);
    if (CapturedPrivileges)
        ExFreePoolWithTag(CapturedPrivileges, SVC_TAG);
    SepReleaseGroups(&CapturedGroups);
    ExReleaseObjectAttributes(&Captured);
    return Status;
}

NTSTATUS NtFilterToken(HANDLE ExistingTokenHandle, ULONG Flags, TOKEN_GROUPS *SidsToDisable,
                       TOKEN_PRIVILEGES *PrivilegesToDelete, TOKEN_GROUPS *RestrictedSids, HANDLE *NewTokenHandle)
{
    NTSTATUS Status = MmProbeForWrite(NewTokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Flags & ~(DISABLE_MAX_PRIVILEGE | SANDBOX_INERT | LUA_TOKEN | WRITE_RESTRICTED))
        return STATUS_INVALID_PARAMETER;
    SEP_CAPTURED_GROUPS Disable = { 0 }, Restrict = { 0 };
    uint32_t DeleteCount = 0;
    LUID_AND_ATTRIBUTES *Delete = NULL;
    TOKEN *Source = NULL, *Token = NULL;
    if (!NT_SUCCESS(Status = SepCaptureGroups(SidsToDisable, true, &Disable)) ||
        !NT_SUCCESS(Status = SepCaptureGroups(RestrictedSids, true, &Restrict)) ||
        !NT_SUCCESS(Status = SepCapturePrivileges(PrivilegesToDelete, MAX_PRIVILEGES, &DeleteCount, &Delete)) ||
        !NT_SUCCESS(Status = SepReferenceToken(ExistingTokenHandle, TOKEN_DUPLICATE, &Source)))
        goto Out;
    if (!NT_SUCCESS(Status = SeFilterToken(Source, Flags, Disable.Count, Disable.Entries, DeleteCount, Delete,
                                           Restrict.Count, Restrict.Entries, &Token)))
        goto Out;
    TOKEN *Caller = SeReferenceEffectiveToken();
    Status = ObAssignObjectSecurity(Token, NULL, Caller, KernelMode);
    ObDereferenceObject(Caller);
    if (!NT_SUCCESS(Status))
        goto Out;
    HANDLE Handle;
    Status = ObInsertObject(Token, MAXIMUM_ALLOWED, UserMode, &Handle);  // consumes the reference
    Token = NULL;
    if (NT_SUCCESS(Status))
        Status = SepReturnHandle(NewTokenHandle, Handle);
Out:
    if (Token)
        ObDereferenceObject(Token);
    if (Source)
        ObDereferenceObject(Source);
    if (Delete)
        ExFreePoolWithTag(Delete, SVC_TAG);
    SepReleaseGroups(&Disable);
    SepReleaseGroups(&Restrict);
    return Status;
}

// --- NtCompareTokens ----------------------------------------------------------------

// Both token locks held. True if every entry of A (SID and the state that
// matters to an access check) is in B.
static bool SidsIncluded(const SID_AND_ATTRIBUTES *A, uint32_t CountA, const SID_AND_ATTRIBUTES *B, uint32_t CountB)
{
    const uint32_t State = SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_INTEGRITY;
    for (uint32_t i = 0; i < CountA; i++) {
        bool Found = false;
        for (uint32_t j = 0; j < CountB && !Found; j++)
            Found = (A[i].Attributes & State) == (B[j].Attributes & State) && RtlEqualSid(A[i].Sid, B[j].Sid);
        if (!Found)
            return false;
    }
    return true;
}

static bool PrivilegesIncluded(TOKEN *A, TOKEN *B)
{
    const uint32_t State = SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED;
    for (uint32_t i = 0; i < A->PrivilegeCount; i++) {
        if (A->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED)
            continue;
        bool Found = false;
        for (uint32_t j = 0; j < B->PrivilegeCount && !Found; j++)
            Found = A->Privileges[i].Luid.LowPart == B->Privileges[j].Luid.LowPart &&
                    A->Privileges[i].Luid.HighPart == B->Privileges[j].Luid.HighPart &&
                    (A->Privileges[i].Attributes & State) == (B->Privileges[j].Attributes & State);
        if (!Found)
            return false;
    }
    return true;
}

// Microsoft Learn (NtCompareTokens): equal when both have the same user,
// groups, restricting SIDs and privileges, in the same state.
NTSTATUS NtCompareTokens(HANDLE FirstTokenHandle, HANDLE SecondTokenHandle, BOOLEAN *Equal)
{
    NTSTATUS Status = MmProbeForWrite(Equal, sizeof(BOOLEAN), 1);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN *A, *B;
    if (!NT_SUCCESS(Status = SepReferenceToken(FirstTokenHandle, TOKEN_QUERY, &A)))
        return Status;
    if (!NT_SUCCESS(Status = SepReferenceToken(SecondTokenHandle, TOKEN_QUERY, &B))) {
        ObDereferenceObject(A);
        return Status;
    }
    BOOLEAN Result = true;
    if (A != B) {
        // Two token locks: always in address order.
        TOKEN *First = A < B ? A : B, *Second = A < B ? B : A;
        KIRQL Old1, Old2;
        KeAcquireSpinLock(&First->Lock, &Old1);
        KeAcquireSpinLock(&Second->Lock, &Old2);
        Result = RtlEqualSid(A->UserAndGroups[0].Sid, B->UserAndGroups[0].Sid) &&
                 SidsIncluded(A->UserAndGroups + 1, A->UserAndGroupCount - 1, B->UserAndGroups + 1,
                              B->UserAndGroupCount - 1) &&
                 SidsIncluded(B->UserAndGroups + 1, B->UserAndGroupCount - 1, A->UserAndGroups + 1,
                              A->UserAndGroupCount - 1) &&
                 SidsIncluded(A->RestrictedSids, A->RestrictedSidCount, B->RestrictedSids, B->RestrictedSidCount) &&
                 SidsIncluded(B->RestrictedSids, B->RestrictedSidCount, A->RestrictedSids, A->RestrictedSidCount) &&
                 PrivilegesIncluded(A, B) && PrivilegesIncluded(B, A);
        KeReleaseSpinLock(&Second->Lock, Old2);
        KeReleaseSpinLock(&First->Lock, Old1);
    }
    ObDereferenceObject(B);
    ObDereferenceObject(A);
    return MmCopyToUser(Equal, &Result, sizeof(Result));
}

// --- Logon sessions for the LSA ------------------------------------------------------
//
// OnoOS services (no NT equivalent is documented: on Windows the LSA owns
// logon sessions inside its own process). The OnoOS LSA runs in user mode
// and asks the kernel for a session before it builds the session's tokens
// with NtCreateToken. Both need SeTcbPrivilege ("act as part of the
// operating system").

NTSTATUS NtCreateLogonSession(LUID *LogonId)
{
    NTSTATUS Status = MmProbeForWrite(LogonId, sizeof(LUID), 4);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode))
        return STATUS_PRIVILEGE_NOT_HELD;
    LUID Id;
    if (!NT_SUCCESS(Status = SeCreateLogonSession(&Id)))
        return Status;
    if (!NT_SUCCESS(Status = MmCopyToUser(LogonId, &Id, sizeof(Id))))
        SeDeleteLogonSession(Id);
    return Status;
}

NTSTATUS NtDeleteLogonSession(const LUID *UserLogonId)
{
    LUID Id;
    NTSTATUS Status = MmCopyFromUser(&Id, UserLogonId, sizeof(Id));
    if (!NT_SUCCESS(Status))
        return Status;
    if (!SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode))
        return STATUS_PRIVILEGE_NOT_HELD;
    return SeDeleteLogonSession(Id);            // the well-known sessions cannot end
}
