// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Security system services: NtOpenProcessToken(Ex), NtOpenThreadToken(Ex),
// NtQueryInformationToken, NtSetInformationToken, NtAdjustTokenPrivileges,
// NtDuplicateToken, NtAccessCheck, NtPrivilegeCheck, NtQuerySecurityObject
// and NtSetSecurityObject. Semantics follow the Microsoft Learn
// documentation of the matching Nt*/Zw* routines and of the Win32 functions
// built on them (OpenProcessToken, GetTokenInformation, AdjustTokenPrivileges,
// AccessCheck, PrivilegeCheck, Get/SetKernelObjectSecurity).
//
// Every user pointer is accessed with MmCopyFromUser / MmCopyToUser; data
// is captured into kernel memory before it is checked.

#include <onoos/se.h>
#include <onoos/ex.h>
#include <onoos/mm.h>
#include <onoos/ps.h>

#define SVC_TAG        POOL_TAG('S', 'e', 'S', 'v')
#define MAX_INFO_BYTES (64u << 10)
#define MAX_PRIVILEGES 64u

NTSTATUS SepSetTokenDefaultDacl(TOKEN *Token, const ACL *Dacl);

static NTSTATUS ReturnHandle(HANDLE *UserHandle, HANDLE Handle)
{
    NTSTATUS Status = MmCopyToUser(UserHandle, &Handle, sizeof(Handle));
    if (!NT_SUCCESS(Status))
        ObCloseHandle(Handle, UserMode);
    return Status;
}

static NTSTATUS ReferenceToken(HANDLE Handle, ACCESS_MASK Access, TOKEN **Token)
{
    return ObReferenceObjectByHandle(Handle, Access, SeTokenObjectType, UserMode, (void **)Token, NULL);
}

// Copies a SID from user memory (at most SECURITY_MAX_SID_SIZE bytes).
static NTSTATUS CaptureSid(const void *User, uint8_t Buffer[SECURITY_MAX_SID_SIZE])
{
    NTSTATUS Status = MmCopyFromUser(Buffer, User, 8);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!RtlValidSid(Buffer))
        return STATUS_INVALID_SID;
    uint32_t Length = RtlLengthSid(Buffer);
    if (!NT_SUCCESS(Status = MmCopyFromUser(Buffer, User, Length)))
        return Status;
    return RtlValidSid(Buffer) && RtlLengthSid(Buffer) == Length ? STATUS_SUCCESS : STATUS_INVALID_SID;
}

// Copies an ACL from user memory into pool (free with SVC_TAG).
static NTSTATUS CaptureAcl(const void *User, ACL **Acl)
{
    ACL Head;
    NTSTATUS Status = MmCopyFromUser(&Head, User, sizeof(Head));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Head.AclSize < sizeof(ACL))
        return STATUS_INVALID_ACL;
    ACL *Copy = ExAllocatePoolWithTag(Head.AclSize, SVC_TAG);
    if (!Copy)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (!NT_SUCCESS(Status = MmCopyFromUser(Copy, User, Head.AclSize)) ||
        (Copy->AclSize != Head.AclSize && (Status = STATUS_INVALID_ACL)) ||
        (!RtlValidAcl(Copy) && (Status = STATUS_INVALID_ACL))) {
        ExFreePoolWithTag(Copy, SVC_TAG);
        return Status;
    }
    *Acl = Copy;
    return STATUS_SUCCESS;
}

// --- Opening tokens -----------------------------------------------------------

NTSTATUS NtOpenProcessTokenEx(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes,
                              HANDLE *TokenHandle)
{
    NTSTATUS Status = MmProbeForWrite(TokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (HandleAttributes & ~(OBJ_INHERIT | OBJ_FORCE_ACCESS_CHECK))
        return STATUS_INVALID_PARAMETER;
    EPROCESS *Process;
    Status = ObReferenceObjectByHandle(ProcessHandle, PROCESS_QUERY_LIMITED_INFORMATION, PsProcessType, UserMode,
                                       (void **)&Process, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN *Token = Process->Token;
    if (Token)
        ObReferenceObject(Token);
    ObDereferenceObject(Process);
    if (!Token)
        return STATUS_NO_TOKEN;

    HANDLE Handle;
    Status = ObOpenObjectByPointer(Token, HandleAttributes, DesiredAccess, SeTokenObjectType, UserMode, &Handle);
    ObDereferenceObject(Token);
    if (!NT_SUCCESS(Status))
        return Status;
    return ReturnHandle(TokenHandle, Handle);
}

NTSTATUS NtOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, HANDLE *TokenHandle)
{
    return NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, 0, TokenHandle);
}

NTSTATUS NtOpenThreadTokenEx(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf,
                             ULONG HandleAttributes, HANDLE *TokenHandle)
{
    NTSTATUS Status = MmProbeForWrite(TokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    void *Thread;
    Status = ObReferenceObjectByHandle(ThreadHandle, THREAD_QUERY_LIMITED_INFORMATION, PsThreadType, UserMode,
                                       &Thread, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    ObDereferenceObject(Thread);
    // Threads never impersonate yet, so no thread has a token of its own.
    return STATUS_NO_TOKEN;
}

NTSTATUS NtOpenThreadToken(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf, HANDLE *TokenHandle)
{
    return NtOpenThreadTokenEx(ThreadHandle, DesiredAccess, OpenAsSelf, 0, TokenHandle);
}

// --- Querying -----------------------------------------------------------------

// Writes a TOKEN_GROUPS-like array of SID_AND_ATTRIBUTES at Out (Count
// entries), the SIDs after it. Pointers are user addresses (UserBase is the
// user address of Base). Returns the bytes needed from Offset on.
typedef struct {
    uint8_t *Base;              // kernel buffer
    uint64_t UserBase;
    uint32_t Length;            // kernel buffer size
    uint32_t Needed;
} INFO_OUT;

static void *Reserve(INFO_OUT *O, uint32_t Bytes, uint32_t Align)
{
    O->Needed = (O->Needed + Align - 1) & ~(Align - 1);
    uint32_t At = O->Needed;
    O->Needed += Bytes;
    return O->Needed <= O->Length ? O->Base + At : NULL;
}

static void *PutSid(INFO_OUT *O, PSID Sid)
{
    uint32_t L = RtlLengthSid(Sid);
    uint8_t *P = Reserve(O, L, 4);
    if (!P)
        return NULL;
    memcpy(P, Sid, L);
    return (void *)(O->UserBase + (uint64_t)(P - O->Base));
}

static void PutValue(INFO_OUT *O, const void *Value, uint32_t Size)
{
    void *P = Reserve(O, Size, 4);
    if (P)
        memcpy(P, Value, Size);
}

// Token lock held.
static void PutGroups(INFO_OUT *O, TOKEN *T, uint32_t First, uint32_t Count)
{
    uint32_t *Header = Reserve(O, 8, 8);
    SID_AND_ATTRIBUTES *Entries = Reserve(O, Count * sizeof(SID_AND_ATTRIBUTES), 8);
    if (Header)
        Header[0] = Count, Header[1] = 0;
    for (uint32_t i = 0; i < Count; i++) {
        void *UserSid = PutSid(O, T->UserAndGroups[First + i].Sid);
        if (Entries) {
            Entries[i].Sid = UserSid;
            Entries[i].Attributes = T->UserAndGroups[First + i].Attributes;
        }
    }
}

// Token lock held.
static NTSTATUS BuildInformation(TOKEN *T, TOKEN_INFORMATION_CLASS Class, INFO_OUT *O)
{
    uint32_t U32;
    switch (Class) {
    case TokenUser: {
        SID_AND_ATTRIBUTES *E = Reserve(O, sizeof(TOKEN_USER), 8);
        void *Sid = PutSid(O, T->UserAndGroups[0].Sid);
        if (E)
            E->Sid = Sid, E->Attributes = T->UserAndGroups[0].Attributes;
        return STATUS_SUCCESS;
    }
    case TokenGroups:
        PutGroups(O, T, 1, T->UserAndGroupCount - 1);
        return STATUS_SUCCESS;
    case TokenRestrictedSids:
        PutGroups(O, T, 1, 0);                  // restricted tokens do not exist yet
        return STATUS_SUCCESS;
    case TokenPrivileges: {
        uint32_t N = 0;
        for (uint32_t i = 0; i < T->PrivilegeCount; i++)
            N += !(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED);
        uint32_t *Count = Reserve(O, 4, 4);
        LUID_AND_ATTRIBUTES *E = Reserve(O, N * sizeof(LUID_AND_ATTRIBUTES), 4);
        if (Count)
            *Count = N;
        for (uint32_t i = 0, j = 0; E && i < T->PrivilegeCount; i++)
            if (!(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED))
                E[j++] = T->Privileges[i];
        return STATUS_SUCCESS;
    }
    case TokenOwner:
    case TokenPrimaryGroup: {
        void **P = Reserve(O, sizeof(void *), 8);
        void *Sid = PutSid(O, T->UserAndGroups[Class == TokenOwner ? T->DefaultOwnerIndex : T->PrimaryGroupIndex].Sid);
        if (P)
            *P = Sid;
        return STATUS_SUCCESS;
    }
    case TokenDefaultDacl: {
        void **P = Reserve(O, sizeof(void *), 8);
        void *Acl = NULL;
        if (T->DefaultDacl) {
            uint8_t *A = Reserve(O, T->DefaultDacl->AclSize, 4);
            if (A) {
                memcpy(A, T->DefaultDacl, T->DefaultDacl->AclSize);
                Acl = (void *)(O->UserBase + (uint64_t)(A - O->Base));
            }
        }
        if (P)
            *P = Acl;
        return STATUS_SUCCESS;
    }
    case TokenSource:
        PutValue(O, &T->Source, sizeof(T->Source));
        return STATUS_SUCCESS;
    case TokenType:
        U32 = T->TokenType;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenImpersonationLevel:
        if (T->TokenType != TokenImpersonation)
            return STATUS_INVALID_INFO_CLASS;
        U32 = T->ImpersonationLevel;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenStatistics: {
        TOKEN_STATISTICS S = { 0 };
        S.TokenId = T->TokenId;
        S.AuthenticationId = T->AuthenticationId;
        S.ExpirationTime.QuadPart = INT64_MAX;
        S.TokenType = T->TokenType;
        S.ImpersonationLevel = T->ImpersonationLevel;
        S.GroupCount = T->UserAndGroupCount - 1;
        for (uint32_t i = 0; i < T->PrivilegeCount; i++)
            S.PrivilegeCount += !(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED);
        S.ModifiedId = T->ModifiedId;
        PutValue(O, &S, sizeof(S));
        return STATUS_SUCCESS;
    }
    case TokenSessionId:
        PutValue(O, &T->SessionId, 4);
        return STATUS_SUCCESS;
    case TokenElevationType:
        U32 = T->ElevationType;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenElevation: {
        U32 = 0;
        for (uint32_t i = 1; i < T->UserAndGroupCount; i++)
            if ((T->UserAndGroups[i].Attributes & SE_GROUP_ENABLED) &&
                RtlEqualSid(T->UserAndGroups[i].Sid, SeAliasAdminsSid))
                U32 = 1;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    }
    case TokenIntegrityLevel: {
        if (T->IntegrityLevelIndex == UINT32_MAX)
            return STATUS_INVALID_PARAMETER;
        SID_AND_ATTRIBUTES *E = Reserve(O, sizeof(TOKEN_MANDATORY_LABEL), 8);
        void *Sid = PutSid(O, T->UserAndGroups[T->IntegrityLevelIndex].Sid);
        if (E)
            E->Sid = Sid, E->Attributes = T->UserAndGroups[T->IntegrityLevelIndex].Attributes;
        return STATUS_SUCCESS;
    }
    case TokenMandatoryPolicy:
        PutValue(O, &T->MandatoryPolicy, 4);
        return STATUS_SUCCESS;
    case TokenHasRestrictions:
    case TokenIsAppContainer:
    case TokenVirtualizationAllowed:
    case TokenVirtualizationEnabled:
    case TokenUIAccess:
    case TokenSandBoxInert:
        U32 = 0;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

NTSTATUS NtQueryInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS Class, void *Information,
                                 ULONG Length, ULONG *ReturnLength)
{
    NTSTATUS Status = MmProbeForWrite(ReturnLength, sizeof(ULONG), sizeof(ULONG));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Length > MAX_INFO_BYTES)
        Length = MAX_INFO_BYTES;
    if (Length && !NT_SUCCESS(Status = MmProbeForWrite(Information, Length, 4)))
        return Status;
    TOKEN *Token;
    Status = ReferenceToken(TokenHandle, Class == TokenSource ? TOKEN_QUERY_SOURCE : TOKEN_QUERY, &Token);
    if (!NT_SUCCESS(Status))
        return Status;

    INFO_OUT O = { 0 };
    O.UserBase = (uint64_t)Information;
    O.Length = Length;
    if (Length && !(O.Base = ExAllocatePoolZero(Length, SVC_TAG))) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    Status = BuildInformation(Token, Class, &O);
    KeReleaseSpinLock(&Token->Lock, Old);
    ObDereferenceObject(Token);

    if (NT_SUCCESS(Status)) {
        NTSTATUS CopyStatus = MmCopyToUser(ReturnLength, &O.Needed, sizeof(ULONG));
        if (O.Needed > Length)
            Status = STATUS_BUFFER_TOO_SMALL;
        else
            CopyStatus = NT_SUCCESS(CopyStatus) ? MmCopyToUser(Information, O.Base, O.Needed) : CopyStatus;
        if (!NT_SUCCESS(CopyStatus))
            Status = CopyStatus;
    }
    if (O.Base)
        ExFreePoolWithTag(O.Base, SVC_TAG);
    return Status;
}

// --- Changing tokens --------------------------------------------------------------

// Index of Sid in the token's user and groups (not the integrity label), or -1.
static int32_t FindTokenSid(TOKEN *T, PSID Sid, bool OwnerCapable)
{
    for (uint32_t i = 0; i < T->UserAndGroupCount; i++) {
        uint32_t A = T->UserAndGroups[i].Attributes;
        if ((A & SE_GROUP_INTEGRITY) || (OwnerCapable && i && !(A & SE_GROUP_OWNER)))
            continue;
        if (RtlEqualSid(T->UserAndGroups[i].Sid, Sid))
            return (int32_t)i;
    }
    return -1;
}

NTSTATUS NtSetInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS Class, void *Information, ULONG Length)
{
    ACCESS_MASK Access = TOKEN_ADJUST_DEFAULT;
    if (Class == TokenSessionId)
        Access |= TOKEN_ADJUST_SESSIONID;
    TOKEN *Token;
    NTSTATUS Status = ReferenceToken(TokenHandle, Access, &Token);
    if (!NT_SUCCESS(Status))
        return Status;
    uint8_t Sid[SECURITY_MAX_SID_SIZE];
    void *Pointer = NULL;
    uint32_t Value = 0;
    KIRQL Old;

    switch (Class) {
    case TokenOwner:
    case TokenPrimaryGroup: {
        if (Length < sizeof(void *)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Pointer, Information, sizeof(Pointer))) ||
            !NT_SUCCESS(Status = CaptureSid(Pointer, Sid)))
            break;
        KeAcquireSpinLock(&Token->Lock, &Old);
        int32_t Index = FindTokenSid(Token, Sid, Class == TokenOwner);
        if (Index < 0) {
            Status = Class == TokenOwner ? STATUS_INVALID_OWNER : STATUS_INVALID_PRIMARY_GROUP;
        } else {
            if (Class == TokenOwner)
                Token->DefaultOwnerIndex = (uint32_t)Index;
            else
                Token->PrimaryGroupIndex = (uint32_t)Index;
            Token->ModifiedId = SeAllocateLuid();
        }
        KeReleaseSpinLock(&Token->Lock, Old);
        break;
    }
    case TokenDefaultDacl: {
        if (Length < sizeof(void *)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Pointer, Information, sizeof(Pointer))))
            break;
        ACL *Acl = NULL;
        if (Pointer && !NT_SUCCESS(Status = CaptureAcl(Pointer, &Acl)))
            break;
        Status = SepSetTokenDefaultDacl(Token, Acl);
        if (Acl)
            ExFreePoolWithTag(Acl, SVC_TAG);
        break;
    }
    case TokenIntegrityLevel: {
        TOKEN_MANDATORY_LABEL Label;
        if (Length < sizeof(Label)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Label, Information, sizeof(Label))) ||
            !NT_SUCCESS(Status = CaptureSid(Label.Label.Sid, Sid)))
            break;
        static const SID_IDENTIFIER_AUTHORITY Mandatory = SECURITY_MANDATORY_LABEL_AUTHORITY;
        SID *New = (SID *)Sid;
        if (New->SubAuthorityCount != 1 || memcmp(&New->IdentifierAuthority, &Mandatory, sizeof(Mandatory))) {
            Status = STATUS_INVALID_SID;
            break;
        }
        // Lowering is always allowed; raising needs SeTcbPrivilege.
        bool Tcb = SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode);
        KeAcquireSpinLock(&Token->Lock, &Old);
        if (Token->IntegrityLevelIndex == UINT32_MAX) {
            Status = STATUS_INVALID_PARAMETER;
        } else {
            SID *Current = Token->UserAndGroups[Token->IntegrityLevelIndex].Sid;
            if (New->SubAuthority[0] > Current->SubAuthority[0] && !Tcb) {
                Status = STATUS_PRIVILEGE_NOT_HELD;
            } else {
                Current->SubAuthority[0] = New->SubAuthority[0];
                Token->ModifiedId = SeAllocateLuid();
            }
        }
        KeReleaseSpinLock(&Token->Lock, Old);
        break;
    }
    case TokenMandatoryPolicy:
    case TokenSessionId:
        if (Length < sizeof(uint32_t)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Value, Information, sizeof(Value))))
            break;
        if (!SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode)) {
            Status = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (Class == TokenMandatoryPolicy && (Value & ~TOKEN_MANDATORY_POLICY_VALID_MASK)) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        KeAcquireSpinLock(&Token->Lock, &Old);
        if (Class == TokenMandatoryPolicy)
            Token->MandatoryPolicy = Value;
        else
            Token->SessionId = Value;
        Token->ModifiedId = SeAllocateLuid();
        KeReleaseSpinLock(&Token->Lock, Old);
        break;
    default:
        Status = STATUS_INVALID_INFO_CLASS;
        break;
    }
    ObDereferenceObject(Token);
    return Status;
}

NTSTATUS NtAdjustTokenPrivileges(HANDLE TokenHandle, BOOLEAN DisableAllPrivileges, TOKEN_PRIVILEGES *NewState,
                                 ULONG BufferLength, TOKEN_PRIVILEGES *PreviousState, ULONG *ReturnLength)
{
    // Capture the request.
    static const uint32_t Header = offsetof(TOKEN_PRIVILEGES, Privileges);
    uint32_t Count = 0;
    LUID_AND_ATTRIBUTES *Wanted = NULL;
    NTSTATUS Status;
    if (!DisableAllPrivileges) {
        if (!NewState)
            return STATUS_INVALID_PARAMETER;
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Count, NewState, sizeof(Count))))
            return Status;
        if (Count > MAX_PRIVILEGES)
            return STATUS_INVALID_PARAMETER;
    }
    if (PreviousState && !ReturnLength)
        return STATUS_INVALID_PARAMETER;

    TOKEN *Token;
    Status = ReferenceToken(TokenHandle, TOKEN_ADJUST_PRIVILEGES | (PreviousState ? TOKEN_QUERY : 0), &Token);
    if (!NT_SUCCESS(Status))
        return Status;
    uint32_t Max = Token->PrivilegeCount;
    size_t Bytes = (Count + Max) * sizeof(LUID_AND_ATTRIBUTES) + Header + 16;
    uint8_t *Work = ExAllocatePoolZero(Bytes, SVC_TAG);
    if (!Work) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Wanted = (LUID_AND_ATTRIBUTES *)Work;
    TOKEN_PRIVILEGES *Previous = (TOKEN_PRIVILEGES *)(Wanted + Count);
    if (Count && !NT_SUCCESS(Status = MmCopyFromUser(Wanted, (uint8_t *)NewState + Header,
                                                     Count * sizeof(LUID_AND_ATTRIBUTES))))
        goto Out;
    for (uint32_t i = 0; i < Count; i++)
        if (Wanted[i].Attributes & ~(SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED | SE_PRIVILEGE_ENABLED_BY_DEFAULT |
                                     SE_PRIVILEGE_USED_FOR_ACCESS)) {
            Status = STATUS_INVALID_PARAMETER;
            goto Out;
        }

    // First pass: what changes (for the size of PreviousState). Second pass:
    // apply. Both under the lock, so the result is consistent.
    bool NotAll = false;
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    uint32_t Changes = 0;
    for (int Pass = 0; Pass < 2; Pass++) {
        for (uint32_t p = 0; p < Token->PrivilegeCount; p++) {
            LUID_AND_ATTRIBUTES *Held = &Token->Privileges[p];
            if (Held->Attributes & SE_PRIVILEGE_REMOVED)
                continue;
            uint32_t New = Held->Attributes;
            if (DisableAllPrivileges) {
                New &= ~SE_PRIVILEGE_ENABLED;
            } else {
                for (uint32_t i = 0; i < Count; i++) {
                    if (Wanted[i].Luid.LowPart != Held->Luid.LowPart || Wanted[i].Luid.HighPart != Held->Luid.HighPart)
                        continue;
                    if (Wanted[i].Attributes & SE_PRIVILEGE_REMOVED)
                        New = SE_PRIVILEGE_REMOVED;
                    else if (Wanted[i].Attributes & SE_PRIVILEGE_ENABLED)
                        New = (New | SE_PRIVILEGE_ENABLED);
                    else
                        New &= ~SE_PRIVILEGE_ENABLED;
                }
            }
            if ((New & (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED)) ==
                (Held->Attributes & (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED)))
                continue;
            if (Pass == 0) {
                Changes++;
            } else {
                Previous->Privileges[Previous->PrivilegeCount++] = *Held;
                Held->Attributes = New;
            }
        }
        if (Pass == 0) {
            if (PreviousState && BufferLength < Header + Changes * sizeof(LUID_AND_ATTRIBUTES)) {
                Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            Status = STATUS_SUCCESS;
        }
    }
    if (NT_SUCCESS(Status)) {
        // Privileges asked for that the token does not hold.
        for (uint32_t i = 0; i < Count; i++) {
            bool Found = false;
            for (uint32_t p = 0; p < Token->PrivilegeCount && !Found; p++)
                Found = Token->Privileges[p].Luid.LowPart == Wanted[i].Luid.LowPart &&
                        Token->Privileges[p].Luid.HighPart == Wanted[i].Luid.HighPart &&
                        !(Token->Privileges[p].Attributes & SE_PRIVILEGE_REMOVED &&
                          !(Wanted[i].Attributes & SE_PRIVILEGE_REMOVED));
            NotAll |= !Found;
        }
        if (Changes)
            Token->ModifiedId = SeAllocateLuid();
    }
    KeReleaseSpinLock(&Token->Lock, Old);

    uint32_t Needed = Header + Changes * (uint32_t)sizeof(LUID_AND_ATTRIBUTES);
    if (ReturnLength) {
        NTSTATUS CopyStatus = MmCopyToUser(ReturnLength, &Needed, sizeof(Needed));
        if (!NT_SUCCESS(CopyStatus) && NT_SUCCESS(Status))
            Status = CopyStatus;
    }
    if (NT_SUCCESS(Status) && PreviousState) {
        NTSTATUS CopyStatus = MmCopyToUser(PreviousState, Previous, Needed);
        if (!NT_SUCCESS(CopyStatus))
            Status = CopyStatus;
    }
    if (Status == STATUS_SUCCESS && NotAll)
        Status = STATUS_NOT_ALL_ASSIGNED;
Out:
    ExFreePoolWithTag(Work, SVC_TAG);
    ObDereferenceObject(Token);
    return Status;
}

NTSTATUS NtDuplicateToken(HANDLE ExistingTokenHandle, ACCESS_MASK DesiredAccess,
                          const OBJECT_ATTRIBUTES *UserAttributes, BOOLEAN EffectiveOnly, TOKEN_TYPE Type,
                          HANDLE *NewTokenHandle)
{
    if (Type != TokenPrimary && Type != TokenImpersonation)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS Status = MmProbeForWrite(NewTokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    TOKEN *Source = NULL, *Token = NULL;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        goto Out;
    if (Attributes && Attributes->ObjectName && Attributes->ObjectName->Length) {
        Status = STATUS_INVALID_PARAMETER;          // tokens have no names
        goto Out;
    }
    if (!NT_SUCCESS(Status = ReferenceToken(ExistingTokenHandle, TOKEN_DUPLICATE, &Source)))
        goto Out;

    SECURITY_IMPERSONATION_LEVEL Level = Source->TokenType == TokenImpersonation ? Source->ImpersonationLevel
                                                                                   : SecurityAnonymous;
    if (Attributes && Attributes->SecurityQualityOfService)
        Level = ((SECURITY_QUALITY_OF_SERVICE *)Attributes->SecurityQualityOfService)->ImpersonationLevel;
    if (Source->TokenType == TokenImpersonation) {
        // Never more than the source allows.
        if ((Type == TokenImpersonation && Level > Source->ImpersonationLevel) ||
            (Type == TokenPrimary && Source->ImpersonationLevel < SecurityImpersonation)) {
            Status = STATUS_BAD_IMPERSONATION_LEVEL;
            goto Out;
        }
    }
    if (!NT_SUCCESS(Status = SeDuplicateToken(Source, Type, Level, EffectiveOnly != 0, &Token)))
        goto Out;
    if (Attributes) {
        ObpHeader(Token)->Attributes = Attributes->Attributes & OBJ_INHERIT;
        if (Attributes->SecurityDescriptor &&
            !NT_SUCCESS(Status = ObpCaptureCreationSecurity(Token, Attributes->SecurityDescriptor))) {
            ObDereferenceObject(Token);
            goto Out;
        }
    }
    HANDLE Handle;
    Status = ObInsertObject(Token, DesiredAccess, UserMode, &Handle);   // consumes the reference
    if (NT_SUCCESS(Status))
        Status = ReturnHandle(NewTokenHandle, Handle);
Out:
    if (Source)
        ObDereferenceObject(Source);
    ExReleaseObjectAttributes(&Captured);
    return Status;
}

// --- Checks for servers -------------------------------------------------------

// A client token for NtAccessCheck / NtPrivilegeCheck: an impersonation
// token at identification level or above.
static NTSTATUS ReferenceClientToken(HANDLE Handle, TOKEN **Token)
{
    NTSTATUS Status = ReferenceToken(Handle, TOKEN_QUERY, Token);
    if (!NT_SUCCESS(Status))
        return Status;
    if ((*Token)->TokenType != TokenImpersonation) {
        ObDereferenceObject(*Token);
        return STATUS_NO_IMPERSONATION_TOKEN;
    }
    if ((*Token)->ImpersonationLevel < SecurityIdentification) {
        ObDereferenceObject(*Token);
        return STATUS_BAD_IMPERSONATION_LEVEL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS NtAccessCheck(PSECURITY_DESCRIPTOR UserDescriptor, HANDLE ClientToken, ACCESS_MASK DesiredAccess,
                       const GENERIC_MAPPING *UserMapping, PRIVILEGE_SET *PrivilegeSet, ULONG *PrivilegeSetLength,
                       ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus)
{
    GENERIC_MAPPING Mapping;
    ULONG SetLength;
    NTSTATUS Status;
    if (!NT_SUCCESS(Status = MmCopyFromUser(&Mapping, UserMapping, sizeof(Mapping))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&SetLength, PrivilegeSetLength, sizeof(SetLength))) ||
        !NT_SUCCESS(Status = MmProbeForWrite(GrantedAccess, sizeof(ACCESS_MASK), 4)) ||
        !NT_SUCCESS(Status = MmProbeForWrite(AccessStatus, sizeof(NTSTATUS), 4)))
        return Status;
    if (DesiredAccess & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL))
        return STATUS_GENERIC_NOT_MAPPED;

    TOKEN *Token;
    if (!NT_SUCCESS(Status = ReferenceClientToken(ClientToken, &Token)))
        return Status;
    PSECURITY_DESCRIPTOR Sd = NULL;
    if (!NT_SUCCESS(Status = SeCaptureSecurityDescriptor(UserDescriptor, UserMode, &Sd)))
        goto Out;
    PSID Owner, Group;
    BOOLEAN Defaulted;
    RtlGetOwnerSecurityDescriptor(Sd, &Owner, &Defaulted);
    RtlGetGroupSecurityDescriptor(Sd, &Group, &Defaulted);
    if (!Owner || !Group) {
        Status = STATUS_INVALID_SECURITY_DESCR;
        goto Out;
    }

    ACCESS_MASK Granted;
    NTSTATUS Result;
    uint32_t Used;
    SeAccessCheck(Sd, Token, DesiredAccess, 0, &Mapping, UserMode, &Granted, &Result, &Used);

    // The privileges used to grant access.
    struct {
        PRIVILEGE_SET Set;
        LUID_AND_ATTRIBUTES More[1];
    } Privileges = { 0 };
    uint32_t N = 0;
    if (Used & SE_USED_SECURITY_PRIVILEGE)
        Privileges.Set.Privilege[N++] = (LUID_AND_ATTRIBUTES){ SeLuid(SE_SECURITY_PRIVILEGE), SE_PRIVILEGE_USED_FOR_ACCESS };
    if (Used & SE_USED_TAKE_OWNERSHIP_PRIVILEGE)
        Privileges.Set.Privilege[N++] =
            (LUID_AND_ATTRIBUTES){ SeLuid(SE_TAKE_OWNERSHIP_PRIVILEGE), SE_PRIVILEGE_USED_FOR_ACCESS };
    Privileges.Set.PrivilegeCount = N;
    ULONG Needed = (ULONG)(offsetof(PRIVILEGE_SET, Privilege) + (N ? N : 1) * sizeof(LUID_AND_ATTRIBUTES));
    if (SetLength < Needed) {
        MmCopyToUser(PrivilegeSetLength, &Needed, sizeof(Needed));
        Status = STATUS_BUFFER_TOO_SMALL;
        goto Out;
    }
    if (!NT_SUCCESS(Status = MmCopyToUser(PrivilegeSet, &Privileges, Needed)) ||
        !NT_SUCCESS(Status = MmCopyToUser(GrantedAccess, &Granted, sizeof(Granted))) ||
        !NT_SUCCESS(Status = MmCopyToUser(AccessStatus, &Result, sizeof(Result))))
        goto Out;
    Status = STATUS_SUCCESS;
Out:
    SeReleaseSecurityDescriptor(Sd);
    ObDereferenceObject(Token);
    return Status;
}

NTSTATUS NtPrivilegeCheck(HANDLE ClientToken, PRIVILEGE_SET *RequiredPrivileges, BOOLEAN *Result)
{
    uint32_t Head[2];
    NTSTATUS Status = MmCopyFromUser(Head, RequiredPrivileges, sizeof(Head));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Head[0] > MAX_PRIVILEGES || (Head[1] & ~PRIVILEGE_SET_ALL_NECESSARY))
        return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(Status = MmProbeForWrite(Result, sizeof(BOOLEAN), 1)))
        return Status;
    TOKEN *Token;
    if (!NT_SUCCESS(Status = ReferenceClientToken(ClientToken, &Token)))
        return Status;
    size_t Size = offsetof(PRIVILEGE_SET, Privilege) + (Head[0] ? Head[0] : 1) * sizeof(LUID_AND_ATTRIBUTES);
    PRIVILEGE_SET *Set = ExAllocatePoolZero(Size, SVC_TAG);
    if (!Set) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    size_t Used = offsetof(PRIVILEGE_SET, Privilege) + Head[0] * sizeof(LUID_AND_ATTRIBUTES);
    if (NT_SUCCESS(Status = MmCopyFromUser(Set, RequiredPrivileges, Used))) {
        Set->PrivilegeCount = Head[0];          // as checked, whatever the caller changed meanwhile
        Set->Control = Head[1];
        BOOLEAN Held = SePrivilegeCheck(Set, Token, UserMode);
        if (NT_SUCCESS(Status = MmCopyToUser(RequiredPrivileges, Set, Used)))
            Status = MmCopyToUser(Result, &Held, sizeof(Held));
    }
    ExFreePoolWithTag(Set, SVC_TAG);
    ObDereferenceObject(Token);
    return Status;
}

// --- Object security ----------------------------------------------------------------

NTSTATUS NtQuerySecurityObject(HANDLE Handle, SECURITY_INFORMATION Information, PSECURITY_DESCRIPTOR UserDescriptor,
                               ULONG Length, ULONG *LengthNeeded)
{
    NTSTATUS Status = MmProbeForWrite(LengthNeeded, sizeof(ULONG), sizeof(ULONG));
    if (!NT_SUCCESS(Status))
        return Status;
    void *Object;
    Status = ObReferenceObjectByHandle(Handle, SeQuerySecurityAccessMask(Information), NULL, UserMode, &Object, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    PSECURITY_DESCRIPTOR Current = ObGetObjectSecurity(Object);
    PSECURITY_DESCRIPTOR Result;
    Status = SeQuerySecurityDescriptorInfo(Current, Information, &Result);
    SeReleaseSecurityDescriptor(Current);
    ObDereferenceObject(Object);
    if (!NT_SUCCESS(Status))
        return Status;
    ULONG Needed = RtlLengthSecurityDescriptor(Result);
    Status = MmCopyToUser(LengthNeeded, &Needed, sizeof(Needed));
    if (NT_SUCCESS(Status))
        Status = Needed > Length ? STATUS_BUFFER_TOO_SMALL : MmCopyToUser(UserDescriptor, Result, Needed);
    SeReleaseSecurityDescriptor(Result);
    return Status;
}

NTSTATUS NtSetSecurityObject(HANDLE Handle, SECURITY_INFORMATION Information, PSECURITY_DESCRIPTOR UserDescriptor)
{
    ACCESS_MASK Access = SeSetSecurityAccessMask(Information);
    if (!Access)
        return STATUS_INVALID_PARAMETER;
    PSECURITY_DESCRIPTOR Modification;
    NTSTATUS Status = SeCaptureSecurityDescriptor(UserDescriptor, UserMode, &Modification);
    if (!NT_SUCCESS(Status))
        return Status;
    void *Object;
    Status = ObReferenceObjectByHandle(Handle, Access, NULL, UserMode, &Object, NULL);
    if (NT_SUCCESS(Status)) {
        PSECURITY_DESCRIPTOR Current = ObGetObjectSecurity(Object), New;
        Status = SeSetSecurityDescriptorInfo(Current, Information, Modification, SeGetCurrentToken(),
                                             &ObGetObjectType(Object)->TypeInfo.GenericMapping, UserMode, &New);
        SeReleaseSecurityDescriptor(Current);
        if (NT_SUCCESS(Status))
            ObSetObjectSecurity(Object, New);
        ObDereferenceObject(Object);
    }
    SeReleaseSecurityDescriptor(Modification);
    return Status;
}
